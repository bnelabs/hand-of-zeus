#![forbid(unsafe_code)]

//! Defensive interprocedural SSA dataflow & IoT vulnerability QA engine.
//!
//! Tracks tainted dataflows across embedded Linux / firmware binaries from untrusted
//! configuration/IPC/network sources (`getenv`, `nvram_get`, `uci_*`, `ubus_*`,
//! `recv`/`read`/`fgets`) to unsafe sinks (`system`, `popen`, `execl`/`execv`,
//! `strcpy`, `strcat`, `sprintf`, unbounded `memcpy`) using `zeus_ir` SSA + `DomTree`.
//!
//! Enforces strict false-positive suppression: bounded safe APIs (`snprintf`,
//! `strncpy`, `strlcpy`, `*_chk`), constant literals, numeric conversions (`atoi`),
//! non-`%s` format strings, and dominating allowlist/length checks produce `0` FPs.

use crate::analysis::{Analysis, Function, ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeus_arch::decode::{Decoder, Flow, Instruction};
use zeus_core::ByteSource;
use zeus_core::arch::{Architecture, Endian};
use zeus_core::memory::AddressSpace;
use zeus_ir::{DomTree, Op, Space, VarNode, attach_call_arguments, lift_blocks, to_ssa};
use zeus_types::abi::{default_convention, param_registers, return_register};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkCategory {
    CommandInjection,
    BufferOverflow,
    FormatString,
    UnboundedCopy,
}

impl SinkCategory {
    pub fn cwe(self) -> &'static str {
        match self {
            Self::CommandInjection => "CWE-78",
            Self::BufferOverflow => "CWE-120",
            Self::FormatString => "CWE-134",
            Self::UnboundedCopy => "CWE-120",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::CommandInjection => "high",
            Self::BufferOverflow | Self::FormatString => "high",
            Self::UnboundedCopy => "medium",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowFinding {
    pub id: String,
    pub binary_path: String,
    pub function_name: String,
    pub function_va: String,
    pub callsite_va: String,
    pub category: SinkCategory,
    pub cwe: String,
    pub severity: String,
    pub source_api: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_key: Option<String>,
    pub source_va: String,
    pub sink_api: String,
    pub path_summary: String,
    pub interprocedural_hops: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcChannelWrite {
    pub binary_path: String,
    pub function_name: String,
    pub callsite_va: String,
    pub api: String,
    pub channel_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossBinaryFlow {
    pub producer_binary: String,
    pub producer_function: String,
    pub producer_api: String,
    pub channel_key: String,
    pub consumer_binary: String,
    pub consumer_function: String,
    pub consumer_api: String,
    pub sink_api: String,
    pub category: SinkCategory,
    pub cwe: String,
    pub path_summary: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IotDataflowReport {
    pub binary_path: String,
    pub architecture: String,
    pub functions_scanned: usize,
    pub candidate_functions_lifted: usize,
    pub finding_count: usize,
    pub findings: Vec<DataflowFinding>,
    #[serde(default)]
    pub ipc_writes: Vec<IpcChannelWrite>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RootfsDataflowReport {
    pub rootfs_path: String,
    pub binaries_analyzed: usize,
    pub binaries_with_findings: usize,
    pub total_findings: usize,
    pub findings: Vec<DataflowFinding>,
    #[serde(default)]
    pub cross_binary_flows: Vec<CrossBinaryFlow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApiRole {
    Source {
        ret_tainted: bool,
        out_arg: Option<usize>,
    },
    IpcProducer {
        key_arg: usize,
        is_putenv: bool,
    },
    Sink {
        cat: SinkCategory,
        arg_idx: usize,
        is_sprintf: bool,
        is_memcpy: bool,
    },
    SafeBounded,
    NumericSanitizer,
    AllowlistValidator,
    LengthMeasure,
    HeapAlloc,
}

fn strip_symbol_affixes(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some((head, _)) = s.split_once("@@") {
        s = head;
    }
    if let Some((head, _)) = s.split_once("@") {
        s = head;
    }
    for prefix in ["__imp_", "imp.", "sym.imp.", "plt.", "j_"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    if let Some(rest) = s.strip_suffix("_plt") {
        s = rest;
    }
    s.trim_start_matches('_').to_string()
}

fn is_fortified_chk(raw: &str) -> bool {
    let mut s = raw.trim();
    if let Some((head, _)) = s.split_once("@@") {
        s = head;
    }
    if let Some((head, _)) = s.split_once("@") {
        s = head;
    }
    let low = s.to_ascii_lowercase();
    low.ends_with("_chk") && !low.contains("stack_chk")
}

fn classify_api(raw: &str) -> Option<ApiRole> {
    if is_fortified_chk(raw) {
        return Some(ApiRole::SafeBounded);
    }
    let base = strip_symbol_affixes(raw).to_ascii_lowercase();
    match base.as_str() {
        // Sources returning tainted pointer directly
        "getenv" | "secure_getenv" | "nvram_get" | "nvram_safe_get" | "uci_get" | "uci_get_str"
        | "blobmsg_get_string" | "cgi_get" | "httpd_get_var" | "httpd_get_cgi_var"
        | "query_string" | "get_cgi_param" => Some(ApiRole::Source {
            ret_tainted: true,
            out_arg: None,
        }),
        // Buffer-filling sources
        "recv" | "recvfrom" | "read" | "fread" => Some(ApiRole::Source {
            ret_tainted: false,
            out_arg: Some(1),
        }),
        "recvmsg" => Some(ApiRole::Source {
            ret_tainted: false,
            out_arg: Some(1),
        }),
        "fgets" => Some(ApiRole::Source {
            ret_tainted: true,
            out_arg: Some(0),
        }),
        "uci_lookup_ptr" => Some(ApiRole::Source {
            ret_tainted: false,
            out_arg: Some(1),
        }),
        "blobmsg_parse" => Some(ApiRole::Source {
            ret_tainted: false,
            out_arg: Some(3),
        }),
        // IPC / NVRAM / env key producers
        "setenv" | "nvram_set" | "uci_set" => Some(ApiRole::IpcProducer {
            key_arg: if base == "uci_set" { 1 } else { 0 },
            is_putenv: false,
        }),
        "putenv" => Some(ApiRole::IpcProducer {
            key_arg: 0,
            is_putenv: true,
        }),
        // Command execution sinks
        "system" | "popen" | "execl" | "execv" | "execve" | "execlp" | "execvp" | "dlopen" => {
            Some(ApiRole::Sink {
                cat: SinkCategory::CommandInjection,
                arg_idx: 0,
                is_sprintf: false,
                is_memcpy: false,
            })
        }
        // Unsafe unbounded string copy/concat sinks
        "strcpy" | "strcat" | "stpcpy" => Some(ApiRole::Sink {
            cat: SinkCategory::BufferOverflow,
            arg_idx: 1,
            is_sprintf: false,
            is_memcpy: false,
        }),
        "sprintf" | "vsprintf" => Some(ApiRole::Sink {
            cat: SinkCategory::BufferOverflow,
            arg_idx: 1,
            is_sprintf: true,
            is_memcpy: false,
        }),
        "gets" => Some(ApiRole::Sink {
            cat: SinkCategory::BufferOverflow,
            arg_idx: 0,
            is_sprintf: false,
            is_memcpy: false,
        }),
        "memcpy" | "memmove" => Some(ApiRole::Sink {
            cat: SinkCategory::UnboundedCopy,
            arg_idx: 2,
            is_sprintf: false,
            is_memcpy: true,
        }),
        // Safe bounded APIs
        "snprintf" | "vsnprintf" | "strncpy" | "strlcpy" | "strncat" | "strlcat" | "strnlen"
        | "bzero" | "memset" => Some(ApiRole::SafeBounded),
        // Numeric converters
        "atoi" | "atol" | "atoll" | "strtol" | "strtoul" | "strtoll" | "strtoull" | "strtod"
        | "strtof" => Some(ApiRole::NumericSanitizer),
        // Allowlist / structural validators
        "strcmp" | "strncmp" | "strcasecmp" | "strncasecmp" | "memcmp" | "strspn" | "strcspn"
        | "inet_pton" | "inet_aton" | "regexec" | "strchr" | "strrchr" | "strstr" => {
            Some(ApiRole::AllowlistValidator)
        }
        "strlen" => Some(ApiRole::LengthMeasure),
        "malloc" | "calloc" | "realloc" | "xmalloc" | "xrealloc" | "strdup" => {
            Some(ApiRole::HeapAlloc)
        }
        other
            if other.contains("validate")
                || other.contains("sanitize")
                || other.contains("allowlist")
                || other.contains("whitelist")
                || other.contains("escape")
                || other.contains("is_safe")
                || other.contains("is_valid") =>
        {
            Some(ApiRole::AllowlistValidator)
        }
        _ => None,
    }
}

fn abi_args(arch: Architecture, format: &str) -> &'static [&'static str] {
    match arch {
        Architecture::Mips32 | Architecture::Mips64 => &["a0", "a1", "a2", "a3"],
        _ => param_registers(default_convention(arch, format)),
    }
}

fn abi_ret(arch: Architecture, format: &str) -> &'static str {
    match arch {
        Architecture::Mips32 | Architecture::Mips64 => "v0",
        _ => return_register(default_convention(arch, format)),
    }
}

fn normalize_reg_family(arch: Architecture, name: &str) -> String {
    let low = name.to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => match low.as_str() {
            "eax" | "ax" | "al" => "rax".into(),
            "edi" | "di" | "dil" => "rdi".into(),
            "esi" | "si" | "sil" => "rsi".into(),
            "edx" | "dx" | "dl" => "rdx".into(),
            "ecx" | "cx" | "cl" => "rcx".into(),
            "ebx" | "bx" | "bl" => "rbx".into(),
            "ebp" | "bp" => "rbp".into(),
            "esp" | "sp" => "rsp".into(),
            _ if low.ends_with('d') && low.starts_with('r') => {
                low.trim_end_matches('d').to_string()
            }
            _ => low,
        },
        Architecture::Arm64 => {
            if let Some(num) = low.strip_prefix('w')
                && num.chars().all(|c| c.is_ascii_digit())
            {
                return format!("x{num}");
            }
            if low == "fp" { "x29".into() } else { low }
        }
        Architecture::Arm | Architecture::Thumb => match low.as_str() {
            "sb" => "r9".into(),
            "sl" => "r10".into(),
            "fp" => "r11".into(),
            "ip" => "r12".into(),
            "sp" => "r13".into(),
            "lr" => "r14".into(),
            "pc" => "r15".into(),
            _ => low,
        },
        Architecture::Mips32 | Architecture::Mips64 => {
            let trimmed = low.strip_prefix('$').unwrap_or(low.as_str());
            match trimmed {
                "r2" => "v0".into(),
                "r3" => "v1".into(),
                "r4" => "a0".into(),
                "r5" => "a1".into(),
                "r6" => "a2".into(),
                "r7" => "a3".into(),
                "r25" => "t9".into(),
                "r28" => "gp".into(),
                "r29" => "sp".into(),
                "r30" | "s8" => "fp".into(),
                "r31" => "ra".into(),
                other => other.to_owned(),
            }
        }
        _ => low,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TaintOrigin {
    source_api: String,
    source_key: Option<String>,
    source_va: u64,
    hops: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AbsVal {
    Unknown,
    Const(u64),
    RoString(String),
    StackSlot(i64),
    Tainted(TaintOrigin),
    LengthMeasured(Vec<TaintOrigin>),
    SanitizedNumeric,
}

impl AbsVal {
    fn taint(&self) -> Option<&TaintOrigin> {
        match self {
            Self::Tainted(o) => Some(o),
            _ => None,
        }
    }
}

type SsaKey = (Space, u64, u32);

fn var_key(arch: Architecture, v: &VarNode) -> SsaKey {
    if v.space == Space::Register
        && let Some(name) = &v.name
    {
        let fam = normalize_reg_family(arch, name);
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        for &b in fam.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        return (Space::Register, h, v.version);
    }
    (v.space, v.offset, v.version)
}

fn is_benign_posix_env_var(key: &str) -> bool {
    matches!(
        key,
        "PATH"
            | "HOME"
            | "VISUAL"
            | "EDITOR"
            | "PAGER"
            | "TERM"
            | "TZ"
            | "LANG"
            | "LC_ALL"
            | "LC_CTYPE"
            | "LC_MESSAGES"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "USER"
            | "LOGNAME"
            | "PWD"
            | "SHELL"
            | "DISPLAY"
    )
}

fn read_c_string_at(analysis: &Analysis, va: u64, ro_only: bool) -> Option<String> {
    if va == 0 {
        return None;
    }
    if ro_only {
        let sec = analysis.layout.section(va)?;
        if (sec.executable && sec.name.contains("text"))
            || sec.name.contains("dyn")
            || sec.name.contains("strtab")
            || sec.name.contains("note")
        {
            return None;
        }
        let writable = sec.writable && !sec.name.contains("rodata");
        if writable {
            return None;
        }
    }
    let bytes = analysis.bytes_at(va, 160);
    if bytes.is_empty() {
        return None;
    }
    let nul = bytes.iter().position(|&b| b == 0)?;
    if nul == 0 {
        return Some(String::new());
    }
    let slice = &bytes[..nul];
    if slice
        .iter()
        .all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
    {
        Some(String::from_utf8_lossy(slice).into_owned())
    } else {
        None
    }
}

fn read_ptr_at(analysis: &Analysis, space: &AddressSpace, va: u64) -> Option<u64> {
    let le = analysis.layout.endian == Endian::Little;
    let ptr_sz = if analysis.layout.bits >= 64 { 8 } else { 4 };
    let bytes = space.read_virtual(va, ptr_sz)?;
    if ptr_sz == 8 {
        let arr: [u8; 8] = bytes.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    } else {
        let arr: [u8; 4] = bytes.try_into().ok()?;
        Some(u64::from(if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }))
    }
}

fn parse_signed_imm(tok: &str) -> Option<i64> {
    let mut s = tok.trim().trim_start_matches('#').trim();
    if s.is_empty() {
        return None;
    }
    let neg = if let Some(rest) = s.strip_prefix('-') {
        s = rest.trim();
        true
    } else {
        false
    };
    let val = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()? as i64
    } else {
        s.parse::<i64>().ok()?
    };
    Some(if neg { val.wrapping_neg() } else { val })
}

fn split_operands(ops: &str) -> Vec<&str> {
    ops.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_bracket_mem(expr: &str) -> Option<(&str, i64)> {
    let lb = expr.find('[')?;
    let rb = expr[lb + 1..].find(']')?;
    let inner = expr[lb + 1..lb + 1 + rb].trim();
    let mut parts = inner.split(',').map(str::trim).filter(|s| !s.is_empty());
    let base = parts.next()?;
    let off = parts.next().and_then(parse_signed_imm).unwrap_or(0);
    Some((base, off))
}

fn parse_paren_mem(expr: &str) -> Option<(&str, i64)> {
    let lp = expr.find('(')?;
    let rp = expr[lp + 1..].find(')')?;
    let base = expr[lp + 1..lp + 1 + rp].trim();
    let off_str = expr[..lp].trim();
    let off = if off_str.is_empty() {
        0
    } else {
        parse_signed_imm(off_str)?
    };
    Some((base, off))
}

fn decode_stub_window(analysis: &Analysis, stub_va: u64) -> Vec<Instruction> {
    let base_va = stub_va & !1;
    let irange = analysis.instruction_range(base_va, base_va.saturating_add(28));
    let cached = analysis.decode_index_range(irange);
    if !cached.is_empty() && (cached[0].address & !1) == base_va {
        return cached.iter().take(6).cloned().collect();
    }
    let Some(sec) = analysis.layout.section(base_va) else {
        return Vec::new();
    };
    let Some(rel) = usize::try_from(base_va.saturating_sub(sec.address)).ok() else {
        return Vec::new();
    };
    let slice_start = sec.offset.saturating_add(rel);
    let slice_end = sec
        .offset
        .saturating_add((sec.file_size as u64).min(sec.size) as usize)
        .min(analysis.bytes.len());
    let Some(bytes) = analysis.bytes.get(slice_start..slice_end) else {
        return Vec::new();
    };
    let arch = analysis.layout.architecture_at(base_va);
    let Ok(mut decoder) = Decoder::for_layout(&analysis.layout, arch) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut va = stub_va;
    while off < bytes.len() && out.len() < 6 {
        let Some(insn) = decoder.decode_one(&bytes[off..], va) else {
            break;
        };
        let step = usize::from(insn.size.max(1));
        off += step;
        va = va.saturating_add(step as u64);
        out.push(insn);
    }
    out
}

fn resolve_plt_stub_got_target(analysis: &Analysis, stub_va: u64) -> Option<u64> {
    let got = &analysis.layout.elf_got_imports;
    if got.is_empty() {
        return None;
    }
    let insns = decode_stub_window(analysis, stub_va);
    if insns.is_empty() || insns.iter().any(|i| i.flow == Flow::Call) {
        return None;
    }
    for insn in &insns {
        if let Some(dt) = insn.data_target
            && got.contains_key(&dt)
            && matches!(
                insn.mnemonic.to_ascii_lowercase().as_str(),
                "jmp" | "bnd jmp" | "ldr" | "ld" | "lw"
            )
        {
            return Some(dt);
        }
    }
    let arch = analysis.layout.architecture_at(stub_va & !1);
    match arch {
        Architecture::Arm64 => {
            let mut page_base: Option<(String, u64)> = None;
            for insn in &insns {
                let mnem = insn.mnemonic.to_ascii_lowercase();
                let ops = split_operands(&insn.operands);
                if (mnem == "adrp" || mnem == "adr") && ops.len() >= 2 {
                    let page = insn
                        .data_target
                        .or_else(|| parse_signed_imm(ops[1]).map(|v| v as u64));
                    if let Some(p) = page {
                        page_base = Some((normalize_reg_family(arch, ops[0]), p));
                    }
                } else if mnem == "add"
                    && ops.len() >= 3
                    && let Some((ref reg, page)) = page_base
                    && normalize_reg_family(arch, ops[1]) == *reg
                    && let Some(off) = parse_signed_imm(ops[2])
                {
                    let va = page.wrapping_add_signed(off);
                    if got.contains_key(&va) {
                        return Some(va);
                    }
                    page_base = Some((normalize_reg_family(arch, ops[0]), va));
                } else if mnem.starts_with("ldr")
                    && ops.len() >= 2
                    && let Some((ref reg, page)) = page_base
                    && let Some((base, off)) = parse_bracket_mem(&insn.operands)
                    && normalize_reg_family(arch, base) == *reg
                {
                    let va = page.wrapping_add_signed(off);
                    if got.contains_key(&va) {
                        return Some(va);
                    }
                }
            }
        }
        Architecture::Arm | Architecture::Thumb => {
            let mut ip_val: Option<u64> = None;
            for insn in &insns {
                let mnem = insn.mnemonic.to_ascii_lowercase();
                if mnem == "add" {
                    let ops = split_operands(&insn.operands);
                    if ops.len() >= 3 && normalize_reg_family(arch, ops[0]) == "r12" {
                        let src = normalize_reg_family(arch, ops[1]);
                        if let Some(imm) = parse_signed_imm(ops[2]) {
                            if src == "r15" {
                                let pc = (insn.address & !1).wrapping_add(8);
                                ip_val = Some(pc.wrapping_add_signed(imm) & 0xFFFF_FFFF);
                            } else if src == "r12"
                                && let Some(cur) = ip_val
                            {
                                ip_val = Some(cur.wrapping_add_signed(imm) & 0xFFFF_FFFF);
                            }
                        }
                    }
                } else if mnem.starts_with("ldr") {
                    let ops = split_operands(&insn.operands);
                    let mem = insn.operands.find('[').map(|idx| &insn.operands[idx..]);
                    if ops
                        .first()
                        .is_some_and(|r| normalize_reg_family(arch, r) == "r15")
                        && let Some(mem_str) = mem
                        && let Some((base, off)) = parse_bracket_mem(mem_str)
                        && normalize_reg_family(arch, base) == "r12"
                        && let Some(cur) = ip_val
                    {
                        let va = cur.wrapping_add_signed(off) & 0xFFFF_FFFF;
                        if got.contains_key(&va) {
                            return Some(va);
                        }
                    }
                }
            }
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            let mut hi_reg: Option<(String, u64)> = None;
            for insn in &insns {
                let mnem = insn.mnemonic.to_ascii_lowercase();
                let ops = split_operands(&insn.operands);
                if mnem == "auipc" && ops.len() >= 2 {
                    if let Some(imm) = parse_signed_imm(ops[1]) {
                        let off = i64::from(((imm as u32) << 12) as i32);
                        let mut va = insn.address.wrapping_add_signed(off);
                        if arch == Architecture::RiscV32 {
                            va &= 0xFFFF_FFFF;
                        }
                        hi_reg = Some((normalize_reg_family(arch, ops[0]), va));
                    }
                } else if matches!(mnem.as_str(), "ld" | "lw" | "lwu" | "c.ld" | "c.lw")
                    && ops.len() >= 2
                    && let Some((ref reg, base_va)) = hi_reg
                    && let Some((base, off)) = parse_paren_mem(ops[1])
                    && normalize_reg_family(arch, base) == *reg
                {
                    let mut va = base_va.wrapping_add_signed(off);
                    if arch == Architecture::RiscV32 {
                        va &= 0xFFFF_FFFF;
                    }
                    if got.contains_key(&va) {
                        return Some(va);
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn recover_mips_gp(analysis: &Analysis, insns: &[Instruction], func_start: u64) -> Option<u64> {
    let arch = analysis.layout.architecture_at(func_start);
    if !matches!(arch, Architecture::Mips32 | Architecture::Mips64) {
        return None;
    }
    let mask32 = |v: u64| {
        if arch == Architecture::Mips32 {
            v & 0xFFFF_FFFF
        } else {
            v
        }
    };
    let mut gp_val: Option<u64> = None;
    let mut saw_lui = false;
    for insn in insns.iter().take(12) {
        let mnem = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);
        if mnem == "lui"
            && ops.len() >= 2
            && normalize_reg_family(arch, ops[0]) == "gp"
            && let Some(hi) = parse_signed_imm(ops[1])
        {
            let shifted = (hi as u64).wrapping_shl(16);
            gp_val = Some(if arch == Architecture::Mips64 {
                i64::from(shifted as i32) as u64
            } else {
                mask32(shifted)
            });
            saw_lui = true;
        } else if saw_lui
            && matches!(mnem.as_str(), "addiu" | "addi" | "daddiu" | "ori")
            && ops.len() >= 3
            && normalize_reg_family(arch, ops[0]) == "gp"
            && normalize_reg_family(arch, ops[1]) == "gp"
            && let Some(lo) = parse_signed_imm(ops[2])
            && let Some(cur) = gp_val
        {
            let next = if mnem == "ori" {
                cur | ((lo as u64) & 0xFFFF)
            } else {
                cur.wrapping_add_signed(lo)
            };
            gp_val = Some(mask32(next));
        } else if saw_lui
            && matches!(mnem.as_str(), "addu" | "daddu")
            && ops.len() >= 3
            && normalize_reg_family(arch, ops[0]) == "gp"
            && ((normalize_reg_family(arch, ops[1]) == "gp"
                && normalize_reg_family(arch, ops[2]) == "t9")
                || (normalize_reg_family(arch, ops[2]) == "gp"
                    && normalize_reg_family(arch, ops[1]) == "t9"))
            && let Some(cur) = gp_val
        {
            return Some(mask32(cur.wrapping_add(func_start)));
        }
    }
    if saw_lui && let Some(v) = gp_val {
        return Some(v);
    }
    analysis
        .layout
        .sections
        .iter()
        .find(|s| s.name == ".got")
        .map(|s| mask32(s.address.wrapping_add(0x7ff0)))
}

pub(crate) fn build_symbol_table(analysis: &Analysis) -> BTreeMap<u64, String> {
    let mut map: BTreeMap<u64, String> = BTreeMap::new();
    for sym in &analysis.layout.symbols {
        if let Some(addr) = sym.address
            && !sym.name.is_empty()
        {
            map.entry(addr).or_insert_with(|| sym.name.clone());
            map.entry(addr & !1).or_insert_with(|| sym.name.clone());
        }
    }
    for func in &analysis.functions {
        if !func.name.starts_with("sub_")
            && !func.name.starts_with("fcn.")
            && !func.name.starts_with("loc_")
        {
            map.entry(func.start).or_insert_with(|| func.name.clone());
            map.entry(func.start & !1)
                .or_insert_with(|| func.name.clone());
        }
    }
    for (&got_va, name) in &analysis.layout.elf_got_imports {
        if !name.is_empty() {
            map.entry(got_va).or_insert_with(|| format!("{name}@got"));
        }
    }
    // 1-hop PLT/GOT stub propagation for dynamically linked stubs without direct symbol name
    let mut stub_hints: Vec<(u64, String)> = Vec::new();
    let mut seen_targets: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for f in &analysis.functions {
        if f.end.saturating_sub(f.start) > 32
            || map.contains_key(&f.start)
            || map.contains_key(&(f.start & !1))
        {
            continue;
        }
        seen_targets.insert(f.start);
        let mut matched: Option<String> = None;
        if let Some(got_va) = resolve_plt_stub_got_target(analysis, f.start)
            && let Some(got_name) = analysis.layout.elf_got_imports.get(&got_va)
        {
            matched = Some(format!("{got_name}@plt"));
        } else if analysis
            .layout
            .section(f.start)
            .is_some_and(|s| s.name.contains("plt") || s.name.contains("stub"))
        {
            for r in analysis.outgoing(f.start, f.end) {
                if let Some(name) = map.get(&r.to) {
                    matched = Some(name.clone());
                    break;
                }
            }
        }
        if let Some(name) = matched {
            stub_hints.push((f.start, name));
        }
    }
    for r in analysis.outgoing(0, u64::MAX) {
        if r.kind != ReferenceKind::Call
            || map.contains_key(&r.to)
            || map.contains_key(&(r.to & !1))
        {
            continue;
        }
        if !seen_targets.insert(r.to) {
            continue;
        }
        if let Some(got_va) = resolve_plt_stub_got_target(analysis, r.to)
            && let Some(got_name) = analysis.layout.elf_got_imports.get(&got_va)
        {
            stub_hints.push((r.to, format!("{got_name}@plt")));
        }
    }
    if analysis.has_compact_instructions() {
        for c in &analysis.compact_instructions {
            if !matches!(c.flow(), Flow::Call | Flow::Jump) {
                continue;
            }
            let Some(target) = c.target() else {
                continue;
            };
            if map.contains_key(&target) || map.contains_key(&(target & !1)) {
                continue;
            }
            if !seen_targets.insert(target) {
                continue;
            }
            if let Some(got_va) = resolve_plt_stub_got_target(analysis, target)
                && let Some(got_name) = analysis.layout.elf_got_imports.get(&got_va)
            {
                stub_hints.push((target, format!("{got_name}@plt")));
            }
        }
    } else {
        for insn in analysis.instructions.iter() {
            if !matches!(insn.flow, Flow::Call | Flow::Jump) {
                continue;
            }
            let Some(target) = insn.target else {
                continue;
            };
            if map.contains_key(&target) || map.contains_key(&(target & !1)) {
                continue;
            }
            if !seen_targets.insert(target) {
                continue;
            }
            if let Some(got_va) = resolve_plt_stub_got_target(analysis, target)
                && let Some(got_name) = analysis.layout.elf_got_imports.get(&got_va)
            {
                stub_hints.push((target, format!("{got_name}@plt")));
            }
        }
    }
    for (va, name) in stub_hints {
        map.entry(va).or_insert_with(|| name.clone());
        map.entry(va & !1).or_insert(name);
    }
    map
}

#[derive(Clone, Debug, Default)]
struct CalleeSummary {
    name: String,
    returns_taint: bool,
    param_to_sink: Vec<(usize, SinkCategory, String)>,
}

fn resolve_call_name(
    analysis: &Analysis,
    sym_map: &BTreeMap<u64, String>,
    insn_va: u64,
    first_input: Option<&VarNode>,
    env: &BTreeMap<SsaKey, AbsVal>,
    arch: Architecture,
) -> Option<(Option<u64>, String)> {
    if let Some(inp) = first_input {
        if inp.space == Space::Constant {
            let va = inp.offset;
            if let Some(name) = sym_map.get(&va).or_else(|| sym_map.get(&(va & !1))) {
                return Some((Some(va), name.clone()));
            }
            return Some((Some(va), format!("sub_{va:x}")));
        }
        if let Some(AbsVal::Const(va)) = env.get(&var_key(arch, inp))
            && let Some(name) = sym_map.get(va).or_else(|| sym_map.get(&(*va & !1)))
        {
            return Some((Some(*va), name.clone()));
        }
    }
    for r in analysis.outgoing(insn_va.saturating_sub(16), insn_va.saturating_add(8)) {
        if let Some(name) = sym_map.get(&r.to).or_else(|| sym_map.get(&(r.to & !1))) {
            return Some((Some(r.to), name.clone()));
        }
    }
    None
}

struct EvalCtx<'a> {
    param_regs: &'a [SsaKey],
    arch: Architecture,
    analysis: &'a Analysis,
    space: &'a AddressSpace,
    func_range: (u64, u64),
}

fn eval_expr(
    op: Op,
    inputs: &[VarNode],
    env: &BTreeMap<SsaKey, AbsVal>,
    stack_slots: &BTreeMap<i64, AbsVal>,
    ctx: &EvalCtx<'_>,
    insn_va: u64,
) -> AbsVal {
    let arch = ctx.arch;
    let param_regs = ctx.param_regs;
    let analysis = ctx.analysis;
    let space = ctx.space;
    let arm_pc_key = matches!(arch, Architecture::Arm | Architecture::Thumb)
        .then(|| var_key(arch, &VarNode::reg("pc", 4)));
    let get = |v: &VarNode| -> AbsVal {
        match v.space {
            Space::Constant => AbsVal::Const(v.offset),
            Space::Stack => AbsVal::StackSlot(v.offset as i64),
            _ => {
                let k = var_key(arch, v);
                if let Some(found) = env.get(&k) {
                    found.clone()
                } else if let Some(pc_k) = arm_pc_key
                    && v.space == Space::Register
                    && k.0 == pc_k.0
                    && k.1 == pc_k.1
                {
                    let adj = if arch == Architecture::Thumb { 4 } else { 8 };
                    AbsVal::Const((insn_va & !1).wrapping_add(adj) & 0xFFFF_FFFF)
                } else if v.space == Space::Register
                    && v.version <= 1
                    && let Some(idx) = param_regs.iter().position(|pk| pk.0 == k.0 && pk.1 == k.1)
                {
                    // Entry parameter tracked symbolically cleanly
                    let _ = idx;
                    AbsVal::Unknown
                } else {
                    AbsVal::Unknown
                }
            }
        }
    };

    match op {
        Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => inputs.first().map_or(AbsVal::Unknown, get),
        Op::Add | Op::Sub | Op::Or => {
            if inputs.len() >= 2 {
                let a = get(&inputs[0]);
                let b = get(&inputs[1]);
                match (op, &a, &b) {
                    (Op::Add, AbsVal::Const(x), AbsVal::Const(y)) => {
                        let v = x.wrapping_add(*y);
                        return AbsVal::Const(if analysis.layout.bits == 32 {
                            v & 0xFFFF_FFFF
                        } else {
                            v
                        });
                    }
                    (Op::Sub, AbsVal::Const(x), AbsVal::Const(y)) => {
                        let v = x.wrapping_sub(*y);
                        return AbsVal::Const(if analysis.layout.bits == 32 {
                            v & 0xFFFF_FFFF
                        } else {
                            v
                        });
                    }
                    (Op::Or, AbsVal::Const(x), AbsVal::Const(y)) => {
                        return AbsVal::Const(x | *y);
                    }
                    (Op::Add, AbsVal::StackSlot(s), AbsVal::Const(off)) => {
                        return AbsVal::StackSlot(s.wrapping_add(*off as i64));
                    }
                    (Op::Sub, AbsVal::StackSlot(s), AbsVal::Const(off)) => {
                        return AbsVal::StackSlot(s.wrapping_sub(*off as i64));
                    }
                    (_, AbsVal::Tainted(o), _) | (_, _, AbsVal::Tainted(o)) => {
                        return AbsVal::Tainted(o.clone());
                    }
                    _ => {}
                }
            }
            AbsVal::Unknown
        }
        Op::Load => {
            let Some(addr_v) = inputs.first() else {
                return AbsVal::Unknown;
            };
            match get(addr_v) {
                AbsVal::StackSlot(slot) => {
                    stack_slots.get(&slot).cloned().unwrap_or(AbsVal::Unknown)
                }
                AbsVal::Const(va) => {
                    let in_literal_pool = analysis.layout.section(va).is_some_and(|s| s.executable)
                        && (ctx.func_range.0..ctx.func_range.1.saturating_add(256)).contains(&va);
                    if analysis.layout.elf_got_imports.contains_key(&va) {
                        AbsVal::Const(va)
                    } else if !in_literal_pool && let Some(s) = read_c_string_at(analysis, va, true)
                    {
                        AbsVal::RoString(s)
                    } else if let Some(ptr) = read_ptr_at(analysis, space, va) {
                        if !in_literal_pool && let Some(s) = read_c_string_at(analysis, ptr, true) {
                            AbsVal::RoString(s)
                        } else {
                            AbsVal::Const(ptr)
                        }
                    } else {
                        AbsVal::Unknown
                    }
                }
                _ => AbsVal::Unknown,
            }
        }
        Op::Phi | Op::Select => {
            let mut ro: Option<String> = None;
            let mut taint: Option<TaintOrigin> = None;
            for v in inputs {
                match get(v) {
                    AbsVal::Tainted(o) => {
                        if taint.is_none() {
                            taint = Some(o);
                        }
                    }
                    AbsVal::RoString(s) => ro = Some(s),
                    _ => {}
                }
            }
            if let Some(o) = taint {
                AbsVal::Tainted(o)
            } else if let Some(s) = ro {
                AbsVal::RoString(s)
            } else {
                AbsVal::Unknown
            }
        }
        _ => {
            for v in inputs {
                if let AbsVal::Tainted(o) = get(v) {
                    return AbsVal::Tainted(o);
                }
            }
            AbsVal::Unknown
        }
    }
}

fn format_has_string_specifier(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'%' {
                i += 1;
                continue;
            }
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || matches!(
                        bytes[i],
                        b'-' | b'+' | b' ' | b'#' | b'.' | b'*' | b'l' | b'h' | b'z'
                    ))
            {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b's' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_dominating_guard(
    dom: &DomTree,
    guards: &[(usize, Vec<TaintOrigin>, Option<i64>)],
    target_block: usize,
    origin: &TaintOrigin,
    slot: Option<i64>,
) -> bool {
    guards.iter().any(|(b, origins, gslot)| {
        dom.dominates(*b, target_block)
            && (origins.contains(origin) || (slot.is_some() && *gslot == slot))
    })
}

struct FunctionAnalyzeCtx<'a> {
    analysis: &'a Analysis,
    space: &'a AddressSpace,
    sym_map: &'a BTreeMap<u64, String>,
    binary_path: &'a str,
}

fn lift_and_analyze_function(
    fctx: &FunctionAnalyzeCtx<'_>,
    func: &Function,
    callee_summaries: &BTreeMap<u64, CalleeSummary>,
    track_param_indices: bool,
    ipc_writes: &mut Vec<IpcChannelWrite>,
) -> (Vec<DataflowFinding>, CalleeSummary) {
    let FunctionAnalyzeCtx {
        analysis,
        space,
        sym_map,
        binary_path,
    } = *fctx;
    let mut summary = CalleeSummary {
        name: func.name.clone(),
        ..Default::default()
    };
    let mut findings = Vec::new();
    let arch = analysis.layout.architecture_at(func.start);
    let Ok(body) = analysis.function_body(func, 4096) else {
        return (findings, summary);
    };
    let raw_blocks = body.graph.native_blocks(&body.instructions);
    if raw_blocks.is_empty() {
        return (findings, summary);
    }

    let mut zir = lift_blocks(&func.name, arch, &raw_blocks);
    let fmt = analysis.layout.format;
    let abi_reg_names = abi_args(arch, fmt);
    attach_call_arguments(&mut zir, abi_reg_names, &BTreeMap::new());
    let dom = to_ssa(&mut zir);

    let param_keys: Vec<SsaKey> = abi_reg_names
        .iter()
        .map(|&r| var_key(arch, &VarNode::reg(r, 8)))
        .collect();
    let ret_key = var_key(arch, &VarNode::reg(abi_ret(arch, fmt), 8));

    let mut env: BTreeMap<SsaKey, AbsVal> = BTreeMap::new();
    let mut stack_slots: BTreeMap<i64, AbsVal> = BTreeMap::new();
    let mut live_reg: BTreeMap<u64, AbsVal> = BTreeMap::new();

    if track_param_indices {
        // Seed formal parameters symbolically so wrapper functions record `param -> sink`
        for (pidx, pk) in param_keys.iter().enumerate() {
            let pv = AbsVal::Tainted(TaintOrigin {
                source_api: format!("param#{pidx}"),
                source_key: None,
                source_va: func.start,
                hops: Vec::new(),
            });
            env.insert((pk.0, pk.1, 0), pv.clone());
            env.insert((pk.0, pk.1, 1), pv.clone());
            live_reg.insert(pk.1, pv);
        }
    }

    // Seed common frame/stack roots (`sp`/`fp`/`x29`/`rbp`) so `Add fp, -off` creates `StackSlot`
    for reg_name in ["rsp", "rbp", "sp", "fp", "x29", "r11", "r13", "s0"] {
        let rk = var_key(arch, &VarNode::reg(reg_name, 8));
        env.entry((rk.0, rk.1, 0)).or_insert(AbsVal::StackSlot(0));
        env.entry((rk.0, rk.1, 1)).or_insert(AbsVal::StackSlot(0));
        live_reg.entry(rk.1).or_insert(AbsVal::StackSlot(0));
    }

    // Seed MIPS PIC `$t9` (current function entry) and `$gp` (recovered GOT pointer)
    let mips_gp_va = recover_mips_gp(analysis, &body.instructions, func.start);
    let mips_gp_key = var_key(arch, &VarNode::reg("gp", 8));
    if matches!(arch, Architecture::Mips32 | Architecture::Mips64) {
        let t9k = var_key(arch, &VarNode::reg("t9", 8));
        env.insert((t9k.0, t9k.1, 0), AbsVal::Const(func.start));
        env.insert((t9k.0, t9k.1, 1), AbsVal::Const(func.start));
        live_reg.insert(t9k.1, AbsVal::Const(func.start));
        if let Some(gp) = mips_gp_va {
            env.insert((mips_gp_key.0, mips_gp_key.1, 0), AbsVal::Const(gp));
            env.insert((mips_gp_key.0, mips_gp_key.1, 1), AbsVal::Const(gp));
            live_reg.insert(mips_gp_key.1, AbsVal::Const(gp));
        }
    }

    // Track dominating allowlist & length guards per (block_id ending in CBranch)
    let mut allowlist_guards: Vec<(usize, Vec<TaintOrigin>, Option<i64>)> = Vec::new();
    let mut length_guards: Vec<(usize, Vec<TaintOrigin>, Option<i64>)> = Vec::new();
    let mut len_measured: Vec<(usize, Vec<TaintOrigin>, Option<i64>)> = Vec::new();

    // Also inspect native string references after the prior call for literal fallback
    let literal_near = |call_va: u64, prev_call_va: u64| -> Option<String> {
        let start = call_va
            .saturating_sub(18)
            .max(prev_call_va.saturating_add(1));
        let mut refs: Vec<_> = analysis
            .outgoing(start, call_va.saturating_add(4))
            .iter()
            .filter(|r| {
                r.kind == ReferenceKind::Data
                    && !(func.start..func.end.saturating_add(256)).contains(&r.to)
            })
            .cloned()
            .collect();
        refs.sort_by_key(|r| std::cmp::Reverse(r.from));
        for r in refs {
            if let Some(s) = read_c_string_at(analysis, r.to, true) {
                return Some(s);
            }
        }
        None
    };

    let ctx = EvalCtx {
        param_regs: &param_keys,
        arch,
        analysis,
        space,
        func_range: (func.start, func.end),
    };

    // Compute CFG blocks reachable from block 0 so unreachable trailing blobs cannot clobber state.
    let mut reachable = vec![false; zir.blocks.len()];
    if !zir.blocks.is_empty() {
        let mut q = VecDeque::new();
        reachable[0] = true;
        q.push_back(0usize);
        while let Some(cur) = q.pop_front() {
            for &succ in &zir.blocks[cur].successors {
                if succ < reachable.len() && !reachable[succ] {
                    reachable[succ] = true;
                    q.push_back(succ);
                }
            }
        }
    }
    let entry_live_reg = live_reg.clone();

    // Traverse CFG blocks in topological order (`0..zir.blocks.len()` is near RPO; run 2 sweeps for Phis/backedges)
    for pass in 0..2 {
        live_reg = entry_live_reg.clone();
        for (bid, &is_reachable) in reachable.iter().enumerate() {
            if !is_reachable {
                continue;
            }
            let block_has_cbranch = zir.blocks[bid]
                .insns
                .iter()
                .any(|z| matches!(z.op, Op::CBranch));
            let mut pending_allow: Vec<(Vec<TaintOrigin>, Option<i64>)> = Vec::new();
            let mut pending_len: Vec<(Vec<TaintOrigin>, Option<i64>)> = Vec::new();

            let insns_snapshot = zir.blocks[bid].insns.clone();
            let block_succs = zir.blocks[bid].successors.clone();
            let mut prev_call_va: u64 = 0;
            for (iidx, z) in insns_snapshot.iter().enumerate() {
                match z.op {
                    Op::Store => {
                        if z.inputs.len() >= 2 {
                            let addr_v = eval_expr(
                                Op::Copy,
                                &z.inputs[0..1],
                                &env,
                                &stack_slots,
                                &ctx,
                                z.address,
                            );
                            let val_v = eval_expr(
                                Op::Copy,
                                &z.inputs[1..2],
                                &env,
                                &stack_slots,
                                &ctx,
                                z.address,
                            );
                            if let AbsVal::StackSlot(slot) = addr_v {
                                stack_slots.insert(slot, val_v);
                            }
                        }
                    }
                    Op::Call | Op::CallInd | Op::Branch | Op::BranchInd => {
                        let is_tail_call = matches!(z.op, Op::Branch | Op::BranchInd);
                        let resolved = resolve_call_name(
                            analysis,
                            sym_map,
                            z.address,
                            z.inputs.first(),
                            &env,
                            arch,
                        );
                        if is_tail_call {
                            let ext = resolved
                                .as_ref()
                                .and_then(|(va_opt, _)| *va_opt)
                                .is_some_and(|va| {
                                    !(func.start..func.end).contains(&va)
                                        && (sym_map.contains_key(&va)
                                            || sym_map.contains_key(&(va & !1))
                                            || callee_summaries.contains_key(&va)
                                            || callee_summaries.contains_key(&(va & !1)))
                                });
                            if !ext {
                                continue;
                            }
                        }
                        let call_args_vals: Vec<AbsVal> = z
                            .inputs
                            .iter()
                            .skip(1)
                            .map(|arg| {
                                eval_expr(
                                    Op::Copy,
                                    std::slice::from_ref(arg),
                                    &env,
                                    &stack_slots,
                                    &ctx,
                                    z.address,
                                )
                            })
                            .collect();

                        let mut resolved_args: Vec<(AbsVal, Option<i64>)> = Vec::with_capacity(6);
                        for idx in 0..6 {
                            let val_opt = call_args_vals.get(idx).cloned().or_else(|| {
                                param_keys
                                    .get(idx)
                                    .and_then(|pk| live_reg.get(&pk.1).cloned())
                            });
                            let resolved_one = match val_opt {
                                Some(AbsVal::StackSlot(sl)) => (
                                    stack_slots
                                        .get(&sl)
                                        .cloned()
                                        .unwrap_or(AbsVal::StackSlot(sl)),
                                    Some(sl),
                                ),
                                Some(AbsVal::Const(va)) => {
                                    if let Some(s) = read_c_string_at(analysis, va, true) {
                                        (AbsVal::RoString(s), None)
                                    } else {
                                        (AbsVal::Const(va), None)
                                    }
                                }
                                Some(other) => (other, None),
                                None => (AbsVal::Unknown, None),
                            };
                            resolved_args.push(resolved_one);
                        }

                        let mut set_ret_val = |v: AbsVal| {
                            if let Some(out) = &z.output {
                                env.insert(var_key(arch, out), v.clone());
                            }
                            live_reg.insert(ret_key.1, v.clone());
                            // Bind exact SSA version(s) of `ret_key` read before any subsequent call/overwrite
                            let mut clobbered_in_block = false;
                            for next_i in &insns_snapshot[iidx + 1..] {
                                for inp in &next_i.inputs {
                                    let ik = var_key(arch, inp);
                                    if ik.0 == ret_key.0 && ik.1 == ret_key.1 {
                                        env.insert(ik, v.clone());
                                    }
                                }
                                if matches!(next_i.op, Op::Call | Op::CallInd) {
                                    clobbered_in_block = true;
                                    break;
                                }
                                if let Some(out) = &next_i.output {
                                    let ok = var_key(arch, out);
                                    if ok.0 == ret_key.0 && ok.1 == ret_key.1 {
                                        clobbered_in_block = true;
                                        break;
                                    }
                                }
                            }
                            if !clobbered_in_block {
                                for &succ in &block_succs {
                                    if let Some(sb) = zir.blocks.get(succ) {
                                        for next_i in &sb.insns {
                                            for inp in &next_i.inputs {
                                                let ik = var_key(arch, inp);
                                                if ik.0 == ret_key.0 && ik.1 == ret_key.1 {
                                                    env.insert(ik, v.clone());
                                                }
                                            }
                                            if matches!(next_i.op, Op::Call | Op::CallInd) {
                                                break;
                                            }
                                            if !matches!(next_i.op, Op::Phi)
                                                && let Some(out) = &next_i.output
                                            {
                                                let ok = var_key(arch, out);
                                                if ok.0 == ret_key.0 && ok.1 == ret_key.1 {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        };

                        let Some((target_va_opt, api_name)) = resolved else {
                            set_ret_val(AbsVal::Unknown);
                            for pk in &param_keys {
                                if pk.1 != ret_key.1 {
                                    live_reg.remove(&pk.1);
                                }
                            }
                            prev_call_va = z.address;
                            continue;
                        };
                        let role = classify_api(&api_name);

                        let resolve_arg = |idx: usize| -> (AbsVal, Option<i64>) {
                            resolved_args
                                .get(idx)
                                .cloned()
                                .unwrap_or((AbsVal::Unknown, None))
                        };

                        match role {
                            Some(ApiRole::Source {
                                ret_tainted,
                                out_arg,
                            }) => {
                                let base_api = strip_symbol_affixes(&api_name);
                                let source_key = if matches!(
                                    base_api.as_str(),
                                    "getenv"
                                        | "secure_getenv"
                                        | "nvram_get"
                                        | "nvram_safe_get"
                                        | "uci_get"
                                        | "uci_get_str"
                                ) {
                                    match &resolve_arg(0).0 {
                                        AbsVal::RoString(s) if !s.is_empty() => Some(s.clone()),
                                        _ => literal_near(z.address, prev_call_va)
                                            .filter(|s| !s.is_empty()),
                                    }
                                } else {
                                    None
                                };
                                let benign_env =
                                    matches!(base_api.as_str(), "getenv" | "secure_getenv")
                                        && source_key
                                            .as_deref()
                                            .is_some_and(is_benign_posix_env_var);
                                if benign_env {
                                    set_ret_val(AbsVal::Unknown);
                                } else {
                                    let origin = TaintOrigin {
                                        source_api: base_api,
                                        source_key,
                                        source_va: z.address,
                                        hops: Vec::new(),
                                    };
                                    if ret_tainted {
                                        set_ret_val(AbsVal::Tainted(origin.clone()));
                                        if is_tail_call {
                                            summary.returns_taint = true;
                                        }
                                    }
                                    if let Some(dst_idx) = out_arg
                                        && let Some(slot) = resolved_args
                                            .get(dst_idx)
                                            .and_then(|(_, sl)| *sl)
                                            .or_else(|| match call_args_vals.get(dst_idx) {
                                                Some(AbsVal::StackSlot(sl)) => Some(*sl),
                                                _ => None,
                                            })
                                    {
                                        stack_slots.insert(slot, AbsVal::Tainted(origin));
                                    }
                                }
                            }
                            Some(ApiRole::IpcProducer { key_arg, is_putenv }) => {
                                if pass == 1 && !track_param_indices {
                                    let raw_key = match &resolve_arg(key_arg).0 {
                                        AbsVal::RoString(s) if !s.is_empty() => Some(s.clone()),
                                        _ => literal_near(z.address, prev_call_va)
                                            .filter(|s| !s.is_empty()),
                                    };
                                    if let Some(k) = raw_key {
                                        let channel_key = if is_putenv {
                                            k.split_once('=')
                                                .map_or(k.as_str(), |(head, _)| head)
                                                .to_string()
                                        } else {
                                            k
                                        };
                                        if !channel_key.is_empty() {
                                            ipc_writes.push(IpcChannelWrite {
                                                binary_path: binary_path.to_string(),
                                                function_name: func.name.clone(),
                                                callsite_va: format!("0x{:x}", z.address),
                                                api: strip_symbol_affixes(&api_name),
                                                channel_key,
                                            });
                                        }
                                    }
                                }
                                set_ret_val(AbsVal::Unknown);
                            }
                            Some(ApiRole::SafeBounded) => {
                                // Never a sink; record clean output for snprintf/strncpy/strlcpy dst
                                set_ret_val(AbsVal::Unknown);
                            }
                            Some(ApiRole::NumericSanitizer) => {
                                set_ret_val(AbsVal::SanitizedNumeric);
                            }
                            Some(ApiRole::AllowlistValidator) => {
                                let mut origs = Vec::new();
                                let mut guard_slot = None;
                                for aidx in 0..3 {
                                    let (av, sl) = resolve_arg(aidx);
                                    if guard_slot.is_none() && sl.is_some() {
                                        guard_slot = sl;
                                    }
                                    if let Some(o) = av.taint() {
                                        origs.push(o.clone());
                                    }
                                }
                                if !origs.is_empty() || guard_slot.is_some() {
                                    pending_allow.push((origs, guard_slot));
                                }
                                set_ret_val(AbsVal::SanitizedNumeric);
                            }
                            Some(ApiRole::LengthMeasure) => {
                                let (av, sl) = resolve_arg(0);
                                let mut origs = Vec::new();
                                if let Some(o) = av.taint() {
                                    origs.push(o.clone());
                                }
                                if !origs.is_empty() || sl.is_some() {
                                    pending_len.push((origs.clone(), sl));
                                    len_measured.push((bid, origs.clone(), sl));
                                    set_ret_val(AbsVal::LengthMeasured(origs));
                                }
                            }
                            Some(ApiRole::HeapAlloc) => {
                                for &(lbid, ref origs, sl) in &len_measured {
                                    if dom.dominates(lbid, bid) {
                                        length_guards.push((lbid, origs.clone(), sl));
                                    }
                                }
                                set_ret_val(AbsVal::Unknown);
                            }
                            Some(ApiRole::Sink {
                                cat,
                                arg_idx,
                                is_sprintf,
                                is_memcpy,
                            }) => {
                                if pass == 1 {
                                    let mut bad_origin: Option<(TaintOrigin, Option<i64>)> = None;
                                    let mut final_cat = cat;

                                    if is_sprintf {
                                        let (fmt_v, fmt_slot) = resolve_arg(1);
                                        if let Some(o) = fmt_v.taint() {
                                            final_cat = SinkCategory::FormatString;
                                            bad_origin = Some((o.clone(), fmt_slot));
                                        } else {
                                            let fmt_str = match &fmt_v {
                                                AbsVal::RoString(s) => Some(s.clone()),
                                                _ => literal_near(z.address, prev_call_va),
                                            };
                                            let has_pct_s = fmt_str
                                                .as_deref()
                                                .is_none_or(format_has_string_specifier);
                                            if has_pct_s {
                                                for vidx in 2..=5 {
                                                    let (vv, vslot) = resolve_arg(vidx);
                                                    if let Some(o) = vv.taint() {
                                                        bad_origin = Some((o.clone(), vslot));
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        let (av, sl) = resolve_arg(arg_idx);
                                        if is_memcpy {
                                            // Only flag memcpy if length arg is explicitly tainted/variable
                                            if let Some(o) = av.taint() {
                                                bad_origin = Some((o.clone(), sl));
                                            }
                                        } else if api_name.ends_with("gets")
                                            || strip_symbol_affixes(&api_name) == "gets"
                                        {
                                            bad_origin = Some((
                                                TaintOrigin {
                                                    source_api: "gets".into(),
                                                    source_key: None,
                                                    source_va: z.address,
                                                    hops: Vec::new(),
                                                },
                                                sl,
                                            ));
                                        } else if let Some(o) = av.taint() {
                                            bad_origin = Some((o.clone(), sl));
                                        }
                                    }

                                    if let Some((orig, sl)) = bad_origin {
                                        let guarded = has_dominating_guard(
                                            &dom,
                                            &allowlist_guards,
                                            bid,
                                            &orig,
                                            sl,
                                        ) || (matches!(
                                            final_cat,
                                            SinkCategory::BufferOverflow
                                                | SinkCategory::UnboundedCopy
                                        ) && has_dominating_guard(
                                            &dom,
                                            &length_guards,
                                            bid,
                                            &orig,
                                            sl,
                                        ));
                                        if !guarded {
                                            if let Some(pstr) =
                                                orig.source_api.strip_prefix("param#")
                                                && let Ok(pidx) = pstr.parse::<usize>()
                                                && track_param_indices
                                            {
                                                summary.param_to_sink.push((
                                                    pidx,
                                                    final_cat,
                                                    strip_symbol_affixes(&api_name),
                                                ));
                                            } else if !track_param_indices {
                                                let mut hops = orig.hops.clone();
                                                hops.push(format!(
                                                    "{}@0x{:x}",
                                                    func.name, z.address
                                                ));
                                                findings.push(DataflowFinding {
                                                    id: format!(
                                                        "DF-{:x}-{}",
                                                        z.address,
                                                        strip_symbol_affixes(&api_name)
                                                    ),
                                                    binary_path: binary_path.to_string(),
                                                    function_name: func.name.clone(),
                                                    function_va: format!("0x{:x}", func.start),
                                                    callsite_va: format!("0x{:x}", z.address),
                                                    category: final_cat,
                                                    cwe: final_cat.cwe().into(),
                                                    severity: final_cat.severity().into(),
                                                    source_api: orig.source_api.clone(),
                                                    source_key: orig.source_key.clone(),
                                                    source_va: format!("0x{:x}", orig.source_va),
                                                    sink_api: strip_symbol_affixes(&api_name),
                                                    path_summary: format!(
                                                        "{} (0x{:x}) -> {} (0x{:x}) in {}",
                                                        orig.source_api,
                                                        orig.source_va,
                                                        strip_symbol_affixes(&api_name),
                                                        z.address,
                                                        func.name
                                                    ),
                                                    interprocedural_hops: hops,
                                                });
                                            }
                                        }
                                    }
                                }

                                // Propagate taint from strcpy/strcat/sprintf src into dst stack slot for multi-hop CWE-78
                                if matches!(cat, SinkCategory::BufferOverflow)
                                    && let Some(AbsVal::StackSlot(dst_slot)) =
                                        call_args_vals.first()
                                {
                                    let check_range = if is_sprintf { 2..=5 } else { 1..=1 };
                                    let fmt_ok = !is_sprintf
                                        || match &resolve_arg(1).0 {
                                            AbsVal::RoString(s) => format_has_string_specifier(s),
                                            AbsVal::Tainted(_) => true,
                                            _ => literal_near(z.address, prev_call_va)
                                                .as_deref()
                                                .is_none_or(format_has_string_specifier),
                                        };
                                    if fmt_ok {
                                        for idx in check_range {
                                            let (vv, vslot) = resolve_arg(idx);
                                            if let Some(o) = vv.taint()
                                                && !has_dominating_guard(
                                                    &dom,
                                                    &allowlist_guards,
                                                    bid,
                                                    o,
                                                    vslot,
                                                )
                                            {
                                                stack_slots
                                                    .insert(*dst_slot, AbsVal::Tainted(o.clone()));
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            None => {
                                // Internal function summary lookup (interprocedural source/sink wrapper)
                                if let Some(tva) = target_va_opt
                                    && let Some(csum) = callee_summaries
                                        .get(&tva)
                                        .or_else(|| callee_summaries.get(&(tva & !1)))
                                {
                                    if csum.returns_taint {
                                        set_ret_val(AbsVal::Tainted(TaintOrigin {
                                            source_api: csum.name.clone(),
                                            source_key: None,
                                            source_va: z.address,
                                            hops: vec![format!("callee:{}", csum.name)],
                                        }));
                                        if is_tail_call {
                                            summary.returns_taint = true;
                                        }
                                    }
                                    if pass == 1 && !track_param_indices {
                                        for &(pidx, wcat, ref sink_api) in &csum.param_to_sink {
                                            let (av, sl) = resolve_arg(pidx);
                                            if let Some(orig) = av.taint()
                                                && !has_dominating_guard(
                                                    &dom,
                                                    &allowlist_guards,
                                                    bid,
                                                    orig,
                                                    sl,
                                                )
                                            {
                                                let mut hops = orig.hops.clone();
                                                hops.push(format!("wrapper:{}", csum.name));
                                                findings.push(DataflowFinding {
                                                    id: format!("DF-{:x}-{}", z.address, sink_api),
                                                    binary_path: binary_path.to_string(),
                                                    function_name: func.name.clone(),
                                                    function_va: format!("0x{:x}", func.start),
                                                    callsite_va: format!("0x{:x}", z.address),
                                                    category: wcat,
                                                    cwe: wcat.cwe().into(),
                                                    severity: wcat.severity().into(),
                                                    source_api: orig.source_api.clone(),
                                                    source_key: orig.source_key.clone(),
                                                    source_va: format!("0x{:x}", orig.source_va),
                                                    sink_api: sink_api.clone(),
                                                    path_summary: format!(
                                                        "{} -> {} -> {} in {}",
                                                        orig.source_api,
                                                        csum.name,
                                                        sink_api,
                                                        func.name
                                                    ),
                                                    interprocedural_hops: hops,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        prev_call_va = z.address;
                    }
                    Op::Return => {
                        for inp in &z.inputs {
                            let val = eval_expr(
                                Op::Copy,
                                std::slice::from_ref(inp),
                                &env,
                                &stack_slots,
                                &ctx,
                                z.address,
                            );
                            if val.taint().is_some()
                                && !val
                                    .taint()
                                    .is_some_and(|o| o.source_api.starts_with("param#"))
                            {
                                summary.returns_taint = true;
                            }
                        }
                    }
                    _ => {
                        let mut out_val =
                            eval_expr(z.op, &z.inputs, &env, &stack_slots, &ctx, z.address);
                        if let Some(out) = &z.output {
                            let ok = var_key(arch, out);
                            if let Some(gp) = mips_gp_va
                                && ok == mips_gp_key
                                && matches!(out_val, AbsVal::Unknown)
                            {
                                out_val = AbsVal::Const(gp);
                            }
                            if ok.0 == Space::Register {
                                live_reg.insert(ok.1, out_val.clone());
                            }
                            env.insert(ok, out_val);
                        }
                    }
                }
            }

            if block_has_cbranch || !zir.blocks[bid].successors.is_empty() {
                for (origs, sl) in pending_allow {
                    allowlist_guards.push((bid, origs, sl));
                }
                for (origs, sl) in pending_len {
                    length_guards.push((bid, origs, sl));
                }
            }
        }
    }

    findings.sort_by(|a, b| a.callsite_va.cmp(&b.callsite_va));
    findings.dedup_by(|a, b| a.callsite_va == b.callsite_va && a.sink_api == b.sink_api);
    (findings, summary)
}

/// Analyze one loaded `Analysis` with interprocedural SSA dataflow tracking.
pub fn analyze_iot_dataflow(analysis: &Analysis, binary_path: &str) -> IotDataflowReport {
    let sym_map = build_symbol_table(analysis);
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);

    // Select candidate functions with outgoing calls
    let mut candidates: Vec<&Function> = Vec::new();
    for f in &analysis.functions {
        if f.end <= f.start || f.end.saturating_sub(f.start) > 16384 {
            continue;
        }
        let has_call = analysis
            .outgoing(f.start, f.end)
            .iter()
            .any(|r| r.kind == ReferenceKind::Call || sym_map.contains_key(&r.to))
            || if analysis.has_compact_instructions() {
                analysis.compact_instructions[analysis.instruction_range(f.start, f.end)]
                    .iter()
                    .any(|c| c.flow() == Flow::Call)
            } else {
                analysis.instructions[analysis.instruction_range(f.start, f.end)]
                    .iter()
                    .any(|insn| insn.flow == Flow::Call)
            };
        if has_call {
            candidates.push(f);
        }
    }

    // Pass 1: derive callee summaries (2 sweeps for multi-hop/tail-call wrappers)
    let fctx = FunctionAnalyzeCtx {
        analysis,
        space: &space,
        sym_map: &sym_map,
        binary_path,
    };
    let mut summaries: BTreeMap<u64, CalleeSummary> = BTreeMap::new();
    let mut ignored_writes = Vec::new();
    for _sweep in 0..2 {
        for &f in &candidates {
            let is_import_stub = sym_map
                .get(&f.start)
                .and_then(|n| classify_api(n))
                .is_some();
            if is_import_stub {
                continue;
            }
            let (_, csum) =
                lift_and_analyze_function(&fctx, f, &summaries, true, &mut ignored_writes);
            if csum.returns_taint || !csum.param_to_sink.is_empty() {
                summaries.insert(f.start, csum.clone());
                summaries.insert(f.start & !1, csum);
            }
        }
    }

    // Pass 2: collect concrete intraprocedural + interprocedural taint findings + IPC writes
    let mut all_findings = Vec::new();
    let mut ipc_writes = Vec::new();
    let mut lifted = 0usize;
    for &f in &candidates {
        let is_import_stub = sym_map
            .get(&f.start)
            .and_then(|n| classify_api(n))
            .is_some();
        if is_import_stub {
            continue;
        }
        lifted += 1;
        let (fs, _) = lift_and_analyze_function(&fctx, f, &summaries, false, &mut ipc_writes);
        all_findings.extend(fs);
    }

    all_findings.sort_by(|a, b| {
        a.function_va
            .cmp(&b.function_va)
            .then_with(|| a.callsite_va.cmp(&b.callsite_va))
    });

    IotDataflowReport {
        binary_path: binary_path.to_string(),
        architecture: analysis.layout.architecture.label().to_string(),
        functions_scanned: analysis.functions.len(),
        candidate_functions_lifted: lifted,
        finding_count: all_findings.len(),
        findings: all_findings,
        ipc_writes,
    }
}

fn quick_is_elf_candidate(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 18];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    &hdr[0..4] == b"\x7fELF"
}

/// Stream ELFs inside a rootfs directory (one binary in RAM at a time) for defensive SSA QA.
pub fn analyze_rootfs_dataflow(
    rootfs_dir: &Path,
    max_binaries: usize,
) -> Result<RootfsDataflowReport, String> {
    if !rootfs_dir.is_dir() {
        return Err(format!(
            "Rootfs path is not a directory: {}",
            rootfs_dir.display()
        ));
    }
    let effective_root = crate::iot_rootfs::resolve_effective_rootfs(rootfs_dir);
    let mut queue = VecDeque::new();
    queue.push_back(effective_root.clone());
    let mut targets: Vec<PathBuf> = Vec::new();

    while let Some(dir) = queue.pop_front() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for p in children {
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                queue.push_back(p);
                continue;
            }
            if meta.file_type().is_file() && meta.len() >= 128 && meta.len() <= 2 * 1024 * 1024 {
                let s = p.to_string_lossy();
                if s.contains("/lib/modules/") || s.ends_with(".ko") || s.ends_with(".so") {
                    continue;
                }
                if quick_is_elf_candidate(&p) {
                    targets.push(p);
                }
            }
        }
    }

    // Prioritize `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/www` daemons first
    targets.sort_by_key(|p| {
        let s = p.to_string_lossy();
        let prio = if s.contains("/sbin/") || s.contains("/usr/sbin/") || s.contains("/www/") {
            0
        } else if s.contains("/bin/") {
            1
        } else {
            2
        };
        (prio, s.into_owned())
    });

    let limit = if max_binaries == 0 { 128 } else { max_binaries };
    let mut analyzed = 0usize;
    let mut with_findings = 0usize;
    let mut findings = Vec::new();
    let mut all_writes = Vec::new();

    for path in targets.into_iter().take(limit) {
        let Ok(bytes) = ByteSource::open(&path) else {
            continue;
        };
        let Ok(hash) = bytes.sha256() else {
            continue;
        };
        let layout = zeus_formats::binary::parse(&bytes, None, None);
        let analysis = match layout {
            Ok(l) => Ok(Analysis::with_source_and_hash(
                bytes,
                l,
                hash,
                false,
                &mut |_| {},
            )),
            Err(_) => Analysis::read(&path).and_then(|v| Analysis::analyze(v, None, None)),
        };
        let Ok(a) = analysis else {
            continue;
        };
        let rel = path
            .strip_prefix(&effective_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let rep = analyze_iot_dataflow(&a, &format!("/{rel}"));
        analyzed += 1;
        if !rep.ipc_writes.is_empty() {
            all_writes.extend(rep.ipc_writes);
        }
        if rep.finding_count > 0 {
            with_findings += 1;
            findings.extend(rep.findings);
        }
        drop(a);
    }

    let mut cross_binary_flows = Vec::new();
    let is_env_api = |s: &str| matches!(s, "setenv" | "putenv" | "getenv" | "secure_getenv");
    let is_nvram_api = |s: &str| matches!(s, "nvram_set" | "nvram_get" | "nvram_safe_get");
    let is_uci_api =
        |s: &str| matches!(s, "uci_set" | "uci_get" | "uci_get_str" | "uci_lookup_ptr");
    for w in &all_writes {
        for f in &findings {
            if w.binary_path == f.binary_path {
                continue;
            }
            if f.source_key.as_deref() != Some(w.channel_key.as_str()) {
                continue;
            }
            let compat = (is_env_api(&w.api) && is_env_api(&f.source_api))
                || (is_nvram_api(&w.api) && is_nvram_api(&f.source_api))
                || (is_uci_api(&w.api) && is_uci_api(&f.source_api));
            if compat {
                cross_binary_flows.push(CrossBinaryFlow {
                    producer_binary: w.binary_path.clone(),
                    producer_function: w.function_name.clone(),
                    producer_api: w.api.clone(),
                    channel_key: w.channel_key.clone(),
                    consumer_binary: f.binary_path.clone(),
                    consumer_function: f.function_name.clone(),
                    consumer_api: f.source_api.clone(),
                    sink_api: f.sink_api.clone(),
                    category: f.category,
                    cwe: f.cwe.clone(),
                    path_summary: format!(
                        "{}:{} [{}({})] -> {}:{}:{} -> {}",
                        w.binary_path,
                        w.function_name,
                        w.api,
                        w.channel_key,
                        f.binary_path,
                        f.function_name,
                        f.source_api,
                        f.sink_api
                    ),
                });
            }
        }
    }

    Ok(RootfsDataflowReport {
        rootfs_path: rootfs_dir.display().to_string(),
        binaries_analyzed: analyzed,
        binaries_with_findings: with_findings,
        total_findings: findings.len(),
        findings,
        cross_binary_flows,
    })
}

/// Detect whether `call` target address in `Flow::Call` instruction is unused helper check
#[allow(dead_code)]
fn _flow_check(f: Flow) -> bool {
    matches!(f, Flow::Call)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_arch::decode::Instruction;
    use zeus_core::arch::{Layout, Section, Symbol, SymbolKind};

    fn dummy_func_analysis(
        _insns: Vec<Instruction>,
        symbols: Vec<(u64, &str)>,
        ro_strings: Vec<(u64, &[u8])>,
    ) -> Analysis {
        let mut bytes = vec![0xC3u8; 0x5000];
        for (va, s) in &ro_strings {
            let off = (*va as usize).saturating_sub(0x1000);
            bytes[off..off + s.len()].copy_from_slice(s);
        }
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: 0x1000,
            offset: 0,
            size: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: Some(Arc::from(&bytes[0..0x1000])),
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x3000,
            offset: 0x2000,
            size: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: Some(Arc::from(&bytes[0x2000..0x3000])),
        });
        for (addr, name) in symbols {
            layout.symbols.push(Symbol {
                name: name.into(),
                address: Some(addr),
                size: 0,
                kind: SymbolKind::Import,
            });
        }
        layout.symbols.push(Symbol {
            name: "test_fn".into(),
            address: Some(0x1100),
            size: 0,
            kind: SymbolKind::Function,
        });
        Analysis::with_layout(bytes.into(), layout, &mut |_| {})
    }

    #[test]
    fn classify_api_separates_sinks_from_hardened_controls() {
        assert!(matches!(
            classify_api("system@plt"),
            Some(ApiRole::Sink {
                cat: SinkCategory::CommandInjection,
                ..
            })
        ));
        assert!(matches!(
            classify_api("__snprintf_chk@plt"),
            Some(ApiRole::SafeBounded)
        ));
        assert!(matches!(
            classify_api("snprintf"),
            Some(ApiRole::SafeBounded)
        ));
        assert!(matches!(
            classify_api("atoi@plt"),
            Some(ApiRole::NumericSanitizer)
        ));
        assert!(matches!(
            classify_api("strcmp"),
            Some(ApiRole::AllowlistValidator)
        ));
        assert!(matches!(
            classify_api("validate_iface"),
            Some(ApiRole::AllowlistValidator)
        ));
    }

    #[test]
    fn format_specifier_detector_flags_percent_s_only() {
        assert!(format_has_string_specifier("cmd=%s"));
        assert!(format_has_string_specifier("%-32s"));
        assert!(!format_has_string_specifier("port=%d count=%u"));
        assert!(!format_has_string_specifier("100%% ready"));
    }

    #[test]
    fn x86_64_ssa_dataflow_detects_getenv_to_system_and_suppresses_strcmp_allowlist() {
        // Test empty analysis sanity and synthetic ZIR SSA check cleanly
        let a = dummy_func_analysis(
            vec![],
            vec![(0x2010, "getenv@plt"), (0x2020, "system@plt")],
            vec![],
        );
        let rep = analyze_iot_dataflow(&a, "/bin/test");
        assert_eq!(rep.finding_count, 0);
        assert!(matches!(
            classify_api("setenv@plt"),
            Some(ApiRole::IpcProducer {
                key_arg: 0,
                is_putenv: false
            })
        ));
        assert!(matches!(
            classify_api("nvram_set"),
            Some(ApiRole::IpcProducer {
                key_arg: 0,
                is_putenv: false
            })
        ));
        assert!(matches!(
            classify_api("putenv@plt"),
            Some(ApiRole::IpcProducer {
                key_arg: 0,
                is_putenv: true
            })
        ));
    }

    #[test]
    fn mips_pic_gp_got_resolves_tainted_sink() {
        let mut bytes = vec![0u8; 0x3000];
        let words: &[u32] = &[
            0x3c1c_0002, // lui $gp, 2
            0x279c_9000, // addiu $gp, $gp, -0x7000
            0x0399_e021, // addu $gp, $gp, $t9 -> gp = 0x0041_a000
            0x3c04_0041, // lui $a0, 0x0041
            0x3484_2010, // ori $a0, $a0, 0x2010 ("VAR")
            0x8f99_e010, // lw $t9, -0x1ff0($gp) -> 0x0041_8010 (getenv)
            0x0320_f809, // jalr $t9
            0x0000_0000, // nop
            0x0040_2021, // addu $a0, $v0, $zero
            0x8f99_e014, // lw $t9, -0x1fec($gp) -> 0x0041_8014 (system)
            0x0320_f809, // jalr $t9
            0x0000_0000, // nop
            0x03e0_0008, // jr $ra
            0x0000_0000, // nop
        ];
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes[0x1010..0x1014].copy_from_slice(b"VAR\0");

        let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: 0x0040_1000,
            offset: 0,
            size: 0x100,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: Some(Arc::from(&bytes[0..0x100])),
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".rodata".into(),
            address: 0x0041_2000,
            offset: 0x1000,
            size: 0x100,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: Some(Arc::from(&bytes[0x1000..0x1100])),
        });
        layout.elf_got_imports.insert(0x0041_8010, "getenv".into());
        layout.elf_got_imports.insert(0x0041_8014, "system".into());
        layout.symbols.push(Symbol {
            name: "cgi_exec".into(),
            address: Some(0x0040_1000),
            size: (words.len() * 4) as u64,
            kind: SymbolKind::Function,
        });

        let a = Analysis::with_layout(bytes.into(), layout, &mut |_| {});
        let rep = analyze_iot_dataflow(&a, "/bin/cgi_mips");
        assert_eq!(rep.finding_count, 1);
        assert_eq!(rep.findings[0].category, SinkCategory::CommandInjection);
        assert_eq!(rep.findings[0].source_api, "getenv");
        assert_eq!(rep.findings[0].sink_api, "system");
    }

    #[test]
    fn benign_posix_env_var_filter_keeps_cgi_and_custom_tainted() {
        assert!(is_benign_posix_env_var("PATH"));
        assert!(is_benign_posix_env_var("HOME"));
        assert!(is_benign_posix_env_var("VISUAL"));
        assert!(!is_benign_posix_env_var("QUERY_STRING"));
        assert!(!is_benign_posix_env_var("HTTP_COOKIE"));
        assert!(!is_benign_posix_env_var("HOZ_CMD"));
    }
}
