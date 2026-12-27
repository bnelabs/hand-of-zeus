#![forbid(unsafe_code)]

use crate::Analysis;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate};
use zeus_core::arch::{Architecture, Endian, Layout};
use zeus_firmware::{Qnx6FsReport, QnxIfsReport, parse_qnx_ifs, parse_qnx6fs};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxNoteSummary {
    pub name: String,
    pub note_type: u32,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxKercallStub {
    pub address: u64,
    pub kercall_num: u32,
    pub name: String,
    pub function_va: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxElfMetadata {
    pub binary_name: String,
    pub architecture: String,
    pub osabi: Option<u8>,
    pub is_qnx: bool,
    pub notes: Vec<QnxNoteSummary>,
    pub kercall_stubs: Vec<QnxKercallStub>,
    pub has_procmgr_ability: bool,
    pub function_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxHandlerSlot {
    pub slot_name: String,
    pub slot_index: usize,
    pub handler_va: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxMountPoint {
    pub binary_name: String,
    pub mount_path: String,
    pub attach_site_va: u64,
    pub attach_kind: String,
    pub io_funcs_va: Option<u64>,
    pub connect_funcs_va: Option<u64>,
    pub handlers: Vec<QnxHandlerSlot>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxDevctlCommand {
    pub binary_name: String,
    pub handler_va: u64,
    pub mount_path: Option<String>,
    pub dcmd_code: u32,
    pub compare_va: u64,
    pub has_client_info_check: bool,
    pub has_uid_or_ability_check: bool,
    pub forwards_to: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxIpcEdge {
    pub source_binary: String,
    pub source_va: u64,
    pub kind: String,
    pub target_path: Option<String>,
    pub target_binary: Option<String>,
    pub target_va: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxPpsEndpoint {
    pub binary_name: String,
    pub pps_path: String,
    pub role: String,
    pub ref_va: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxSecurityFinding {
    pub severity: String,
    pub category: String,
    pub binary_name: String,
    pub mount_path: Option<String>,
    pub handler_va: u64,
    pub dcmd_codes: Vec<u32>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxSummary {
    pub binaries_analyzed: usize,
    pub mount_count: usize,
    pub devctl_command_count: usize,
    pub ipc_edge_count: usize,
    pub pps_endpoint_count: usize,
    pub finding_count: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxReport {
    pub source_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifs: Option<QnxIfsReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qnx6fs: Option<Qnx6FsReport>,
    pub binaries: Vec<QnxElfMetadata>,
    pub mounts: Vec<QnxMountPoint>,
    pub devctl_commands: Vec<QnxDevctlCommand>,
    pub ipc_edges: Vec<QnxIpcEdge>,
    pub pps_endpoints: Vec<QnxPpsEndpoint>,
    pub findings: Vec<QnxSecurityFinding>,
    pub summary: QnxSummary,
}

fn qnx_kercall_name(num: u32) -> &'static str {
    match num {
        11 => "MsgSendv",
        12 => "MsgSendvnc",
        13 => "MsgError",
        14 => "MsgReceivev",
        15 => "MsgReplyv",
        16 => "MsgReadv",
        17 => "MsgWritev",
        18 => "MsgSendPulse",
        21 => "MsgDeliverEvent",
        33 => "ChannelCreate",
        35 => "ConnectAttach",
        36 => "ConnectDetach",
        39 => "ConnectClientInfo",
        41 => "ConnectFlags",
        47 => "SyncTypeCreate",
        _ => "kercall",
    }
}

fn decode_qnx_notes(layout: &Layout) -> Vec<QnxNoteSummary> {
    let mut out = Vec::new();
    let endian = layout.endian;
    let read_u32 = |b: &[u8], off: usize| -> Option<u32> {
        let arr: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
        Some(match endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        })
    };
    for note in &layout.elf_notes {
        let (kind, detail) = if note.name == "QNX" {
            match note.note_type {
                1 => (
                    "QNT_DEBUG_FULLPATH",
                    String::from_utf8_lossy(note.desc.split(|&b| b == 0).next().unwrap_or(&[]))
                        .into_owned(),
                ),
                2 => ("QNT_DEBUG_RELOC", format!("{} bytes", note.desc.len())),
                3 => {
                    let sz = read_u32(&note.desc, 0).unwrap_or(0);
                    let pre = read_u32(&note.desc, 4).unwrap_or(0);
                    (
                        "QNT_STACK",
                        format!("stack_size=0x{sz:x}, prealloc=0x{pre:x}"),
                    )
                }
                7 => ("QNT_CORE_SYSINFO", format!("{} bytes", note.desc.len())),
                8 => ("QNT_CORE_INFO", format!("{} bytes", note.desc.len())),
                9 => ("QNT_CORE_STATUS", format!("{} bytes", note.desc.len())),
                10 => ("QNT_CORE_GREG", format!("{} bytes", note.desc.len())),
                11 => ("QNT_CORE_FPREG", format!("{} bytes", note.desc.len())),
                12 => ("QNT_LINK_MAP", format!("{} bytes", note.desc.len())),
                other => ("QNT_UNKNOWN", format!("type={other}")),
            }
        } else {
            ("ELF_NOTE", format!("type={}", note.note_type))
        };
        out.push(QnxNoteSummary {
            name: note.name.clone(),
            note_type: note.note_type,
            kind: kind.to_owned(),
            detail,
        });
    }
    out
}

fn read_u32_layout(layout: &Layout, bytes: &[u8], va: u64) -> Option<u32> {
    let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
    let arr: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match layout.endian {
        Endian::Little => u32::from_le_bytes(arr),
        Endian::Big => u32::from_be_bytes(arr),
    })
}

fn read_u64_layout(layout: &Layout, bytes: &[u8], va: u64) -> Option<u64> {
    let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
    let arr: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(match layout.endian {
        Endian::Little => u64::from_le_bytes(arr),
        Endian::Big => u64::from_be_bytes(arr),
    })
}

fn is_exec_target(layout: &Layout, va: u64) -> bool {
    va != 0
        && layout
            .section(va)
            .is_some_and(|s| s.executable && layout.contains_file_address(s, va))
}

fn canon_arm64_reg(reg: &str) -> Option<usize> {
    let r = reg.trim().to_ascii_lowercase();
    if matches!(r.as_str(), "sp" | "xzr" | "wzr") {
        return None;
    }
    let idx = r
        .strip_prefix('x')
        .or_else(|| r.strip_prefix('w'))
        .and_then(|s| s.parse::<usize>().ok())?;
    (idx < 31).then_some(idx)
}

fn decode_all_instructions(analysis: &Analysis) -> Vec<Instruction> {
    if analysis.has_compact_instructions() {
        return analysis
            .decode_index_range(0..analysis.instruction_count())
            .into_owned();
    }
    let existing = analysis.instructions.as_slice();
    if !existing.is_empty() {
        return existing.to_vec();
    }
    let mut out = Vec::new();
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    for sec in &analysis.layout.sections {
        if !sec.executable || sec.file_size == 0 {
            continue;
        }
        let Ok(mut dec) = Decoder::for_layout(&analysis.layout, analysis.layout.architecture)
        else {
            continue;
        };
        let start = sec.offset;
        let end = start.saturating_add(sec.file_size).min(payload.len());
        if end > start {
            dec.section(&payload[start..end], sec.address, 250_000, &mut out);
        }
    }
    out.sort_by_key(|r| r.address);
    out
}

fn containing_fn_va(analysis: &Analysis, addr: u64) -> u64 {
    let idx = analysis.functions.partition_point(|f| f.start <= addr);
    if idx > 0 {
        let f = &analysis.functions[idx - 1];
        if addr < f.end || addr == f.start {
            return f.start;
        }
    }
    addr
}

fn parse_signed_imm(tok: &str) -> Option<i64> {
    let s = tok.trim().trim_start_matches('#').trim();
    if let Some(neg) = s.strip_prefix('-') {
        immediate(neg).map(|v| -(v as i64))
    } else {
        immediate(s).map(|v| v as i64)
    }
}

fn parse_mem_base_off(operands: &str) -> Option<(String, i64)> {
    let start = operands.find('[')?;
    let end = operands[start + 1..].find(']')? + start + 1;
    let inner = operands[start + 1..end].trim();
    if let Some((base, off_tok)) = inner.split_once(',') {
        let off = parse_signed_imm(off_tok)?;
        Some((base.trim().to_ascii_lowercase(), off))
    } else {
        Some((inner.to_ascii_lowercase(), 0))
    }
}

fn extract_shift_lsl(rest: &str) -> u32 {
    if let Some((_, amt)) = rest.split_once("lsl") {
        immediate(amt.trim().trim_start_matches('#')).unwrap_or(0) as u32
    } else {
        0
    }
}

fn io_func_slot_name(slot: usize) -> &'static str {
    match slot {
        0 => "io_read",
        1 => "io_write",
        2 => "io_close_ocb",
        3 => "io_stat",
        4 => "io_notify",
        5 => "io_devctl",
        6 => "io_unblock",
        7 => "io_pathconf",
        8 => "io_lseek",
        9 => "io_chmod",
        10 => "io_chown",
        11 => "io_utime",
        12 => "io_openfd",
        13 => "io_fdinfo",
        14 => "io_lock",
        15 => "io_space",
        16 => "io_shutdown",
        17 => "io_mmap",
        18 => "io_msg",
        _ => "io_slot",
    }
}

fn looks_like_qnx_dcmd(val: u32) -> bool {
    let dir = val >> 30;
    let size = (val >> 16) & 0x3FFF;
    let class = (val >> 8) & 0xFF;
    dir != 0 && (1..=0x2000).contains(&size) && class != 0
}

fn extract_x64_rip_addr(insn: &Instruction) -> Option<u64> {
    if let Some(a) = insn.data_target {
        return Some(a);
    }
    let start = insn.operands.find('[')?;
    let end = insn.operands[start + 1..].find(']')? + start + 1;
    let inner = insn.operands[start + 1..end].trim();
    if let Some(rest) = inner.strip_prefix("rip") {
        let rest = rest.trim();
        let next_pc = insn.address + u64::from(insn.size);
        if let Some(plus) = rest.strip_prefix('+') {
            return immediate(plus.trim()).map(|d| next_pc.wrapping_add(d));
        }
        if let Some(minus) = rest.strip_prefix('-') {
            return immediate(minus.trim()).map(|d| next_pc.wrapping_sub(d));
        }
        if rest.is_empty() {
            return Some(next_pc);
        }
    }
    immediate(inner)
}

/// Analyze a single loaded binary (stripped or with symbols) for QNX ELF notes,
/// kercall stubs, `resmgr_attach` mount points, `io_devctl` DCMD switches, IPC edges,
/// `/pps` endpoints, and security findings.
pub fn analyze_qnx_binary(analysis: &Analysis, binary_name: &str) -> QnxReport {
    let layout = &analysis.layout;
    let payload = &analysis.bytes[layout.slice.clone()];
    let insns = decode_all_instructions(analysis);
    let notes = decode_qnx_notes(layout);
    let is_qnx = layout.elf_osabi == Some(9)
        || notes.iter().any(|n| n.name == "QNX")
        || analysis
            .strings
            .iter()
            .any(|s| s.text.starts_with("/dev/") || s.text.starts_with("/pps/"));

    // Build string lookup map
    let mut string_by_va: BTreeMap<u64, String> = BTreeMap::new();
    for s in &analysis.strings {
        string_by_va.insert(s.address, s.text.clone());
    }

    // 1. Discover kercall stubs & named QNX symbols
    let mut kercall_stubs = Vec::new();
    let mut fn_roles: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for sym in &layout.symbols {
        let Some(sym_addr) = sym.address else {
            continue;
        };
        let nm = sym.name.as_str();
        for known in [
            "resmgr_attach",
            "name_attach",
            "name_open",
            "MsgSend",
            "MsgSendv",
            "MsgSendnc",
            "MsgSendvnc",
            "MsgReceive",
            "MsgReceivev",
            "MsgReply",
            "MsgReplyv",
            "ChannelCreate",
            "ConnectAttach",
            "MsgDeliverEvent",
            "procmgr_ability",
            "ConnectClientInfo",
            "ConnectClientInfoExt",
            "resmgr_msgread",
            "iofunc_check_access",
        ] {
            if nm == known || nm.starts_with(&format!("{known}@")) {
                fn_roles
                    .entry(sym_addr)
                    .or_default()
                    .insert(known.to_owned());
            }
        }
    }

    // Also include PLT/GOT import names if any
    for (&va, nm) in &layout.elf_got_imports {
        for known in [
            "resmgr_attach",
            "name_attach",
            "name_open",
            "MsgSend",
            "MsgSendv",
            "MsgReceive",
            "MsgReply",
            "ChannelCreate",
            "ConnectAttach",
            "MsgDeliverEvent",
            "procmgr_ability",
            "ConnectClientInfo",
            "iofunc_check_access",
        ] {
            if nm == known || nm.contains(known) {
                fn_roles.entry(va).or_default().insert(known.to_owned());
            }
        }
    }

    // Scan decoded instructions for QNX kercalls (`svc #0x51` / `svc #0` on AArch64, `syscall`/`int` on x86_64)
    let mut reg_const = [None::<u64>; 31];
    let mut last_fn = u64::MAX;
    let mut x64_eax: Option<u32> = None;

    for insn in &insns {
        let fn_va = containing_fn_va(analysis, insn.address);
        if fn_va != last_fn {
            reg_const.fill(None);
            x64_eax = None;
            last_fn = fn_va;
        }
        if layout.architecture == Architecture::Arm64 {
            let mut ops = insn.operands.split(',').map(str::trim);
            let dst = ops.next().unwrap_or_default();
            let src = ops.next().unwrap_or_default();
            match insn.mnemonic.as_str() {
                "mov" | "movz" => {
                    if let Some(idx) = canon_arm64_reg(dst) {
                        if let Some(imm) = immediate(src) {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            reg_const[idx] = Some(imm << shift);
                        } else if let Some(sidx) = canon_arm64_reg(src) {
                            reg_const[idx] = reg_const[sidx];
                        } else {
                            reg_const[idx] = None;
                        }
                    }
                }
                "movk" => {
                    if let Some(idx) = canon_arm64_reg(dst)
                        && let Some(imm) = immediate(src)
                    {
                        let shift = extract_shift_lsl(insn.operands.as_str());
                        let cur = reg_const[idx].unwrap_or(0);
                        let mask = !(0xFFFF_u64 << shift);
                        reg_const[idx] = Some((cur & mask) | ((imm & 0xFFFF) << shift));
                    }
                }
                "svc" => {
                    let svc_imm = immediate(dst).unwrap_or(0);
                    if matches!(svc_imm, 0x51 | 0x00 | 0x50)
                        && let Some(knum) = reg_const[8].and_then(|v| u32::try_from(v).ok())
                    {
                        let name = qnx_kercall_name(knum);
                        if name != "kercall" {
                            kercall_stubs.push(QnxKercallStub {
                                address: insn.address,
                                kercall_num: knum,
                                name: name.to_owned(),
                                function_va: fn_va,
                            });
                            fn_roles.entry(fn_va).or_default().insert(name.to_owned());
                        }
                    }
                }
                _ => {}
            }
        } else if layout.architecture == Architecture::X86_64 {
            if insn.mnemonic == "mov" {
                let mut ops = insn.operands.split(',').map(str::trim);
                let dst = ops.next().unwrap_or_default().to_ascii_lowercase();
                let src = ops.next().unwrap_or_default();
                if matches!(dst.as_str(), "eax" | "rax") {
                    x64_eax = immediate(src).and_then(|v| u32::try_from(v).ok());
                }
            } else if matches!(insn.mnemonic.as_str(), "syscall" | "int")
                && let Some(knum) = x64_eax
            {
                let name = qnx_kercall_name(knum);
                if name != "kercall" {
                    kercall_stubs.push(QnxKercallStub {
                        address: insn.address,
                        kercall_num: knum,
                        name: name.to_owned(),
                        function_va: fn_va,
                    });
                    fn_roles.entry(fn_va).or_default().insert(name.to_owned());
                }
            }
        }
    }

    // Propagate kercall roles through 1-hop thin wrappers (`bl` / `b` tail-call)
    for _ in 0..2 {
        let mut additions: Vec<(u64, String)> = Vec::new();
        for f in &analysis.functions {
            let range = analysis.instruction_range(f.start, f.end);
            let f_insns = &insns[range];
            if f_insns.len() > 24 {
                continue;
            }
            for insn in f_insns {
                if matches!(insn.flow, Flow::Call | Flow::Jump)
                    && let Some(target) = insn.target
                    && let Some(roles) = fn_roles.get(&target)
                {
                    for role in roles {
                        additions.push((f.start, role.clone()));
                    }
                }
            }
        }
        for (va, role) in additions {
            fn_roles.entry(va).or_default().insert(role);
        }
    }

    // 2. Per-function semantic scan: string refs, data/code refs, calls, constants, stores
    #[derive(Default)]
    struct FnFacts {
        str_refs: Vec<(u64, String)>,
        data_refs: Vec<(u64, u64)>,
        code_ptr_refs: Vec<(u64, u64)>,
        struct_stores: Vec<(u64, i64, u64)>, // (insn_va, struct_offset, stored_val)
        calls: Vec<(u64, u64)>,
        const_cmps: Vec<(u64, u32)>,
        procmgr_coid_seen: bool,
        checks_zero_or_uid: bool,
        returns_eperm_eacces: bool,
    }

    let mut fn_facts: BTreeMap<u64, FnFacts> = BTreeMap::new();
    let mut fn_list: Vec<(u64, u64)> = analysis
        .functions
        .iter()
        .map(|f| (f.start, f.end))
        .collect();
    if fn_list.is_empty() && !insns.is_empty() {
        fn_list.push((
            insns.first().unwrap().address,
            insns.last().unwrap().address + 4,
        ));
    }

    for &(f_start, f_end) in &fn_list {
        let range = analysis.instruction_range(f_start, f_end);
        let f_insns = &insns[range];
        let mut facts = FnFacts::default();
        let mut regs: [Option<u64>; 31] = [None; 31];
        let mut pages: [Option<u64>; 31] = [None; 31];
        let mut last_cmp_against_zero_or_uid = false;

        for insn in f_insns {
            if insn.flow == Flow::Call
                && let Some(t) = insn.target
            {
                facts.calls.push((insn.address, t));
                regs[..18].fill(None);
                pages[..18].fill(None);
                continue;
            }
            if layout.architecture == Architecture::Arm64 {
                let mut ops = insn.operands.split(',').map(str::trim);
                let dst = ops.next().unwrap_or_default();
                let src = ops.next().unwrap_or_default();
                let third = ops.next().unwrap_or_default();
                match insn.mnemonic.as_str() {
                    "adrp" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            let page = insn.data_target.or_else(|| immediate(src));
                            pages[idx] = page;
                            regs[idx] = page;
                        }
                    }
                    "adr" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(addr) = insn.data_target.or_else(|| immediate(src))
                        {
                            regs[idx] = Some(addr);
                            if let Some(s) = string_by_va.get(&addr) {
                                facts.str_refs.push((insn.address, s.clone()));
                            } else if is_exec_target(layout, addr) {
                                facts.code_ptr_refs.push((insn.address, addr));
                            } else if layout.file_offset(addr).is_some() {
                                facts.data_refs.push((insn.address, addr));
                            }
                        }
                    }
                    "add" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && !insn.operands.contains("lsl")
                            && let Some(sidx) = canon_arm64_reg(src)
                            && let Some(page) = pages[sidx]
                            && let Some(off) = immediate(third)
                            && let Some(addr) = page.checked_add(off)
                        {
                            regs[idx] = Some(addr);
                            if let Some(s) = string_by_va.get(&addr) {
                                facts.str_refs.push((insn.address, s.clone()));
                            } else if is_exec_target(layout, addr) {
                                facts.code_ptr_refs.push((insn.address, addr));
                            } else if layout.file_offset(addr).is_some() {
                                facts.data_refs.push((insn.address, addr));
                            }
                        }
                    }
                    "mov" | "movz" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(imm) = immediate(src) {
                                let shift = extract_shift_lsl(insn.operands.as_str());
                                let val = imm << shift;
                                regs[idx] = Some(val);
                                if val == 0x4000_0000 {
                                    facts.procmgr_coid_seen = true;
                                }
                            } else if let Some(sidx) = canon_arm64_reg(src) {
                                regs[idx] = regs[sidx];
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "movn" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(imm) = immediate(src)
                        {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            let raw = !(imm << shift);
                            let val = if dst.starts_with('w') {
                                raw & 0xFFFF_FFFF
                            } else {
                                raw
                            };
                            regs[idx] = Some(val);
                            if val == u64::from((-13_i32) as u32)
                                || val == u64::from((-1_i32) as u32)
                            {
                                facts.returns_eperm_eacces = true;
                            }
                        }
                    }
                    "movk" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(imm) = immediate(src)
                        {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            let cur = regs[idx].unwrap_or(0);
                            let mask = !(0xFFFF_u64 << shift);
                            let val = (cur & mask) | ((imm & 0xFFFF) << shift);
                            regs[idx] = Some(val);
                            if val == 0x4000_0000 {
                                facts.procmgr_coid_seen = true;
                            }
                        }
                    }
                    "ldr" | "ldur" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(pool_va) = insn.data_target {
                                let v = if dst.starts_with('w') {
                                    read_u32_layout(layout, payload, pool_va).map(u64::from)
                                } else {
                                    read_u64_layout(layout, payload, pool_va)
                                };
                                regs[idx] = v;
                                if let Some(val) = v {
                                    if val == 0x4000_0000 {
                                        facts.procmgr_coid_seen = true;
                                    }
                                    if let Some(s) = string_by_va.get(&val) {
                                        facts.str_refs.push((insn.address, s.clone()));
                                    } else if is_exec_target(layout, val) {
                                        facts.code_ptr_refs.push((insn.address, val));
                                    }
                                }
                            } else if let Some((base, off)) = parse_mem_base_off(&insn.operands)
                                && let Some(bidx) = canon_arm64_reg(&base)
                                && let Some(page) = pages[bidx]
                                && off >= 0
                            {
                                let addr = page.saturating_add(off as u64);
                                let v = if dst.starts_with('w') {
                                    read_u32_layout(layout, payload, addr).map(u64::from)
                                } else {
                                    read_u64_layout(layout, payload, addr)
                                };
                                regs[idx] = v;
                                if let Some(val) = v
                                    && val == 0x4000_0000
                                {
                                    facts.procmgr_coid_seen = true;
                                }
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "str" | "stur" => {
                        if let Some(sidx) = canon_arm64_reg(dst)
                            && let Some(val) = regs[sidx]
                            && let Some((_, off)) = parse_mem_base_off(&insn.operands)
                        {
                            facts.struct_stores.push((insn.address, off, val));
                        }
                    }
                    "stp" => {
                        if let Some((_, off)) = parse_mem_base_off(&insn.operands) {
                            if let Some(i0) = canon_arm64_reg(dst)
                                && let Some(v0) = regs[i0]
                            {
                                facts.struct_stores.push((insn.address, off, v0));
                            }
                            if let Some(i1) = canon_arm64_reg(src)
                                && let Some(v1) = regs[i1]
                            {
                                facts.struct_stores.push((insn.address, off + 8, v1));
                            }
                        }
                    }
                    "cmp" | "subs" => {
                        let lhs = canon_arm64_reg(dst).and_then(|i| regs[i]);
                        let rhs =
                            immediate(src).or_else(|| canon_arm64_reg(src).and_then(|i| regs[i]));
                        for cand in [lhs, rhs].into_iter().flatten() {
                            if let Ok(u) = u32::try_from(cand)
                                && looks_like_qnx_dcmd(u)
                            {
                                facts.const_cmps.push((insn.address, u));
                            }
                        }
                        if immediate(src) == Some(0) || immediate(src) == Some(1000) {
                            last_cmp_against_zero_or_uid = true;
                        }
                    }
                    "cbz" | "cbnz" | "tbz" | "tbnz" => {
                        facts.checks_zero_or_uid = true;
                    }
                    "b.eq" | "b.ne" | "b.hi" | "b.hs" | "b.ls" | "b.lo"
                        if last_cmp_against_zero_or_uid =>
                    {
                        facts.checks_zero_or_uid = true;
                        last_cmp_against_zero_or_uid = false;
                    }
                    _ => {}
                }
            } else if layout.architecture == Architecture::X86_64 {
                if insn.mnemonic == "lea"
                    && let Some(addr) = extract_x64_rip_addr(insn)
                {
                    if let Some(s) = string_by_va.get(&addr) {
                        facts.str_refs.push((insn.address, s.clone()));
                    } else if is_exec_target(layout, addr) {
                        facts.code_ptr_refs.push((insn.address, addr));
                    } else if layout.file_offset(addr).is_some() {
                        facts.data_refs.push((insn.address, addr));
                    }
                } else if insn.mnemonic == "cmp" {
                    if let Some(imm) = insn.operands.split(',').nth(1).and_then(immediate) {
                        if let Ok(u) = u32::try_from(imm)
                            && looks_like_qnx_dcmd(u)
                        {
                            facts.const_cmps.push((insn.address, u));
                        }
                        if matches!(imm, 0 | 1000) {
                            facts.checks_zero_or_uid = true;
                        }
                    }
                } else if insn.mnemonic == "mov"
                    && let Some(imm) = insn.operands.split(',').nth(1).and_then(immediate)
                {
                    if imm == 0x4000_0000 {
                        facts.procmgr_coid_seen = true;
                    }
                    if matches!(imm, 1 | 13 | 0xFFFF_FFFF | 0xFFFF_FFF3) {
                        facts.returns_eperm_eacces = true;
                    }
                }
            }
        }
        fn_facts.insert(f_start, facts);
    }

    let has_procmgr_ability = fn_roles.values().any(|r| r.contains("procmgr_ability"))
        || fn_facts.iter().any(|(&f_va, facts)| {
            facts.procmgr_coid_seen
                && (fn_roles
                    .get(&f_va)
                    .is_some_and(|r| r.iter().any(|n| n.starts_with("MsgSend")))
                    || facts.calls.iter().any(|(_, t)| {
                        fn_roles
                            .get(t)
                            .is_some_and(|r| r.iter().any(|n| n.starts_with("MsgSend")))
                    }))
        });

    // Helper: check if a function calls a given role directly or via 1 hop
    let fn_calls_role = |f_va: u64, role_prefix: &str| -> bool {
        if fn_roles
            .get(&f_va)
            .is_some_and(|r| r.iter().any(|n| n.starts_with(role_prefix)))
        {
            return true;
        }
        let Some(facts) = fn_facts.get(&f_va) else {
            return false;
        };
        facts.calls.iter().any(|&(_, callee)| {
            fn_roles
                .get(&callee)
                .is_some_and(|r| r.iter().any(|n| n.starts_with(role_prefix)))
        })
    };

    // 3. Recover mount points, resmgr_io_funcs_t dispatch tables, PPS endpoints, and IPC edges
    let mut mounts: Vec<QnxMountPoint> = Vec::new();
    let mut pps_endpoints: Vec<QnxPpsEndpoint> = Vec::new();
    let mut ipc_edges: Vec<QnxIpcEdge> = Vec::new();
    let mut devctl_handler_mount: BTreeMap<u64, String> = BTreeMap::new();

    for (&f_va, facts) in &fn_facts {
        let dev_paths: Vec<(u64, String)> = facts
            .str_refs
            .iter()
            .filter(|(_, s)| s.starts_with("/dev/"))
            .cloned()
            .collect();
        let pps_paths: Vec<(u64, String)> = facts
            .str_refs
            .iter()
            .filter(|(_, s)| s.starts_with("/pps/"))
            .cloned()
            .collect();

        for (ref_va, pps) in &pps_paths {
            let role = if facts.str_refs.iter().any(|(_, s)| {
                s.contains("publish") || s.contains("write") || s.contains("::") || s.contains("=")
            }) || fn_calls_role(f_va, "MsgSend")
            {
                "producer"
            } else {
                "consumer"
            };
            pps_endpoints.push(QnxPpsEndpoint {
                binary_name: binary_name.to_owned(),
                pps_path: pps.clone(),
                role: role.to_owned(),
                ref_va: *ref_va,
            });
            ipc_edges.push(QnxIpcEdge {
                source_binary: binary_name.to_owned(),
                source_va: *ref_va,
                kind: if role == "producer" {
                    "pps_publish".into()
                } else {
                    "pps_subscribe".into()
                },
                target_path: Some(pps.clone()),
                target_binary: None,
                target_va: None,
            });
        }

        // Check MsgSend / name_open / ChannelCreate / ConnectAttach / MsgDeliverEvent edges
        for &(call_va, callee) in &facts.calls {
            if let Some(roles) = fn_roles.get(&callee) {
                for role in roles {
                    if matches!(
                        role.as_str(),
                        "MsgSend"
                            | "MsgSendv"
                            | "MsgSendnc"
                            | "MsgSendvnc"
                            | "MsgReceive"
                            | "MsgReceivev"
                            | "MsgReply"
                            | "MsgReplyv"
                            | "ChannelCreate"
                            | "ConnectAttach"
                            | "MsgDeliverEvent"
                            | "name_open"
                    ) {
                        let nearest_dev = dev_paths
                            .iter()
                            .min_by_key(|(sv, _)| sv.abs_diff(call_va))
                            .map(|(_, p)| p.clone());
                        ipc_edges.push(QnxIpcEdge {
                            source_binary: binary_name.to_owned(),
                            source_va: call_va,
                            kind: role.clone(),
                            target_path: nearest_dev,
                            target_binary: None,
                            target_va: None,
                        });
                    }
                }
            }
        }

        if dev_paths.is_empty() {
            continue;
        }

        // Recover io_funcs table either from static `.rodata` table or dynamic struct stores
        let mut io_funcs_va: Option<u64> = None;
        let mut handlers: Vec<QnxHandlerSlot> = Vec::new();

        for &(_, data_va) in &facts.data_refs {
            let Some(nfuncs) = read_u32_layout(layout, payload, data_va) else {
                continue;
            };
            if !(4..=32).contains(&nfuncs) {
                continue;
            }
            let mut slots = Vec::new();
            let mut valid_ptrs = 0usize;
            for slot_idx in 0..(nfuncs as usize) {
                let Some(ptr) =
                    read_u64_layout(layout, payload, data_va + 8 + (slot_idx as u64) * 8)
                else {
                    break;
                };
                if ptr != 0 {
                    if !is_exec_target(layout, ptr) {
                        valid_ptrs = 0;
                        slots.clear();
                        break;
                    }
                    valid_ptrs += 1;
                    slots.push(QnxHandlerSlot {
                        slot_name: io_func_slot_name(slot_idx).to_owned(),
                        slot_index: slot_idx,
                        handler_va: ptr,
                    });
                }
            }
            if valid_ptrs > 0 {
                io_funcs_va = Some(data_va);
                handlers = slots;
                break;
            }
        }

        if handlers.is_empty() {
            // Check dynamic struct stores inside this function (e.g., `io_funcs.devctl = handler` at +48 or +5*8)
            // First try finding a `nfuncs` constant store (`12..=32`) to anchor struct base offset
            let nfuncs_base = facts
                .struct_stores
                .iter()
                .find(|&&(_, _, val)| (12..=32).contains(&val))
                .map(|&(va, off, _)| (va, off));

            for &(store_va, off, val) in &facts.struct_stores {
                if !is_exec_target(layout, val) {
                    continue;
                }
                let rel_off = if let Some((nva, base_off)) = nfuncs_base
                    && store_va.abs_diff(nva) <= 128
                    && off > base_off
                {
                    off - base_off
                } else {
                    off
                };
                if rel_off >= 8 && rel_off % 8 == 0 && rel_off <= 160 {
                    let slot_idx = ((rel_off - 8) / 8) as usize;
                    handlers.push(QnxHandlerSlot {
                        slot_name: io_func_slot_name(slot_idx).to_owned(),
                        slot_index: slot_idx,
                        handler_va: val,
                    });
                }
            }
            // Fallback: any `.text` function pointer materialized in this setup function whose body compares DCMD_*
            if handlers.is_empty() {
                for &(_, ptr_va) in &facts.code_ptr_refs {
                    let has_dcmd = fn_facts
                        .get(&ptr_va)
                        .is_some_and(|pf| !pf.const_cmps.is_empty());
                    handlers.push(QnxHandlerSlot {
                        slot_name: if has_dcmd {
                            "io_devctl".into()
                        } else {
                            "io_slot".into()
                        },
                        slot_index: if has_dcmd { 5 } else { 0 },
                        handler_va: ptr_va,
                    });
                }
            }
        }

        let attach_kind = if fn_calls_role(f_va, "resmgr_attach") || !handlers.is_empty() {
            "resmgr_attach"
        } else if fn_calls_role(f_va, "name_attach") {
            "name_attach"
        } else {
            "name_open"
        };

        // Only create a mount entry for resource-manager attach / name_attach (or when handlers were recovered)
        if attach_kind != "name_open" {
            let mount_path = dev_paths[0].1.clone();
            for slot in &handlers {
                if matches!(slot.slot_name.as_str(), "io_devctl" | "io_msg") {
                    devctl_handler_mount.insert(slot.handler_va, mount_path.clone());
                }
            }
            mounts.push(QnxMountPoint {
                binary_name: binary_name.to_owned(),
                mount_path,
                attach_site_va: dev_paths[0].0,
                attach_kind: attach_kind.to_owned(),
                io_funcs_va,
                connect_funcs_va: None,
                handlers,
            });
        }
    }

    // 4. Audit every io_devctl / DCMD_* handler
    let mut devctl_commands = Vec::new();
    let mut findings = Vec::new();
    let mut audited_handlers = BTreeSet::new();

    for (&f_va, facts) in &fn_facts {
        let is_mount_devctl = devctl_handler_mount.contains_key(&f_va);
        if !is_mount_devctl && facts.const_cmps.is_empty() {
            continue;
        }
        if facts.const_cmps.is_empty() {
            continue;
        }
        if !audited_handlers.insert(f_va) {
            continue;
        }
        let mount_path = devctl_handler_mount.get(&f_va).cloned();
        let has_client_info_check =
            fn_calls_role(f_va, "ConnectClientInfo") || fn_calls_role(f_va, "iofunc_check_access");
        let has_uid_or_ability_check = has_client_info_check
            && (facts.checks_zero_or_uid || facts.returns_eperm_eacces || has_procmgr_ability);

        // Determine if handler forwards to HSM, CAN, SOME/IP, or another /dev/ service
        let mut forwards_to = None;
        for (_, s) in &facts.str_refs {
            if s.starts_with("/dev/") || s.starts_with("/pps/") {
                forwards_to = Some(s.clone());
                break;
            }
            let low = s.to_ascii_lowercase();
            if low.contains("someip") || low.contains("some/ip") {
                forwards_to = Some("SOME/IP".into());
                break;
            }
            if low.contains("can") || low.contains("hsm") {
                forwards_to = Some(s.clone());
                break;
            }
        }
        if forwards_to.is_none()
            && (fn_calls_role(f_va, "MsgSend") || fn_calls_role(f_va, "name_open"))
        {
            // Check callees for /dev/ path strings
            for &(_, callee) in &facts.calls {
                if let Some(cf) = fn_facts.get(&callee)
                    && let Some((_, p)) = cf
                        .str_refs
                        .iter()
                        .find(|(_, s)| s.starts_with("/dev/") || s.starts_with("/pps/"))
                {
                    forwards_to = Some(p.clone());
                    break;
                }
            }
            if forwards_to.is_none() && !pps_endpoints.is_empty() {
                forwards_to = Some("MsgSend/IPC".into());
            }
        }

        let mut dcmd_codes = Vec::new();
        for &(cmp_va, code) in &facts.const_cmps {
            dcmd_codes.push(code);
            devctl_commands.push(QnxDevctlCommand {
                binary_name: binary_name.to_owned(),
                handler_va: f_va,
                mount_path: mount_path.clone(),
                dcmd_code: code,
                compare_va: cmp_va,
                has_client_info_check,
                has_uid_or_ability_check,
                forwards_to: forwards_to.clone(),
            });
        }
        dcmd_codes.sort_unstable();
        dcmd_codes.dedup();

        if !has_uid_or_ability_check {
            if let Some(fwd) = &forwards_to {
                findings.push(QnxSecurityFinding {
                    severity: "critical".into(),
                    category: "privileged_devctl_bridge".into(),
                    binary_name: binary_name.to_owned(),
                    mount_path: mount_path.clone(),
                    handler_va: f_va,
                    dcmd_codes: dcmd_codes.clone(),
                    detail: format!(
                        "Unauthenticated io_devctl handler at 0x{f_va:x} handles {} DCMD command(s) without ConnectClientInfo/UID checks and forwards to {fwd}.",
                        dcmd_codes.len()
                    ),
                });
            } else {
                findings.push(QnxSecurityFinding {
                    severity: "high".into(),
                    category: "unchecked_io_devctl".into(),
                    binary_name: binary_name.to_owned(),
                    mount_path: mount_path.clone(),
                    handler_va: f_va,
                    dcmd_codes: dcmd_codes.clone(),
                    detail: format!(
                        "io_devctl handler at 0x{f_va:x} processes {} DCMD command(s) without ConnectClientInfo / UID verification.",
                        dcmd_codes.len()
                    ),
                });
            }
        }
        if !has_procmgr_ability && !has_uid_or_ability_check {
            findings.push(QnxSecurityFinding {
                severity: "medium".into(),
                category: "missing_procmgr_ability_drop".into(),
                binary_name: binary_name.to_owned(),
                mount_path,
                handler_va: f_va,
                dcmd_codes,
                detail: format!(
                    "QNX resource manager '{binary_name}' exposes io_devctl without calling procmgr_ability to drop privileges."
                ),
            });
        }
    }

    let critical_findings = findings.iter().filter(|f| f.severity == "critical").count();
    let high_findings = findings.iter().filter(|f| f.severity == "high").count();

    let meta = QnxElfMetadata {
        binary_name: binary_name.to_owned(),
        architecture: layout.architecture.label().to_owned(),
        osabi: layout.elf_osabi,
        is_qnx,
        notes,
        kercall_stubs,
        has_procmgr_ability,
        function_count: analysis.functions.len(),
    };

    QnxReport {
        source_kind: "elf".into(),
        ifs: None,
        qnx6fs: None,
        binaries: vec![meta],
        summary: QnxSummary {
            binaries_analyzed: 1,
            mount_count: mounts.len(),
            devctl_command_count: devctl_commands.len(),
            ipc_edge_count: ipc_edges.len(),
            pps_endpoint_count: pps_endpoints.len(),
            finding_count: findings.len(),
            critical_findings,
            high_findings,
        },
        mounts,
        devctl_commands,
        ipc_edges,
        pps_endpoints,
        findings,
    }
}

/// Analyze a QNX IFS or QNX6FS image end-to-end: extract embedded ELFs, run QNX IPC/devctl
/// auditing on each ELF, and stitch cross-binary `/dev/...` and `/pps/...` IPC edges.
pub fn analyze_qnx_image(bytes: &[u8]) -> Result<QnxReport, String> {
    let (source_kind, ifs, qnx6fs, entries) =
        if let Ok(r) = parse_qnx_ifs(bytes, 512, 64 * 1024 * 1024) {
            let entries = r.entries.clone();
            ("ifs".to_owned(), Some(r), None, entries)
        } else if let Ok(r) = parse_qnx6fs(bytes, 512, 64 * 1024 * 1024) {
            let entries = r.entries.clone();
            ("qnx6fs".to_owned(), None, Some(r), entries)
        } else {
            return Err("Input is neither a valid QNX IFS nor a QNX6FS image.".into());
        };

    let mut combined = QnxReport {
        source_kind,
        ifs,
        qnx6fs,
        ..Default::default()
    };

    for entry in entries {
        if entry.is_dir || !entry.data.starts_with(b"\x7fELF") {
            continue;
        }
        let Ok(analysis) = Analysis::analyze(std::sync::Arc::from(entry.data), None, None) else {
            continue;
        };
        let sub = analyze_qnx_binary(&analysis, &entry.path);
        combined.binaries.extend(sub.binaries);
        combined.mounts.extend(sub.mounts);
        combined.devctl_commands.extend(sub.devctl_commands);
        combined.ipc_edges.extend(sub.ipc_edges);
        combined.pps_endpoints.extend(sub.pps_endpoints);
        combined.findings.extend(sub.findings);
    }

    // Stitch client IPC edges to matching resmgr_attach mount binaries
    let mount_owners: BTreeMap<String, (String, u64)> = combined
        .mounts
        .iter()
        .map(|m| {
            (
                m.mount_path.clone(),
                (m.binary_name.clone(), m.attach_site_va),
            )
        })
        .collect();
    for edge in &mut combined.ipc_edges {
        if let Some(target_path) = &edge.target_path
            && let Some((owner_bin, owner_va)) = mount_owners.get(target_path)
            && owner_bin != &edge.source_binary
        {
            edge.target_binary = Some(owner_bin.clone());
            edge.target_va = Some(*owner_va);
        }
    }

    combined.summary = QnxSummary {
        binaries_analyzed: combined.binaries.len(),
        mount_count: combined.mounts.len(),
        devctl_command_count: combined.devctl_commands.len(),
        ipc_edge_count: combined.ipc_edges.len(),
        pps_endpoint_count: combined.pps_endpoints.len(),
        finding_count: combined.findings.len(),
        critical_findings: combined
            .findings
            .iter()
            .filter(|f| f.severity == "critical")
            .count(),
        high_findings: combined
            .findings
            .iter()
            .filter(|f| f.severity == "high")
            .count(),
    };

    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn make_arm64_elf(
        text: &[u8],
        rodata: &[u8],
        entry: u64,
        symbols: &[(&str, u64, u64)],
    ) -> Vec<u8> {
        let ehdr_sz = 64usize;
        let phdr_sz = 56usize;
        let shdr_sz = 64usize;
        let text_va = 0x400000u64;
        let ro_va = 0x410000u64;
        let text_off = 0x200usize;
        let ro_off = text_off + ((text.len() + 15) & !15);

        let mut shstr = b"\0.shstrtab\0.text\0.rodata\0".to_vec();
        let symtab_name_off = shstr.len() as u32;
        if !symbols.is_empty() {
            shstr.extend_from_slice(b".symtab\0.strtab\0");
        }
        let shstr_off = ro_off + ((rodata.len() + 15) & !15);

        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // null symbol
        for &(nm, va, sz) in symbols {
            let nm_off = strtab.len() as u32;
            strtab.extend_from_slice(nm.as_bytes());
            strtab.push(0);
            symtab.extend_from_slice(&nm_off.to_le_bytes());
            symtab.push(0x12); // STB_GLOBAL | STT_FUNC
            symtab.push(0);
            symtab.extend_from_slice(&2u16.to_le_bytes()); // .text
            symtab.extend_from_slice(&va.to_le_bytes());
            symtab.extend_from_slice(&sz.to_le_bytes());
        }

        let sym_off = shstr_off + ((shstr.len() + 15) & !15);
        let str_off = sym_off + ((symtab.len() + 15) & !15);
        let sh_off = str_off + ((strtab.len() + 15) & !15);
        let shnum = if symbols.is_empty() { 4u16 } else { 6u16 };
        let total = sh_off + usize::from(shnum) * shdr_sz;

        let mut elf = vec![0u8; total];
        elf[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x09"); // ELFOSABI_QNX
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
        elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[58..60].copy_from_slice(&(shdr_sz as u16).to_le_bytes());
        elf[60..62].copy_from_slice(&shnum.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PHDR 0: RX .text
        let p0 = ehdr_sz;
        elf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[p0 + 8..p0 + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
        elf[p0 + 16..p0 + 24].copy_from_slice(&text_va.to_le_bytes());
        elf[p0 + 24..p0 + 32].copy_from_slice(&text_va.to_le_bytes());
        elf[p0 + 32..p0 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        elf[p0 + 40..p0 + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());

        // PHDR 1: R .rodata
        let p1 = ehdr_sz + phdr_sz;
        elf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
        elf[p1 + 8..p1 + 16].copy_from_slice(&(ro_off as u64).to_le_bytes());
        elf[p1 + 16..p1 + 24].copy_from_slice(&ro_va.to_le_bytes());
        elf[p1 + 24..p1 + 32].copy_from_slice(&ro_va.to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        elf[p1 + 40..p1 + 48].copy_from_slice(&(rodata.len() as u64).to_le_bytes());

        elf[text_off..text_off + text.len()].copy_from_slice(text);
        elf[ro_off..ro_off + rodata.len()].copy_from_slice(rodata);
        elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(&shstr);
        if !symbols.is_empty() {
            elf[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
            elf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
        }

        let write_sh = |buf: &mut [u8],
                        idx: usize,
                        nm: u32,
                        ty: u32,
                        fl: u64,
                        va: u64,
                        off: u64,
                        sz: u64,
                        link: u32,
                        ent: u64| {
            let b = sh_off + idx * shdr_sz;
            buf[b..b + 4].copy_from_slice(&nm.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            buf[b + 8..b + 16].copy_from_slice(&fl.to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&va.to_le_bytes());
            buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
            buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
            buf[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
        };
        write_sh(
            &mut elf,
            1,
            1,
            3,
            0,
            0,
            shstr_off as u64,
            shstr.len() as u64,
            0,
            0,
        );
        write_sh(
            &mut elf,
            2,
            11,
            1,
            6,
            text_va,
            text_off as u64,
            text.len() as u64,
            0,
            0,
        );
        write_sh(
            &mut elf,
            3,
            17,
            1,
            2,
            ro_va,
            ro_off as u64,
            rodata.len() as u64,
            0,
            0,
        );
        if !symbols.is_empty() {
            write_sh(
                &mut elf,
                4,
                symtab_name_off,
                2,
                0,
                0,
                sym_off as u64,
                symtab.len() as u64,
                5,
                24,
            );
            write_sh(
                &mut elf,
                5,
                symtab_name_off + 8,
                3,
                0,
                0,
                str_off as u64,
                strtab.len() as u64,
                0,
                0,
            );
        }
        elf
    }

    fn arm64_adrp(rd: u32, pc: u64, target: u64) -> u32 {
        let delta_pages = ((target & !0xFFF) as i64 - (pc & !0xFFF) as i64) >> 12;
        let imm21 = (delta_pages as u32) & 0x1F_FFFF;
        let immlo = imm21 & 3;
        let immhi = (imm21 >> 2) & 0x7_FFFF;
        0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
    }

    fn arm64_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }

    fn arm64_movz_w(rd: u32, imm16: u16, hw: u32) -> u32 {
        0x5280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
    }

    fn arm64_movk_w(rd: u32, imm16: u16, hw: u32) -> u32 {
        0x7280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
    }

    fn arm64_bl(pc: u64, target: u64) -> u32 {
        let imm26 = (((target as i64 - pc as i64) >> 2) as u32) & 0x03FF_FFFF;
        0x9400_0000 | imm26
    }

    #[test]
    fn audits_stripped_qnx_gateway_vs_hardened_daemon_with_zero_fps() {
        // .rodata @ 0x410000:
        // 0x00: "/dev/veh_gateway\0"
        // 0x20: "/dev/hsm_gate\0"
        // 0x40: "/pps/vehicle/state\0"
        // 0x60: resmgr_io_funcs_t (nfuncs=8, slot 5 io_devctl @ 0x400100)
        let mut rodata = vec![0u8; 0x100];
        rodata[0x00..0x11].copy_from_slice(b"/dev/veh_gateway\0");
        rodata[0x20..0x2e].copy_from_slice(b"/dev/hsm_gate\0");
        rodata[0x40..0x53].copy_from_slice(b"/pps/vehicle/state\0");
        rodata[0x60..0x64].copy_from_slice(&8u32.to_le_bytes());
        rodata[0x60 + 8 + 5 * 8..0x60 + 8 + 6 * 8].copy_from_slice(&0x400100u64.to_le_bytes());

        // .text @ 0x400000:
        // 0x400000 (main): refs "/dev/veh_gateway" (0x410000) + io_funcs (0x410060), calls 0x400200 (MsgSendv kercall)
        // 0x400100 (io_devctl): loads DCMD 0xC0045601 into w1, cmp w0, w1, refs "/dev/hsm_gate" & "/pps/vehicle/state", calls 0x400200 (MsgSendv)
        // 0x400200 (MsgSendv kercall stub): mov w8, #11; svc #0x51; ret
        // 0x400240 (ConnectClientInfo kercall stub): mov w8, #39; svc #0x51; ret
        let mut text = vec![0u8; 0x300];
        let mut emit = |off: usize, word: u32| {
            text[off..off + 4].copy_from_slice(&word.to_le_bytes());
        };
        // main @ 0x400000
        emit(0x00, arm64_adrp(0, 0x400000, 0x410000));
        emit(0x04, arm64_add_imm(0, 0, 0x000));
        emit(0x08, arm64_adrp(1, 0x400008, 0x410060));
        emit(0x0c, arm64_add_imm(1, 1, 0x060));
        emit(0x10, arm64_bl(0x400010, 0x400100));
        emit(0x14, 0xD65F_03C0); // ret

        // io_devctl @ 0x400100 (vulnerable: no ConnectClientInfo, no UID check, forwards to /dev/hsm_gate)
        emit(0x100, arm64_movz_w(1, 0x5601, 0));
        emit(0x104, arm64_movk_w(1, 0xC004, 1));
        emit(0x108, 0x6B01_001F); // cmp w0, w1
        emit(0x10c, arm64_adrp(2, 0x40010c, 0x410020));
        emit(0x110, arm64_add_imm(2, 2, 0x020));
        emit(0x114, arm64_adrp(3, 0x400114, 0x410040));
        emit(0x118, arm64_add_imm(3, 3, 0x040));
        emit(0x11c, arm64_bl(0x40011c, 0x400200));
        emit(0x120, 0xD65F_03C0); // ret

        // MsgSendv kercall stub @ 0x400200
        emit(0x200, arm64_movz_w(8, 11, 0));
        emit(0x204, 0xD400_0A21); // svc #0x51
        emit(0x208, 0xD65F_03C0);

        // ConnectClientInfo kercall stub @ 0x400240
        emit(0x240, arm64_movz_w(8, 39, 0));
        emit(0x244, 0xD400_0A21); // svc #0x51
        emit(0x248, 0xD65F_03C0);

        // Fully stripped ELF!
        let vuln_elf = make_arm64_elf(&text, &rodata, 0x400000, &[]);
        let vuln_analysis = Analysis::analyze(Arc::from(vuln_elf), None, None).unwrap();
        let vuln_report = analyze_qnx_binary(&vuln_analysis, "veh_gateway");

        assert_eq!(vuln_report.mounts.len(), 1);
        assert_eq!(vuln_report.mounts[0].mount_path, "/dev/veh_gateway");
        assert!(
            vuln_report.mounts[0]
                .handlers
                .iter()
                .any(|h| h.slot_name == "io_devctl" && h.handler_va == 0x400100)
        );
        assert!(
            vuln_report
                .devctl_commands
                .iter()
                .any(|d| d.dcmd_code == 0xC004_5601)
        );
        assert!(
            vuln_report
                .pps_endpoints
                .iter()
                .any(|p| p.pps_path == "/pps/vehicle/state")
        );
        assert!(
            vuln_report
                .findings
                .iter()
                .any(|f| f.category == "privileged_devctl_bridge" && f.severity == "critical")
        );

        // Hardened negative control: calls procmgr_ability (MsgSendv with PROCMGR_COID 0x40000000),
        // and io_devctl calls ConnectClientInfo (0x400240) + checks w0 == 0 before DCMD compare.
        let mut hard_text = text.clone();
        let mut emit_h = |off: usize, word: u32| {
            hard_text[off..off + 4].copy_from_slice(&word.to_le_bytes());
        };
        // main @ 0x400000: call MsgSendv with x0 = 0x4000_0000 (PROCMGR_COID)
        emit_h(0x00, arm64_adrp(0, 0x400000, 0x410000));
        emit_h(0x04, arm64_add_imm(0, 0, 0x000));
        emit_h(0x08, arm64_adrp(1, 0x400008, 0x410060));
        emit_h(0x0c, arm64_add_imm(1, 1, 0x060));
        emit_h(0x10, arm64_movz_w(0, 0x4000, 1));
        emit_h(0x14, arm64_bl(0x400014, 0x400200));
        emit_h(0x18, arm64_bl(0x400018, 0x400100));
        emit_h(0x1c, 0xD65F_03C0);

        // io_devctl @ 0x400100: calls ConnectClientInfo + cmp w0, #0 + cbz w0
        emit_h(0x100, arm64_bl(0x400100, 0x400240));
        emit_h(0x104, 0x7100_001F); // cmp w0, #0
        emit_h(0x108, 0x3400_0040); // cbz w0, +8
        emit_h(0x10c, arm64_movz_w(1, 0x5601, 0));
        emit_h(0x110, arm64_movk_w(1, 0xC004, 1));
        emit_h(0x114, 0x6B01_001F); // cmp w0, w1
        emit_h(0x118, 0xD65F_03C0);

        let hard_elf = make_arm64_elf(&hard_text, &rodata, 0x400000, &[]);
        let hard_analysis = Analysis::analyze(Arc::from(hard_elf), None, None).unwrap();
        let hard_report = analyze_qnx_binary(&hard_analysis, "diag_safe");
        assert!(
            hard_report.findings.is_empty(),
            "Expected 0 findings on hardened QNX daemon, got {:?}",
            hard_report.findings
        );
    }
}
