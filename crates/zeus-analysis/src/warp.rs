#![forbid(unsafe_code)]
//! WARP-class structural function signature engine (`.zsigpack` v2 in `redb`).
//!
//! Computes architecture-aware, relocation-masked, and register-normalized
//! structural GUIDs from static library archives (`.a`), object files (`.o`),
//! and linked executables, then matches stripped functions with iterative
//! call-graph collision disambiguation and prototype recovery.

use crate::analysis::{Analysis, EdgeKind, Function};
use crate::warp_format::{
    WARP_BB_NAMESPACE, WARP_FN_NAMESPACE, WarpChunk, WarpChunkKind, WarpCompression,
    WarpConstraint, WarpFile, WarpSignatureFunction, WarpTarget, decode_warp_file,
    encode_warp_file, format_uuid, uuid_v5,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeus_arch::decode::{Flow, Instruction, immediate, mask_relocatable_bytes, split_operands};
use zeus_core::arch::Architecture;
use zeus_core::sha256_hex;
use zeus_types::{FunctionSignature, TypeLibrary, normalize_symbol_name};

const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("warp_meta");
const FUNC_TABLE: TableDefinition<&str, &str> = TableDefinition::new("warp_functions");
const TYPES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("warp_types");
const PACK_CACHE_BYTES: usize = 16 * 1024 * 1024;
const PACK_VERSION: &str = "2";
const BODY_INSN_LIMIT: usize = 8_192;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpFunctionFingerprint {
    pub basic_guid: String,
    pub cfg_guid: String,
    pub exact_guid: String,
    pub insn_count: u32,
    pub block_count: u32,
    pub callee_names: Vec<String>,
    pub callee_guids: Vec<String>,
    #[serde(default)]
    pub uuidv5_guid: String,
    pub architecture: String,
    pub bits: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpEntry {
    pub symbol_name: String,
    pub demangled_name: Option<String>,
    pub prototype: Option<String>,
    pub source_member: String,
    pub fingerprint: WarpFunctionFingerprint,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpBuildReport {
    pub pack_path: String,
    pub version: u32,
    pub source_count: usize,
    pub member_count: usize,
    pub entry_count: usize,
    pub unique_guid_count: usize,
    pub prototype_count: usize,
    pub architecture: String,
    pub bits: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpMatch {
    pub address: u64,
    pub existing_name: String,
    pub matched_symbol: String,
    pub confidence: f64,
    pub basic_guid: String,
    pub cfg_matched: bool,
    pub exact_matched: bool,
    pub disambiguated_by_callgraph: bool,
    pub has_prototype: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpMatchReport {
    pub pack_path: String,
    pub version: u32,
    pub total_functions: usize,
    pub match_count: usize,
    pub ambiguous_count: usize,
    pub disambiguated_count: usize,
    pub matches: Vec<WarpMatch>,
    #[serde(skip)]
    pub pack_types: TypeLibrary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpApplyReport {
    pub renamed_count: usize,
    pub prototypes_imported: usize,
    pub types_imported: usize,
    pub applied: Vec<(u64, String)>,
}

/// Pure-Rust UNIX `ar` archive extractor supporting BSD (`#1/<len>`) and GNU (`/<off>`, `//`) long names.
pub fn extract_ar_members(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
    if !bytes.starts_with(AR_MAGIC) {
        return Err("Input is not a valid `ar` archive (missing `!<arch>\\n` header).".into());
    }
    let mut pos = AR_MAGIC.len();
    let mut gnu_longnames: Option<&[u8]> = None;
    let mut members = Vec::new();

    while pos + 60 <= bytes.len() {
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(format!("Corrupt `ar` member header at offset 0x{pos:X}."));
        }
        let raw_name = String::from_utf8_lossy(&hdr[0..16]);
        let size_str = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| "Invalid ASCII member size in `ar` header.")?
            .trim();
        let size: usize = size_str
            .parse()
            .map_err(|_| format!("Invalid `ar` member size `{size_str}`."))?;
        let payload_start = pos + 60;
        let payload_end = payload_start
            .checked_add(size)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| format!("Truncated `ar` member payload at offset 0x{pos:X}."))?;
        let payload = &bytes[payload_start..payload_end];

        let trimmed = raw_name.trim_end_matches(' ');
        if trimmed == "//" {
            gnu_longnames = Some(payload);
        } else if let Some(ext_len_str) = trimmed.strip_prefix("#1/") {
            let ext_len: usize = ext_len_str.parse().unwrap_or(0);
            if ext_len <= payload.len() {
                let name_bytes = &payload[..ext_len];
                let name = String::from_utf8_lossy(name_bytes)
                    .trim_end_matches(['\0', ' '])
                    .to_owned();
                let obj = &payload[ext_len..];
                if !is_ar_symbol_table(&name) && !obj.is_empty() {
                    members.push((name, obj.to_vec()));
                }
            }
        } else if trimmed == "/" || trimmed == "/SYM64/" || is_ar_symbol_table(trimmed) {
            // Symbol index directory; skip.
        } else if let Some(off_str) = trimmed.strip_prefix('/') {
            let resolved = off_str
                .parse::<usize>()
                .ok()
                .and_then(|off| gnu_longnames.and_then(|tbl| tbl.get(off..)))
                .map(|tail| {
                    let end = tail
                        .iter()
                        .position(|&b| b == b'/' || b == b'\n' || b == 0)
                        .unwrap_or(tail.len());
                    String::from_utf8_lossy(&tail[..end]).into_owned()
                })
                .unwrap_or_else(|| trimmed.to_owned());
            if !is_ar_symbol_table(&resolved) && !payload.is_empty() {
                members.push((resolved, payload.to_vec()));
            }
        } else {
            let name = trimmed.trim_end_matches('/').to_owned();
            if !is_ar_symbol_table(&name) && !payload.is_empty() {
                members.push((name, payload.to_vec()));
            }
        }

        pos = payload_end + (payload_end & 1);
    }

    Ok(members)
}

fn is_ar_symbol_table(name: &str) -> bool {
    let clean = name.trim_end_matches('\0').trim();
    clean.is_empty()
        || clean == "/"
        || clean == "//"
        || clean == "/SYM64/"
        || clean.starts_with("__.SYMDEF")
}

/// Extract external relocation callee symbol names for Mach-O 64-bit `MH_OBJECT` (`.o`) sections.
/// Maps `section_vmaddr + reloc_offset -> symbol_name`.
pub fn extract_macho_object_reloc_callees(bytes: &[u8]) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    let Some(magic) = bytes.get(..4) else {
        return out;
    };
    let little = match magic {
        [0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xfe, 0xed, 0xfa, 0xcf] => false,
        _ => return out,
    };
    let u32_at = |off: usize| -> Option<u32> {
        let raw: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    let u64_at = |off: usize| -> Option<u64> {
        let raw: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(if little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        })
    };
    if u32_at(12) != Some(1) {
        return out;
    }
    let ncmds = u32_at(16).unwrap_or(0) as usize;
    let sizeofcmds = u32_at(20).unwrap_or(0) as usize;
    if 32 + sizeofcmds > bytes.len() {
        return out;
    }
    struct MachoSecReloc {
        addr: u64,
        reloff: usize,
        nreloc: usize,
    }
    let mut sections = Vec::new();
    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;
    let mut cur = 32usize;
    for _ in 0..ncmds {
        if cur + 8 > 32 + sizeofcmds {
            break;
        }
        let cmd = u32_at(cur).unwrap_or(0);
        let cmdsize = u32_at(cur + 4).unwrap_or(0) as usize;
        if cmdsize < 8 || cur + cmdsize > 32 + sizeofcmds {
            break;
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = u32_at(cur + 64).unwrap_or(0) as usize;
            for idx in 0..nsects {
                let s = cur + 72 + idx * 80;
                if s + 80 > cur + cmdsize {
                    break;
                }
                let addr = u64_at(s + 32).unwrap_or(0);
                let reloff = u32_at(s + 56).unwrap_or(0) as usize;
                let nreloc = u32_at(s + 60).unwrap_or(0) as usize;
                let flags = u32_at(s + 64).unwrap_or(0);
                let executable = (flags & 0x8000_0400) != 0 || (flags & 0xff) == 8;
                if executable && nreloc > 0 && reloff != 0 {
                    sections.push(MachoSecReloc {
                        addr,
                        reloff,
                        nreloc,
                    });
                }
            }
        } else if cmd == 2 && cmdsize >= 24 {
            symoff = u32_at(cur + 8).unwrap_or(0) as usize;
            nsyms = u32_at(cur + 12).unwrap_or(0) as usize;
            stroff = u32_at(cur + 16).unwrap_or(0) as usize;
            strsize = u32_at(cur + 20).unwrap_or(0) as usize;
        }
        cur += cmdsize;
    }
    if symoff == 0 || nsyms == 0 || stroff + strsize > bytes.len() {
        return out;
    }
    let strtab = &bytes[stroff..stroff + strsize];
    let sym_name = |sym_idx: usize| -> Option<String> {
        if sym_idx >= nsyms {
            return None;
        }
        let rec = symoff + sym_idx * 16;
        let strx = u32_at(rec)? as usize;
        let tail = strtab.get(strx..)?;
        let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let s = String::from_utf8_lossy(&tail[..nul]).into_owned();
        (!s.is_empty()).then_some(s)
    };

    for sec in sections {
        for r_idx in 0..sec.nreloc {
            let off = sec.reloff + r_idx * 8;
            let Some(r_addr) = u32_at(off) else {
                break;
            };
            let Some(info) = u32_at(off + 4) else {
                break;
            };
            let is_extern = (info >> 27) & 1 != 0;
            if is_extern {
                let sym_idx = (info & 0x00ff_ffff) as usize;
                if let Some(name) = sym_name(sym_idx) {
                    out.insert(sec.addr.wrapping_add(u64::from(r_addr)), name);
                }
            }
        }
    }
    out
}

fn clean_symbol_for_match(name: &str) -> &str {
    let bare = name.strip_prefix('_').unwrap_or(name);
    bare.split('@').next().unwrap_or(bare)
}

fn is_unnamed_func_name(name: &str) -> bool {
    name.starts_with("sub_")
        || name.starts_with("fn_")
        || name.starts_with("func_")
        || name.starts_with("__unnamed")
        || name.is_empty()
}

fn is_pure_padding_insn(arch: Architecture, insn: &Instruction) -> bool {
    let m = insn.mnemonic.as_str();
    match arch {
        Architecture::X86 | Architecture::X86_64 => {
            matches!(m, "nop" | "fnop" | "int3" | "ud2" | "endbr64" | "endbr32")
                || (m == "xchg" && {
                    let ops = split_operands(&insn.operands);
                    ops.len() == 2 && ops[0] == ops[1]
                })
        }
        Architecture::Arm64 => matches!(m, "nop" | "bti" | "hint"),
        Architecture::Xtensa => matches!(m, "nop" | "nop.n" | "memw"),
        _ => matches!(m, "nop"),
    }
}

fn classify_reg(arch: Architecture, token: &str) -> Option<&'static str> {
    let lower = token.trim().to_ascii_lowercase();
    let clean = lower.trim_matches(|c: char| matches!(c, '[' | ']' | '!' | '{' | '}'));
    match arch {
        Architecture::Arm64 => match clean {
            "sp" | "wsp" => Some("SP"),
            "fp" | "x29" | "w29" => Some("FP"),
            "lr" | "x30" | "w30" => Some("LR"),
            "xzr" | "wzr" => Some("ZR"),
            "nzcv" => Some("FLAGS"),
            _ => {
                if let Some(rest) = clean.strip_prefix('x')
                    && rest.parse::<u8>().is_ok_and(|n| n < 31)
                {
                    return Some("GPR64");
                }
                if let Some(rest) = clean.strip_prefix('w')
                    && rest.parse::<u8>().is_ok_and(|n| n < 31)
                {
                    return Some("GPR32");
                }
                if let Some(prefix) = clean.chars().next()
                    && matches!(prefix, 'v' | 'q' | 'd' | 's' | 'h' | 'b' | 'z')
                {
                    let num_part = clean[1..].split('.').next().unwrap_or("");
                    if num_part.parse::<u8>().is_ok_and(|n| n < 32) {
                        return Some("VEC");
                    }
                }
                if let Some(rest) = clean.strip_prefix('p') {
                    let num_part = rest
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .split('/')
                        .next()
                        .unwrap_or("");
                    if num_part.parse::<u8>().is_ok_and(|n| n < 16) {
                        return Some("MASK");
                    }
                }
                None
            }
        },
        Architecture::X86 | Architecture::X86_64 => match clean {
            "rsp" | "esp" | "sp" => Some("SP"),
            "rbp" | "ebp" | "bp" => Some("FP"),
            "rip" | "eip" => Some("PCREL"),
            "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11" | "r12"
            | "r13" | "r14" | "r15" => Some("GPR64"),
            "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "r8d" | "r9d" | "r10d" | "r11d"
            | "r12d" | "r13d" | "r14d" | "r15d" => Some("GPR32"),
            "ax" | "bx" | "cx" | "dx" | "si" | "di" => Some("GPR16"),
            "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl"
            | "spl" => Some("GPR8"),
            _ => {
                if clean.starts_with("xmm") || clean.starts_with("ymm") || clean.starts_with("zmm")
                {
                    return Some("VEC");
                }
                if let Some(r) = clean.strip_prefix('k')
                    && r.parse::<u8>().is_ok_and(|n| n < 8)
                {
                    return Some("MASK");
                }
                None
            }
        },
        Architecture::Arm | Architecture::Thumb => match clean {
            "sp" | "r13" => Some("SP"),
            "fp" | "r11" => Some("FP"),
            "lr" | "r14" => Some("LR"),
            "pc" | "r15" => Some("PC"),
            _ => {
                if let Some(rest) = clean.strip_prefix('r')
                    && rest.parse::<u8>().is_ok_and(|n| n <= 12)
                {
                    return Some("GPR32");
                }
                if let Some(prefix) = clean.chars().next()
                    && matches!(prefix, 's' | 'd' | 'q')
                {
                    let max_idx = if prefix == 'q' { 16 } else { 32 };
                    if clean[1..].parse::<u8>().is_ok_and(|n| n < max_idx) {
                        return Some("VEC");
                    }
                }
                None
            }
        },
        Architecture::Xtensa => match clean {
            "sp" | "a1" => Some("SP"),
            "a0" => Some("LR"),
            _ => {
                if let Some(rest) = clean.strip_prefix('a')
                    && rest.parse::<u8>().is_ok_and(|n| (2..=15).contains(&n))
                {
                    return Some("GPR32");
                }
                if let Some(rest) = clean.strip_prefix('f')
                    && rest.parse::<u8>().is_ok_and(|n| n < 16)
                {
                    return Some("VEC");
                }
                None
            }
        },
        _ => None,
    }
}

fn canonical_reg_exact(arch: Architecture, token: &str) -> Option<String> {
    let clean = token
        .trim()
        .to_ascii_lowercase()
        .trim_matches(|c: char| matches!(c, '[' | ']' | '!' | '{' | '}'))
        .to_owned();
    classify_reg(arch, &clean)?;
    Some(clean)
}

fn normalize_mem_operand(
    arch: Architecture,
    raw: &str,
    mask_pcrel: bool,
    exact_regs: bool,
) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if arch != Architecture::Arm64 && trimmed.contains("rip") {
        return "[PCREL]".into();
    }
    if mask_pcrel {
        return "[@PCREL_MEM]".into();
    }
    let mut out = String::with_capacity(trimmed.len() + 8);
    let mut tok = String::new();
    let flush = |tok: &mut String, out: &mut String| {
        if tok.is_empty() {
            return;
        }
        if mask_pcrel && (tok.starts_with("0x") || tok.parse::<u64>().is_ok_and(|v| v >= 0x1000)) {
            out.push_str("@OFF");
        } else if exact_regs {
            if let Some(r) = canonical_reg_exact(arch, tok) {
                out.push_str(&r);
            } else {
                out.push_str(tok);
            }
        } else if let Some(cls) = classify_reg(arch, tok) {
            out.push_str(cls);
        } else {
            out.push_str(tok);
        }
        tok.clear();
    };
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '#') {
            tok.push(ch);
        } else {
            flush(&mut tok, &mut out);
            if !ch.is_ascii_whitespace() {
                out.push(ch);
            }
        }
    }
    flush(&mut tok, &mut out);
    out
}

struct FunctionFingerprintRaw {
    fingerprint: WarpFunctionFingerprint,
    uuidv5_raw: [u8; 16],
    block_uuids_raw: Vec<[u8; 16]>,
    internal_callee_addrs: Vec<u64>,
}

fn is_unrelocated_wide_tail_jump(arch: Architecture, insn: &Instruction) -> bool {
    insn.flow == Flow::Jump
        && insn.target == Some(insn.address)
        && matches!(
            (arch, insn.size),
            (
                Architecture::Thumb | Architecture::Arm | Architecture::Arm64,
                4
            ) | (Architecture::X86 | Architecture::X86_64, 5)
        )
}

/// Drop spurious self-loops on unrelocated wide tail jumps (`b.w .` in `.o` files)
/// and fold a split single-instruction tail-jump block back into its sole fallthrough
/// predecessor so object and linked-ELF CFGs/GUIDs match identically.
fn normalize_blocks_for_warp<'a>(
    arch: Architecture,
    blocks: Vec<(u64, &'a [Instruction], Vec<usize>)>,
) -> Vec<(u64, Vec<&'a Instruction>, Vec<usize>)> {
    let mut norm: Vec<(u64, Vec<&'a Instruction>, Vec<usize>)> = blocks
        .into_iter()
        .map(|(addr, insns, succs)| (addr, insns.iter().collect(), succs))
        .collect();
    for (idx, (_, insns, succs)) in norm.iter_mut().enumerate() {
        if insns
            .last()
            .is_some_and(|i| is_unrelocated_wide_tail_jump(arch, i))
        {
            succs.retain(|&s| s != idx);
        }
    }
    loop {
        let mut merged = false;
        for b in 1..norm.len() {
            if norm[b].1.len() != 1 || !is_unrelocated_wide_tail_jump(arch, norm[b].1[0]) {
                continue;
            }
            let preds: Vec<usize> = (0..norm.len())
                .filter(|&p| p != b && norm[p].2.contains(&b))
                .collect();
            if preds.len() != 1 {
                continue;
            }
            let p = preds[0];
            if norm[p].2.len() != 1 {
                continue;
            }
            let Some(p_last) = norm[p].1.last().copied() else {
                continue;
            };
            let b_insn = norm[b].1[0];
            if p_last.address.saturating_add(u64::from(p_last.size)) != b_insn.address {
                continue;
            }
            norm[p].1.push(b_insn);
            norm[p].2.clear();
            norm[b].1.clear();
            norm[b].2.clear();
            merged = true;
            break;
        }
        if !merged {
            break;
        }
    }
    norm
}

/// Compute masked basic-block and function RFC 4122 UUIDv5 GUIDs.
pub fn compute_warp_uuidv5(
    analysis: &Analysis,
    function: &Function,
) -> Option<([u8; 16], Vec<[u8; 16]>)> {
    let body = analysis.function_body(function, BODY_INSN_LIMIT).ok()?;
    let raw_blocks = body.graph.native_blocks(&body.instructions);
    if raw_blocks.is_empty() {
        return None;
    }
    let blocks = normalize_blocks_for_warp(analysis.layout.architecture, raw_blocks);
    let addr_to_block: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .filter(|(_, (_, insns, _))| !insns.is_empty())
        .map(|(idx, (addr, _, _))| (*addr, idx))
        .collect();
    let mut visited = vec![false; blocks.len()];
    let mut postorder = Vec::with_capacity(blocks.len());
    fn dfs_post(
        idx: usize,
        blocks: &[(u64, Vec<&Instruction>, Vec<usize>)],
        visited: &mut [bool],
        postorder: &mut Vec<usize>,
    ) {
        if visited[idx] {
            return;
        }
        visited[idx] = true;
        for &succ in &blocks[idx].2 {
            if succ < blocks.len() {
                dfs_post(succ, blocks, visited, postorder);
            }
        }
        postorder.push(idx);
    }
    dfs_post(0, &blocks, &mut visited, &mut postorder);
    postorder.reverse();
    Some(compute_warp_uuidv5_rpo(
        analysis,
        &blocks,
        &postorder,
        &addr_to_block,
    ))
}

fn compute_warp_uuidv5_rpo(
    analysis: &Analysis,
    blocks: &[(u64, Vec<&Instruction>, Vec<usize>)],
    rpo_blocks: &[usize],
    addr_to_block: &BTreeMap<u64, usize>,
) -> ([u8; 16], Vec<[u8; 16]>) {
    let arch = analysis.layout.architecture;
    let mut bb_guids = Vec::with_capacity(rpo_blocks.len());
    let mut concat = Vec::with_capacity(rpo_blocks.len() * 16);
    for &orig_idx in rpo_blocks {
        let (_, insns, _) = &blocks[orig_idx];
        let mut bb_bytes = Vec::new();
        for insn in insns {
            if is_pure_padding_insn(arch, insn) {
                continue;
            }
            let raw = analysis.bytes_at(insn.address, usize::from(insn.size));
            let is_ext_branch = insn.flow == Flow::Call
                || is_unrelocated_wide_tail_jump(arch, insn)
                || (matches!(insn.flow, Flow::Jump | Flow::Conditional)
                    && insn.target.is_none_or(|t| !addr_to_block.contains_key(&t)));
            let (masked, _) = mask_relocatable_bytes(arch, raw, insn.address, is_ext_branch);
            bb_bytes.extend_from_slice(&masked);
        }
        if !bb_bytes.is_empty() {
            let bb_uuid = uuid_v5(&WARP_BB_NAMESPACE, &bb_bytes);
            bb_guids.push(bb_uuid);
            concat.extend_from_slice(&bb_uuid);
        }
    }
    let fn_uuid = uuid_v5(&WARP_FN_NAMESPACE, &concat);
    (fn_uuid, bb_guids)
}

fn fingerprint_function_raw(
    analysis: &Analysis,
    function: &Function,
    macho_relocs: &BTreeMap<u64, String>,
) -> Option<FunctionFingerprintRaw> {
    let body = analysis.function_body(function, BODY_INSN_LIMIT).ok()?;
    let raw_blocks = body.graph.native_blocks(&body.instructions);
    if raw_blocks.is_empty() {
        return None;
    }
    let arch = analysis.layout.architecture;
    let blocks = normalize_blocks_for_warp(arch, raw_blocks);
    let addr_to_block: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .filter(|(_, (_, insns, _))| !insns.is_empty())
        .map(|(idx, (addr, _, _))| (*addr, idx))
        .collect();

    // Deterministic RPO traversal from entry block (index 0).
    let mut visited = vec![false; blocks.len()];
    let mut postorder = Vec::with_capacity(blocks.len());
    fn dfs_post(
        idx: usize,
        blocks: &[(u64, Vec<&Instruction>, Vec<usize>)],
        visited: &mut [bool],
        postorder: &mut Vec<usize>,
    ) {
        if visited[idx] {
            return;
        }
        visited[idx] = true;
        for &succ in &blocks[idx].2 {
            if succ < blocks.len() {
                dfs_post(succ, blocks, visited, postorder);
            }
        }
        postorder.push(idx);
    }
    dfs_post(0, &blocks, &mut visited, &mut postorder);
    postorder.reverse();
    let rpo_blocks = postorder;
    let mut orig_to_rpo = vec![None; blocks.len()];
    for (rpo_id, &orig_idx) in rpo_blocks.iter().enumerate() {
        orig_to_rpo[orig_idx] = Some(rpo_id);
    }

    let mut basic_stream = String::new();
    let mut exact_stream = String::new();
    let mut cfg_stream = String::new();
    let mut insn_count = 0u32;
    let mut callee_names = Vec::new();
    let mut internal_callee_addrs = Vec::new();

    cfg_stream.push_str(&format!("N={};", rpo_blocks.len()));

    for (rpo_id, &orig_idx) in rpo_blocks.iter().enumerate() {
        let (_, insns, succs) = &blocks[orig_idx];
        let mut norm_succs = Vec::new();
        for &s in succs {
            if let Some(sr) = orig_to_rpo.get(s).copied().flatten() {
                norm_succs.push(sr);
            }
        }
        cfg_stream.push_str(&format!("B{rpo_id}:succ{norm_succs:?}"));

        // Track PC-relative page registers (`adrp`/`auipc`) so linked `#pageoff` and `.o` `#0` normalize identically.
        let mut pcrel_regs: BTreeSet<String> = BTreeSet::new();
        let mut block_calls = 0u32;

        basic_stream.push_str(&format!("B{rpo_id}:"));
        exact_stream.push_str(&format!("B{rpo_id}:"));

        for insn in insns {
            if is_pure_padding_insn(arch, insn) {
                continue;
            }
            insn_count += 1;
            let mnem = insn.mnemonic.to_ascii_lowercase();

            if insn.flow == Flow::Call {
                if arch == Architecture::X86
                    && let Some(target) = insn.target
                    && let Some(pic_reg) = crate::analysis::detect_x86_pic_thunk_reg(
                        target,
                        &analysis.layout,
                        analysis
                            .bytes
                            .get(analysis.layout.slice.clone())
                            .unwrap_or(&analysis.bytes),
                    )
                {
                    basic_stream.push_str("PIC_THUNK;");
                    exact_stream.push_str("PIC_THUNK;");
                    pcrel_regs.insert(pic_reg.to_owned());
                    continue;
                }
                block_calls += 1;
                basic_stream.push_str("CALL;");
                exact_stream.push_str("CALL;");

                // Collect callee identity (prefer target symbol / Mach-O reloc name).
                let reloc_name = (insn.address..insn.address + u64::from(insn.size.max(1)))
                    .find_map(|a| macho_relocs.get(&a).cloned());
                if let Some(rname) = reloc_name {
                    callee_names.push(rname);
                } else if let Some(target) = insn.target {
                    if target != insn.address
                        && let Some(sym) = analysis.symbol(target)
                    {
                        callee_names.push(sym.to_owned());
                    } else if target != insn.address
                        && let Some(target_fn) = analysis.function(target)
                    {
                        if is_unnamed_func_name(&target_fn.name) {
                            internal_callee_addrs.push(target);
                        } else {
                            callee_names.push(target_fn.name.clone());
                        }
                    } else if target != insn.address {
                        internal_callee_addrs.push(target);
                    }
                }
                pcrel_regs.clear();
                continue;
            }

            if matches!(insn.flow, Flow::Jump | Flow::Conditional) {
                let target_tok = if is_unrelocated_wide_tail_jump(arch, insn) {
                    let reloc_name = (insn.address..insn.address + u64::from(insn.size.max(1)))
                        .find_map(|a| macho_relocs.get(&a).cloned());
                    if let Some(rname) = reloc_name {
                        callee_names.push(rname);
                    }
                    "@TAIL".to_owned()
                } else if let Some(t) = insn.target {
                    if let Some(&b_orig) = addr_to_block.get(&t)
                        && let Some(b_rpo) = orig_to_rpo[b_orig]
                    {
                        format!("B{b_rpo}")
                    } else if insn.flow == Flow::Jump {
                        // Tail call to another function
                        let reloc_name = (insn.address..insn.address + u64::from(insn.size.max(1)))
                            .find_map(|a| macho_relocs.get(&a).cloned());
                        if let Some(rname) = reloc_name {
                            callee_names.push(rname);
                        } else if t != insn.address {
                            if let Some(sym) = analysis.symbol(t) {
                                callee_names.push(sym.to_owned());
                            } else {
                                internal_callee_addrs.push(t);
                            }
                        }
                        "@TAIL".to_owned()
                    } else {
                        "@EXT".to_owned()
                    }
                } else {
                    "@IND".to_owned()
                };
                basic_stream.push_str(&format!("{mnem} {target_tok};"));
                exact_stream.push_str(&format!("{mnem} {target_tok};"));
                continue;
            }

            // Detect PC-relative base generation instructions (`adrp`, `adr`, `auipc`).
            let ops = split_operands(&insn.operands);
            if arch == Architecture::X86
                && mnem == "add"
                && ops.len() == 2
                && let Some(rd) = canonical_reg_exact(arch, ops[0])
                && pcrel_regs.contains(&rd)
                && immediate(ops[1]).is_some()
            {
                let reg_tok_b = classify_reg(arch, ops[0]).unwrap_or("REG");
                basic_stream.push_str(&format!("add {reg_tok_b},@PCREL;"));
                exact_stream.push_str(&format!("add {rd},@PCREL;"));
                continue;
            }
            if matches!(mnem.as_str(), "adrp" | "adr" | "auipc") && !ops.is_empty() {
                if let Some(rd) = canonical_reg_exact(arch, ops[0]) {
                    pcrel_regs.insert(rd);
                }
                let reg_tok_b = classify_reg(arch, ops[0]).unwrap_or("REG");
                let reg_tok_e = canonical_reg_exact(arch, ops[0]).unwrap_or_else(|| "reg".into());
                basic_stream.push_str(&format!("{mnem} {reg_tok_b},@PCREL;"));
                exact_stream.push_str(&format!("{mnem} {reg_tok_e},@PCREL;"));
                continue;
            }

            let has_reloc_at_insn = (insn.address..insn.address + u64::from(insn.size.max(1)))
                .any(|a| macho_relocs.contains_key(&a));
            let uses_pcrel_reg = ops.iter().skip(1).any(|op| {
                let clean = op.trim().to_ascii_lowercase();
                pcrel_regs.iter().any(|r| clean.contains(r))
            }) || insn.data_target.is_some()
                || has_reloc_at_insn;

            let mut b_ops = Vec::with_capacity(ops.len());
            let mut e_ops = Vec::with_capacity(ops.len());
            for (op_idx, op) in ops.iter().enumerate() {
                if op.contains('[') {
                    b_ops.push(normalize_mem_operand(arch, op, uses_pcrel_reg, false));
                    e_ops.push(normalize_mem_operand(arch, op, uses_pcrel_reg, true));
                } else if let Some(cls) = classify_reg(arch, op) {
                    b_ops.push(cls.to_owned());
                    e_ops.push(
                        canonical_reg_exact(arch, op).unwrap_or_else(|| op.to_ascii_lowercase()),
                    );
                } else if immediate(op).is_some() {
                    if uses_pcrel_reg
                        || (op_idx > 0
                            && immediate(op).is_some_and(|v| {
                                (0x10_0000..=0xffff_ffff_ffff).contains(&v) && has_reloc_at_insn
                            }))
                    {
                        b_ops.push("@PAGEOFF".into());
                        e_ops.push("@PAGEOFF".into());
                    } else {
                        b_ops.push(op.trim().to_ascii_lowercase());
                        e_ops.push(op.trim().to_ascii_lowercase());
                    }
                } else {
                    b_ops.push(op.trim().to_ascii_lowercase());
                    e_ops.push(op.trim().to_ascii_lowercase());
                }
            }

            if let Some(dst_op) = ops.first()
                && let Some(rd) = canonical_reg_exact(arch, dst_op)
                && !uses_pcrel_reg
            {
                pcrel_regs.remove(&rd);
            }

            basic_stream.push_str(&mnem);
            exact_stream.push_str(&mnem);
            if !b_ops.is_empty() {
                basic_stream.push(' ');
                basic_stream.push_str(&b_ops.join(","));
                exact_stream.push(' ');
                exact_stream.push_str(&e_ops.join(","));
            }
            basic_stream.push(';');
            exact_stream.push(';');
        }
        cfg_stream.push_str(&format!("(calls={block_calls});"));
    }

    // Also include explicit Graph edges for structural robustness.
    let mut edge_sigs = Vec::new();
    for e in &body.graph.edges {
        if let (Some(f), Some(t)) = (
            orig_to_rpo.get(e.from).copied().flatten(),
            orig_to_rpo.get(e.to).copied().flatten(),
        ) {
            let k = match e.kind {
                EdgeKind::Fallthrough => 'F',
                EdgeKind::Taken => 'T',
                EdgeKind::Jump => 'J',
            };
            edge_sigs.push(format!("{f}>{t}:{k}"));
        }
    }
    edge_sigs.sort();
    cfg_stream.push_str(&edge_sigs.join(","));

    let hash32 = |s: &str| -> String {
        let mut full = sha256_hex(s.as_bytes());
        full.truncate(32);
        full
    };

    callee_names.sort();
    callee_names.dedup();
    internal_callee_addrs.sort();
    internal_callee_addrs.dedup();

    let (uuidv5_raw, block_uuids_raw) =
        compute_warp_uuidv5_rpo(analysis, &blocks, &rpo_blocks, &addr_to_block);

    Some(FunctionFingerprintRaw {
        fingerprint: WarpFunctionFingerprint {
            basic_guid: hash32(&basic_stream),
            cfg_guid: hash32(&cfg_stream),
            exact_guid: hash32(&exact_stream),
            insn_count,
            block_count: rpo_blocks.len() as u32,
            callee_names,
            callee_guids: Vec::new(),
            uuidv5_guid: format_uuid(&uuidv5_raw),
            architecture: format!("{arch:?}"),
            bits: analysis.layout.bits,
        },
        uuidv5_raw,
        block_uuids_raw,
        internal_callee_addrs,
    })
}

fn compute_analysis_fingerprints_with_uuids(
    analysis: &Analysis,
    macho_relocs: &BTreeMap<u64, String>,
) -> BTreeMap<u64, FunctionFingerprintRaw> {
    let mut raws: BTreeMap<u64, FunctionFingerprintRaw> = BTreeMap::new();
    let mut addr_to_guid = BTreeMap::new();
    for func in &analysis.functions {
        if let Some(raw) = fingerprint_function_raw(analysis, func, macho_relocs) {
            addr_to_guid.insert(func.start, raw.fingerprint.basic_guid.clone());
            raws.insert(func.start, raw);
        }
    }
    let mut out = BTreeMap::new();
    for (addr, mut raw) in raws {
        let mut cguids = Vec::new();
        for caddr in &raw.internal_callee_addrs {
            if let Some(g) = addr_to_guid.get(caddr) {
                cguids.push(g.clone());
            }
        }
        cguids.sort();
        cguids.dedup();
        raw.fingerprint.callee_guids = cguids;
        out.insert(addr, raw);
    }
    out
}

fn find_prototype<'a>(
    types: &'a TypeLibrary,
    symbol: &str,
) -> Option<(&'a str, &'a FunctionSignature)> {
    if let Some((k, v)) = types.functions.get_key_value(symbol) {
        return Some((k.as_str(), v));
    }
    let norm = clean_symbol_for_match(normalize_symbol_name(symbol));
    if let Some((k, v)) = types.functions.get_key_value(norm) {
        return Some((k.as_str(), v));
    }
    let underscored = format!("_{norm}");
    types
        .functions
        .get_key_value(&underscored)
        .map(|(k, v)| (k.as_str(), v))
}

fn format_type_kind(ty: &zeus_types::TypeKind) -> String {
    use zeus_types::TypeKind;
    match ty {
        TypeKind::Void => "void".into(),
        TypeKind::Bool => "bool".into(),
        TypeKind::Int { bits, signed } => {
            let prefix = if *signed { "int" } else { "uint" };
            format!("{prefix}{bits}_t")
        }
        TypeKind::Float { bits: 32 } => "float".into(),
        TypeKind::Float { bits: 64 } => "double".into(),
        TypeKind::Float { bits } => format!("_Float{bits}"),
        TypeKind::Pointer(inner) => format!("{} *", format_type_kind(inner)),
        TypeKind::Named(name) => name.clone(),
        TypeKind::Array { elem, len } => format!("{}[{len}]", format_type_kind(elem)),
        _ => "uintptr_t".into(),
    }
}

fn format_prototype(name: &str, sig: &FunctionSignature) -> String {
    let params: Vec<String> = sig
        .params
        .iter()
        .enumerate()
        .map(|(idx, (pname, pty))| {
            let clean = if pname.trim().is_empty() {
                format!("arg{idx}")
            } else {
                pname.clone()
            };
            format!("{} {clean}", format_type_kind(pty))
        })
        .collect();
    let joined = if params.is_empty() {
        "void".to_owned()
    } else if sig.variadic {
        format!("{}, ...", params.join(", "))
    } else {
        params.join(", ")
    };
    format!("{} {name}({joined});", format_type_kind(&sig.return_type))
}

/// Build a HoZ native binary signature pack file (`WARP` + `WRCK` + zlib) from `.a`, `.o`, or binaries.
pub fn build_warp_file(
    inputs: &[PathBuf],
    output: &Path,
    header_source: Option<&str>,
) -> Result<WarpBuildReport, String> {
    build_warp_pack_inner(inputs, output, header_source, true)
}

/// Build a `.zsigpack` v2 (`redb`) or HoZ native binary signature pack
/// (binary container selected when `output` ends with `.warp`).
pub fn build_warp_pack(
    inputs: &[PathBuf],
    output: &Path,
    header_source: Option<&str>,
) -> Result<WarpBuildReport, String> {
    let is_warp = output
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("warp"));
    build_warp_pack_inner(inputs, output, header_source, is_warp)
}

fn build_warp_pack_inner(
    inputs: &[PathBuf],
    output: &Path,
    header_source: Option<&str>,
    write_warp_flatbuf: bool,
) -> Result<WarpBuildReport, String> {
    if inputs.is_empty() {
        return Err("Provide at least one static archive, object file, or binary input.".into());
    }
    let mut header_types = TypeLibrary::default();
    if let Some(src) = header_source
        && !src.trim().is_empty()
    {
        header_types.load_c_header(src)?;
    }

    let mut buckets: BTreeMap<String, Vec<WarpEntry>> = BTreeMap::new();
    let mut warp_funcs: Vec<WarpSignatureFunction> = Vec::new();
    let mut warp_uuids: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut merged_types = header_types.clone();
    let mut member_count = 0usize;
    let mut entry_count = 0usize;
    let mut prototype_count = 0usize;
    let mut arch_name = String::new();
    let mut bits = 0u8;

    let mut process_object = |member_name: &str, bytes: Vec<u8>| -> Result<(), String> {
        member_count += 1;
        let arc_bytes: std::sync::Arc<[u8]> = bytes.into();
        let analysis = Analysis::analyze(arc_bytes.clone(), None, None)?;
        if arch_name.is_empty() {
            arch_name = format!("{:?}", analysis.layout.architecture);
            bits = analysis.layout.bits;
        }
        let relocs = extract_macho_object_reloc_callees(&analysis.bytes);
        let raws = compute_analysis_fingerprints_with_uuids(&analysis, &relocs);

        let mut dbg_protos: BTreeMap<u64, FunctionSignature> = BTreeMap::new();
        if let Some(dbg) = analysis.embedded_debug() {
            let _ = zeus_types::pack::merge(&mut merged_types, dbg.types.clone());
            dbg_protos.extend(dbg.prototypes.clone());
        }

        for func in &analysis.functions {
            let unnamed = is_unnamed_func_name(&func.name);
            let Some(raw) = raws.get(&func.start) else {
                continue;
            };
            let fp = &raw.fingerprint;
            if fp.insn_count == 0 {
                continue;
            }
            let proto = if let Some((_, sig)) = find_prototype(&header_types, &func.name) {
                prototype_count += 1;
                Some(format_prototype(clean_symbol_for_match(&func.name), sig))
            } else if let Some(sig) = dbg_protos.get(&func.start) {
                prototype_count += 1;
                merged_types
                    .functions
                    .insert(clean_symbol_for_match(&func.name).to_owned(), sig.clone());
                Some(format_prototype(clean_symbol_for_match(&func.name), sig))
            } else {
                None
            };
            let demangled = zeus_formats::demangle::demangle(&func.name);
            let constraints: Vec<WarpConstraint> = raw
                .internal_callee_addrs
                .iter()
                .filter_map(|ca| {
                    raws.get(ca).map(|c| WarpConstraint {
                        guid: c.uuidv5_raw,
                        offset: 0,
                    })
                })
                .collect();

            if write_warp_flatbuf {
                warp_uuids.insert(raw.uuidv5_raw);
                warp_funcs.push(WarpSignatureFunction {
                    guid: raw.uuidv5_raw,
                    symbol_name: func.name.clone(),
                    demangled_name: demangled.clone().unwrap_or_default(),
                    prototype: proto.clone().unwrap_or_default(),
                    block_guids: raw.block_uuids_raw.clone(),
                    constraints,
                });
            }

            let entry = WarpEntry {
                symbol_name: func.name.clone(),
                demangled_name: demangled,
                prototype: proto,
                source_member: member_name.to_owned(),
                fingerprint: fp.clone(),
            };
            let bucket = buckets.entry(fp.basic_guid.clone()).or_default();
            // Deduplicate identical entries across object files. Entries with
            // the same fingerprint collapse when either side is unnamed: an
            // unnamed entry carries no name to preserve, and keeping clones
            // would only manufacture callgraph ambiguity for the same bytes.
            if !bucket.iter().any(|e| {
                e.fingerprint.exact_guid == entry.fingerprint.exact_guid
                    && e.fingerprint.cfg_guid == entry.fingerprint.cfg_guid
                    && (e.symbol_name == entry.symbol_name
                        || unnamed
                        || is_unnamed_func_name(&e.symbol_name))
            }) {
                bucket.push(entry);
                entry_count += 1;
            }
        }
        Ok(())
    };

    for path in inputs {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("Failed reading WARP input `{}`: {e}", path.display()))?;
        if bytes.starts_with(b"!<arch>\n") {
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("archive.a");
            for (member_name, obj_bytes) in extract_ar_members(&bytes)? {
                let tag = format!("{label}:{member_name}");
                let _ = process_object(&tag, obj_bytes);
            }
        } else {
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("binary");
            process_object(label, bytes)?;
        }
    }

    if entry_count == 0 {
        return Err(
            "No fingerprintable functions could be extracted from the supplied inputs.".into(),
        );
    }

    let folder = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(folder).map_err(|e| {
        format!(
            "Cannot create pack output directory `{}`: {e}",
            folder.display()
        )
    })?;
    let temp = tempfile::NamedTempFile::new_in(folder)
        .map_err(|e| format!("Failed creating temporary WARP pack: {e}"))?;

    if write_warp_flatbuf {
        let types_json = serde_json::to_string(&merged_types).map_err(|e| e.to_string())?;
        let wf = WarpFile {
            version: 1,
            flags: 0,
            chunks: vec![WarpChunk {
                kind: WarpChunkKind::Signature,
                compression: WarpCompression::Zlib,
                target: WarpTarget {
                    architecture: arch_name.clone(),
                    platform: "generic".into(),
                },
                functions: warp_funcs,
                types_json,
            }],
        };
        let encoded = encode_warp_file(&wf)?;
        std::fs::write(temp.path(), encoded)
            .map_err(|e| format!("Failed writing .warp FlatBuffers container: {e}"))?;
        if output.exists() {
            let _ = std::fs::remove_file(output);
        }
        temp.persist(output)
            .map_err(|e| format!("Failed publishing .warp to `{}`: {e}", output.display()))?;
        return Ok(WarpBuildReport {
            pack_path: output.display().to_string(),
            version: 1,
            source_count: inputs.len(),
            member_count,
            entry_count,
            unique_guid_count: warp_uuids.len(),
            prototype_count,
            architecture: arch_name,
            bits,
        });
    }

    {
        let db = Database::builder()
            .set_cache_size(PACK_CACHE_BYTES)
            .create(temp.path())
            .map_err(|e| format!("Failed initializing .zsigpack database: {e}"))?;
        let write = db
            .begin_write()
            .map_err(|e| format!("Failed opening .zsigpack transaction: {e}"))?;
        {
            let mut meta = write
                .open_table(META_TABLE)
                .map_err(|e| format!("Failed opening warp_meta: {e}"))?;
            meta.insert("version", PACK_VERSION)
                .map_err(|e| e.to_string())?;
            meta.insert("architecture", arch_name.as_str())
                .map_err(|e| e.to_string())?;
            meta.insert("bits", bits.to_string().as_str())
                .map_err(|e| e.to_string())?;
            meta.insert("source_count", inputs.len().to_string().as_str())
                .map_err(|e| e.to_string())?;
            meta.insert("entry_count", entry_count.to_string().as_str())
                .map_err(|e| e.to_string())?;
        }
        {
            let mut funcs = write
                .open_table(FUNC_TABLE)
                .map_err(|e| format!("Failed opening warp_functions: {e}"))?;
            for (guid, entries) in &buckets {
                let json = serde_json::to_string(entries).map_err(|e| e.to_string())?;
                funcs
                    .insert(guid.as_str(), json.as_str())
                    .map_err(|e| e.to_string())?;
            }
        }
        {
            let mut types_tbl = write
                .open_table(TYPES_TABLE)
                .map_err(|e| format!("Failed opening warp_types: {e}"))?;
            let json = serde_json::to_string(&merged_types).map_err(|e| e.to_string())?;
            types_tbl
                .insert("type_library", json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())?;
    }
    if output.exists() {
        let _ = std::fs::remove_file(output);
    }
    temp.persist(output)
        .map_err(|e| format!("Failed publishing .zsigpack to `{}`: {e}", output.display()))?;

    Ok(WarpBuildReport {
        pack_path: output.display().to_string(),
        version: 2,
        source_count: inputs.len(),
        member_count,
        entry_count,
        unique_guid_count: buckets.len(),
        prototype_count,
        architecture: arch_name,
        bits,
    })
}

type LoadedWarpPack = (String, BTreeMap<String, Vec<WarpEntry>>, TypeLibrary);

fn load_warp_pack(pack_path: &Path) -> Result<LoadedWarpPack, String> {
    let db = Database::builder()
        .set_cache_size(PACK_CACHE_BYTES)
        .open(pack_path)
        .map_err(|e| format!("Cannot open WARP .zsigpack `{}`: {e}", pack_path.display()))?;
    let read = db.begin_read().map_err(|e| e.to_string())?;
    let meta = read.open_table(META_TABLE).map_err(|e| e.to_string())?;
    let version = meta
        .get("version")
        .map_err(|e| e.to_string())?
        .map(|v| v.value().to_owned())
        .unwrap_or_default();
    if version != PACK_VERSION {
        return Err(format!("Unsupported .zsigpack version `{version}`."));
    }
    let arch = meta
        .get("architecture")
        .map_err(|e| e.to_string())?
        .map(|v| v.value().to_owned())
        .unwrap_or_default();

    let func_table = read.open_table(FUNC_TABLE).map_err(|e| e.to_string())?;
    let mut map = BTreeMap::new();
    for item in func_table.iter().map_err(|e| e.to_string())? {
        let (k, v) = item.map_err(|e| e.to_string())?;
        let entries: Vec<WarpEntry> = serde_json::from_str(v.value()).map_err(|e| e.to_string())?;
        map.insert(k.value().to_owned(), entries);
    }

    let types = if let Ok(tbl) = read.open_table(TYPES_TABLE) {
        if let Some(val) = tbl.get("type_library").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).unwrap_or_default()
        } else {
            TypeLibrary::default()
        }
    } else {
        TypeLibrary::default()
    };
    Ok((arch, map, types))
}

/// Match target binary functions against a HoZ native binary signature pack by masked UUIDv5 GUIDs.
pub fn match_warp_file(
    analysis: &Analysis,
    warp_path: &Path,
    min_confidence: f64,
) -> Result<WarpMatchReport, String> {
    let bytes = std::fs::read(warp_path)
        .map_err(|e| format!("Cannot read WARP file `{}`: {e}", warp_path.display()))?;
    let wf = decode_warp_file(&bytes)?;
    let mut buckets: BTreeMap<String, Vec<WarpEntry>> = BTreeMap::new();
    let mut pack_types = TypeLibrary::default();
    for chunk in wf.chunks {
        if !chunk.types_json.trim().is_empty()
            && let Ok(tl) = serde_json::from_str::<TypeLibrary>(&chunk.types_json)
        {
            let _ = zeus_types::pack::merge(&mut pack_types, tl);
        }
        for func in chunk.functions {
            let uuid_str = format_uuid(&func.guid);
            let callee_guids: Vec<String> = func
                .constraints
                .iter()
                .map(|c| format_uuid(&c.guid))
                .collect();
            let entry = WarpEntry {
                symbol_name: func.symbol_name,
                demangled_name: (!func.demangled_name.is_empty()).then_some(func.demangled_name),
                prototype: (!func.prototype.is_empty()).then_some(func.prototype),
                source_member: chunk.target.architecture.clone(),
                fingerprint: WarpFunctionFingerprint {
                    basic_guid: uuid_str.clone(),
                    cfg_guid: uuid_str.clone(),
                    exact_guid: uuid_str.clone(),
                    insn_count: 1,
                    block_count: func.block_guids.len() as u32,
                    callee_names: Vec::new(),
                    callee_guids,
                    uuidv5_guid: uuid_str.clone(),
                    architecture: chunk.target.architecture.clone(),
                    bits: 0,
                },
            };
            buckets.entry(uuid_str).or_default().push(entry);
        }
    }
    match_with_buckets(
        analysis,
        warp_path,
        1,
        &buckets,
        pack_types,
        min_confidence,
        true,
    )
}

/// Fast header/metadata peek returning the target architecture string of a `.zsigpack` or `.warp` file.
pub fn peek_warp_pack_target(pack_path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(pack_path).ok()?;
    use std::io::Read;
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_ok() && &magic == b"WARP" {
        drop(f);
        let bytes = std::fs::read(pack_path).ok()?;
        let wf = decode_warp_file(&bytes).ok()?;
        return wf.chunks.first().map(|c| c.target.architecture.clone());
    }
    drop(f);
    let db = Database::builder()
        .set_cache_size(1024 * 1024)
        .open_read_only(pack_path)
        .ok()?;
    let read = db.begin_read().ok()?;
    let meta = read.open_table(META_TABLE).ok()?;
    let arch = meta.get("architecture").ok()??.value().to_owned();
    (!arch.is_empty()).then_some(arch)
}

/// Check whether a binary `Layout` architecture matches a normalized pack architecture tag.
pub fn arch_matches_warp_target(layout: &zeus_core::arch::Layout, pack_arch: &str) -> bool {
    let norm = pack_arch.trim().to_ascii_lowercase();
    match layout.architecture {
        Architecture::X86_64 => matches!(norm.as_str(), "x86_64" | "x86-64" | "amd64" | "x64"),
        Architecture::X86 => matches!(norm.as_str(), "x86" | "i386" | "i686" | "ia32"),
        Architecture::Arm64 => matches!(norm.as_str(), "arm64" | "aarch64"),
        Architecture::Arm | Architecture::Thumb => {
            matches!(
                norm.as_str(),
                "arm" | "armv7" | "armv7l" | "arm32" | "thumb"
            )
        }
        Architecture::Mips32 => matches!(norm.as_str(), "mips" | "mips32" | "mipsel"),
        Architecture::Mips64 => matches!(norm.as_str(), "mips64" | "mips64el"),
        Architecture::RiscV32 => matches!(norm.as_str(), "riscv32" | "rv32"),
        Architecture::RiscV64 => matches!(norm.as_str(), "riscv64" | "rv64"),
        Architecture::Xtensa => matches!(norm.as_str(), "xtensa" | "esp32"),
        other => norm == format!("{other:?}").to_ascii_lowercase(),
    }
}

/// Match target binary functions against a `.zsigpack` v2 pack or HoZ native binary signature pack.
pub fn match_warp_pack(
    analysis: &Analysis,
    pack_path: &Path,
    min_confidence: f64,
) -> Result<WarpMatchReport, String> {
    if let Ok(mut f) = std::fs::File::open(pack_path) {
        use std::io::Read;
        let mut magic = [0u8; 4];
        if f.read_exact(&mut magic).is_ok() && &magic == b"WARP" {
            return match_warp_file(analysis, pack_path, min_confidence);
        }
    }
    let (_pack_arch, buckets, pack_types) = load_warp_pack(pack_path)?;
    match_with_buckets(
        analysis,
        pack_path,
        2,
        &buckets,
        pack_types,
        min_confidence,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn match_target_function(
    addr: u64,
    existing_name: &str,
    best: &WarpEntry,
    fp: &WarpFunctionFingerprint,
    lookup: &str,
    threshold: f64,
    use_uuidv5: bool,
    resolved: &mut BTreeMap<u64, WarpMatch>,
) {
    let cfg_matched = use_uuidv5 || best.fingerprint.cfg_guid == fp.cfg_guid;
    let exact_matched = use_uuidv5 || best.fingerprint.exact_guid == fp.exact_guid;
    let conf = match (cfg_matched, exact_matched) {
        (true, true) => 0.98,
        (true, false) => 0.92,
        (false, true) => 0.89,
        (false, false) => 0.85,
    };
    if conf < threshold {
        return;
    }
    resolved.insert(
        addr,
        WarpMatch {
            address: addr,
            existing_name: existing_name.to_owned(),
            matched_symbol: best.symbol_name.clone(),
            confidence: conf,
            basic_guid: lookup.to_owned(),
            cfg_matched,
            exact_matched,
            disambiguated_by_callgraph: false,
            has_prototype: best.prototype.is_some(),
        },
    );
}

fn match_with_buckets(
    analysis: &Analysis,
    pack_path: &Path,
    version: u32,
    buckets: &BTreeMap<String, Vec<WarpEntry>>,
    pack_types: TypeLibrary,
    min_confidence: f64,
    use_uuidv5: bool,
) -> Result<WarpMatchReport, String> {
    let threshold = min_confidence.clamp(0.50, 0.99);
    let macho_relocs = extract_macho_object_reloc_callees(&analysis.bytes);
    let raws = compute_analysis_fingerprints_with_uuids(analysis, &macho_relocs);
    let target_fps: BTreeMap<u64, WarpFunctionFingerprint> = raws
        .iter()
        .map(|(&addr, r)| (addr, r.fingerprint.clone()))
        .collect();
    let guid_key = |fp: &WarpFunctionFingerprint| -> String {
        if use_uuidv5 {
            fp.uuidv5_guid.clone()
        } else {
            fp.basic_guid.clone()
        }
    };

    // Collect caller -> callee edges among functions in target `Analysis`.
    let mut callers_of: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut callees_of: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for func in &analysis.functions {
        if let Ok(body) = analysis.function_body(func, BODY_INSN_LIMIT) {
            for insn in body.instructions.iter() {
                if insn.flow == Flow::Call
                    && let Some(t) = insn.target
                    && t != insn.address
                    && analysis.function(t).is_some()
                {
                    callees_of.entry(func.start).or_default().push(t);
                    callers_of.entry(t).or_default().push(func.start);
                }
            }
        }
    }

    let mut resolved: BTreeMap<u64, WarpMatch> = BTreeMap::new();
    let mut pending: Vec<u64> = Vec::new();
    let mut ambiguous_count = 0usize;
    let mut disambiguated_count = 0usize;

    // Pass 1: Unique bucket matches (and multi-entry buckets collapsing to one clean symbol name).
    for func in &analysis.functions {
        let Some(fp) = target_fps.get(&func.start) else {
            continue;
        };
        if fp.insn_count < 3 {
            continue;
        }
        let has_structural_complexity = fp.insn_count >= 4
            || fp.block_count >= 2
            || !fp.callee_guids.is_empty()
            || !fp.callee_names.is_empty();
        let lookup = guid_key(fp);
        let Some(cands) = buckets.get(&lookup) else {
            continue;
        };
        let named_cands: Vec<&WarpEntry> = cands
            .iter()
            .filter(|c| !is_unnamed_func_name(&c.symbol_name))
            .collect();
        let distinct_names: BTreeSet<&str> = named_cands
            .iter()
            .map(|c| clean_symbol_for_match(&c.symbol_name))
            .collect();
        if distinct_names.len() != 1 {
            // Fingerprint-only bucket (stripped source): still match, since
            // the fingerprint is the identity signal, preferring the entry
            // that shares the exact fingerprint and any named candidate over
            // `sub_*` placeholders. Multiple distinct names stay ambiguous.
            let best: Option<&WarpEntry> = named_cands
                .iter()
                .find(|c| c.fingerprint.exact_guid == fp.exact_guid)
                .copied()
                .or_else(|| {
                    cands
                        .iter()
                        .find(|c| c.fingerprint.exact_guid == fp.exact_guid)
                })
                .or_else(|| cands.first());
            let Some(best) = best.filter(|_| distinct_names.is_empty()) else {
                if has_structural_complexity {
                    pending.push(func.start);
                }
                continue;
            };
            if !has_structural_complexity && best.fingerprint.exact_guid != fp.exact_guid {
                continue;
            }
            match_target_function(
                func.start,
                &func.name,
                best,
                fp,
                &lookup,
                threshold,
                use_uuidv5,
                &mut resolved,
            );
            continue;
        }
        if !has_structural_complexity {
            continue;
        }
        match_target_function(
            func.start,
            &func.name,
            named_cands[0],
            fp,
            &lookup,
            threshold,
            use_uuidv5,
            &mut resolved,
        );
    }

    // Pass 2: Iterative call-graph collision disambiguation (fixed point up to 5 rounds).
    let mut unresolved: Vec<u64> = Vec::new();
    for _round in 0..5 {
        let mut next_pending = Vec::new();
        let mut made_progress = false;
        for addr in pending.drain(..) {
            let Some(fp) = target_fps.get(&addr) else {
                continue;
            };
            let lookup = guid_key(fp);
            let Some(cands) = buckets.get(&lookup) else {
                continue;
            };
            let func = analysis.function(addr).unwrap();

            // Gather known callee names & callee GUIDs at `addr`.
            let mut target_callee_names: BTreeSet<String> = fp
                .callee_names
                .iter()
                .map(|n| clean_symbol_for_match(n).to_owned())
                .collect();
            let mut target_callee_guids: BTreeSet<String> = if use_uuidv5 {
                raws.get(&addr)
                    .map(|r| {
                        r.internal_callee_addrs
                            .iter()
                            .filter_map(|ca| target_fps.get(ca).map(|cf| cf.uuidv5_guid.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                fp.callee_guids.iter().cloned().collect()
            };
            if let Some(callees) = callees_of.get(&addr) {
                for &caddr in callees {
                    if let Some(m) = resolved.get(&caddr) {
                        target_callee_names
                            .insert(clean_symbol_for_match(&m.matched_symbol).to_owned());
                        target_callee_guids.insert(m.basic_guid.clone());
                    } else if let Some(cf) = analysis.function(caddr)
                        && !is_unnamed_func_name(&cf.name)
                    {
                        target_callee_names.insert(clean_symbol_for_match(&cf.name).to_owned());
                    }
                }
            }

            let mut scored: Vec<(f64, &WarpEntry, bool)> = cands
                .iter()
                .map(|cand| {
                    let mut score = 0.45f64;
                    let mut used_cg = false;
                    if use_uuidv5 || cand.fingerprint.cfg_guid == fp.cfg_guid {
                        score += 0.15;
                    }
                    if use_uuidv5 || cand.fingerprint.exact_guid == fp.exact_guid {
                        score += 0.15;
                    }

                    // Callee name & GUID overlap
                    let cand_cnames: BTreeSet<String> = cand
                        .fingerprint
                        .callee_names
                        .iter()
                        .map(|n| clean_symbol_for_match(n).to_owned())
                        .collect();
                    let cand_cguids: BTreeSet<String> =
                        cand.fingerprint.callee_guids.iter().cloned().collect();

                    let name_hits = cand_cnames.intersection(&target_callee_names).count();
                    let guid_hits = cand_cguids.intersection(&target_callee_guids).count();
                    let total_cand_callees = cand_cnames.len().max(cand_cguids.len());
                    if total_cand_callees > 0 && (name_hits > 0 || guid_hits > 0) {
                        let frac = (name_hits.max(guid_hits) as f64) / (total_cand_callees as f64);
                        score += 0.35 * frac.clamp(0.0, 1.0);
                        used_cg = true;
                    }

                    // Caller evidence: any resolved caller whose pack entry expects `cand`
                    if let Some(callers) = callers_of.get(&addr) {
                        let cand_clean = clean_symbol_for_match(&cand.symbol_name);
                        for &caller_addr in callers {
                            if let Some(rm) = resolved.get(&caller_addr)
                                && let Some(caller_bucket) = buckets.get(&rm.basic_guid)
                                && caller_bucket.iter().any(|ce| {
                                    clean_symbol_for_match(&ce.symbol_name)
                                        == clean_symbol_for_match(&rm.matched_symbol)
                                        && (ce
                                            .fingerprint
                                            .callee_names
                                            .iter()
                                            .any(|cn| clean_symbol_for_match(cn) == cand_clean)
                                            || ce
                                                .fingerprint
                                                .callee_guids
                                                .iter()
                                                .any(|cg| cg == &lookup))
                                })
                            {
                                score += 0.20;
                                used_cg = true;
                                break;
                            }
                        }
                    }

                    (score.min(0.99), cand, used_cg)
                })
                .collect();

            scored.sort_by(|a, b| b.0.total_cmp(&a.0));
            let top = scored[0];
            let runner_up = scored
                .iter()
                .find(|s| {
                    clean_symbol_for_match(&s.1.symbol_name)
                        != clean_symbol_for_match(&top.1.symbol_name)
                })
                .map_or(0.0, |s| s.0);

            if top.0 >= threshold && (top.0 - runner_up) >= 0.08 {
                if top.2 {
                    disambiguated_count += 1;
                }
                resolved.insert(
                    addr,
                    WarpMatch {
                        address: addr,
                        existing_name: func.name.clone(),
                        matched_symbol: top.1.symbol_name.clone(),
                        confidence: (top.0 * 1000.0).round() / 1000.0,
                        basic_guid: lookup,
                        cfg_matched: use_uuidv5 || top.1.fingerprint.cfg_guid == fp.cfg_guid,
                        exact_matched: use_uuidv5 || top.1.fingerprint.exact_guid == fp.exact_guid,
                        disambiguated_by_callgraph: top.2,
                        has_prototype: top.1.prototype.is_some(),
                    },
                );
                made_progress = true;
            } else {
                next_pending.push(addr);
            }
        }
        unresolved = next_pending;
        if !made_progress || unresolved.is_empty() {
            break;
        }
        pending = std::mem::take(&mut unresolved);
    }
    ambiguous_count += unresolved.len();

    let matches: Vec<WarpMatch> = resolved.into_values().collect();
    Ok(WarpMatchReport {
        pack_path: pack_path.display().to_string(),
        version,
        total_functions: analysis.functions.len(),
        match_count: matches.len(),
        ambiguous_count,
        disambiguated_count,
        matches,
        pack_types,
    })
}

/// Apply matched WARP function names onto unnamed functions and merge matched prototypes into `types`.
pub fn apply_warp_matches(
    analysis: &mut Analysis,
    types: &mut TypeLibrary,
    report: &WarpMatchReport,
    min_confidence: f64,
) -> WarpApplyReport {
    let mut renamed = 0usize;
    let mut protos_imported = 0usize;
    let mut applied = Vec::new();
    let types_before = types.definitions.len();

    for (name, ty) in &report.pack_types.definitions {
        types
            .definitions
            .entry(name.clone())
            .or_insert_with(|| ty.clone());
    }

    for hit in &report.matches {
        if hit.confidence < min_confidence {
            continue;
        }
        if is_unnamed_func_name(&hit.matched_symbol) {
            continue;
        }
        let is_unnamed = analysis
            .function(hit.address)
            .is_some_and(|f| is_unnamed_func_name(&f.name));
        if is_unnamed {
            let clean_name = hit
                .matched_symbol
                .split('@')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&hit.matched_symbol)
                .to_owned();
            analysis.rename_symbol(hit.address, clean_name.clone());
            renamed += 1;
            applied.push((hit.address, clean_name));
        }
        if let Some((_, sig)) = find_prototype(&report.pack_types, &hit.matched_symbol) {
            let clean = clean_symbol_for_match(&hit.matched_symbol);
            if !types.functions.contains_key(clean) {
                protos_imported += 1;
            }
            types.functions.insert(clean.to_owned(), sig.clone());
            if hit.matched_symbol != clean && !types.functions.contains_key(&hit.matched_symbol) {
                types
                    .functions
                    .insert(hit.matched_symbol.clone(), sig.clone());
            }
        }
    }

    WarpApplyReport {
        renamed_count: renamed,
        prototypes_imported: protos_imported,
        types_imported: types.definitions.len().saturating_sub(types_before),
        applied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Endian, Layout, Section, Symbol, SymbolKind};

    fn make_ar_entry(hdr_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let header = format!(
            "{hdr_name:<16}0           0     0     100644  {:<10}`\n",
            payload.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn extracts_bsd_and_gnu_ar_archives_cleanly() {
        let mut ar = b"!<arch>\n".to_vec();
        ar.extend(make_ar_entry("__.SYMDEF", b"\0\0\0\0"));
        ar.extend(make_ar_entry("alpha.o/", b"\x7fELFalpha"));
        // BSD extended name `#1/12`
        let bsd_name = b"long_member\0";
        let mut bsd_payload = bsd_name.to_vec();
        bsd_payload.extend_from_slice(b"OBJ_PAYLOAD");
        ar.extend(make_ar_entry("#1/12", &bsd_payload));

        let members = extract_ar_members(&ar).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0], ("alpha.o".to_owned(), b"\x7fELFalpha".to_vec()));
        assert_eq!(
            members[1],
            ("long_member".to_owned(), b"OBJ_PAYLOAD".to_vec())
        );
    }

    #[test]
    fn warp_guid_invariant_under_relocation_and_disambiguates_callgraph_collisions() {
        // Build two ARM64 binaries:
        // Binary A (library object): `helper_a`, `helper_b`, `wrap_a` (calls helper_a), `wrap_b` (calls helper_b)
        // Binary B (linked + stripped at shifted VAs + different register/page offsets)

        // helper_a: sub sp, sp, #16; add w0, w0, #11; lsl w0, w0, #2; ret
        let helper_a_code: [u8; 16] = [
            0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
            0x00, 0x2c, 0x00, 0x11, // add w0, w0, #11
            0x00, 0x74, 0x1e, 0x53, // lsl w0, w0, #2
            0xc0, 0x03, 0x5f, 0xd6, // ret
        ];
        // helper_b: sub sp, sp, #16; add w0, w0, #29; eor w0, w0, #1; ret
        let helper_b_code: [u8; 16] = [
            0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
            0x00, 0x74, 0x00, 0x11, // add w0, w0, #29
            0x00, 0x00, 0x00, 0x52, // eor w0, w0, #1
            0xc0, 0x03, 0x5f, 0xd6, // ret
        ];

        // wrap(w0): stp x29, x30, [sp, #-16]!; bl <target>; add w0, w0, #3; ldp x29, x30, [sp], #16; ret
        let mk_wrap = |bl_imm_bytes: i32| -> [u8; 20] {
            let imm26 = ((bl_imm_bytes >> 2) as u32) & 0x03ff_ffff;
            let bl = (0x9400_0000u32 | imm26).to_le_bytes();
            [
                0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
                bl[0], bl[1], bl[2], bl[3], // bl <target>
                0x00, 0x0c, 0x00, 0x11, // add w0, w0, #3
                0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
                0xc0, 0x03, 0x5f, 0xd6, // ret
            ]
        };

        let make_img = |base: u64, named: bool| -> Analysis {
            // Layout:
            // +0x00: helper_a (16B)
            // +0x10: helper_b (16B)
            // +0x20: wrap_a (calls helper_a at -0x24)
            // +0x34: wrap_b (calls helper_b at -0x28)
            let mut code = Vec::new();
            code.extend_from_slice(&helper_a_code);
            code.extend_from_slice(&helper_b_code);
            code.extend_from_slice(&mk_wrap(-0x24)); // pc = base+0x24 -> target = base+0x00
            code.extend_from_slice(&mk_wrap(-0x28)); // pc = base+0x38 -> target = base+0x10

            let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
            layout.image_base = Some(base);
            layout.entry = Some(base);
            layout.slice = 0..code.len();
            layout.sections.push(Section {
                group: "Memory".into(),
                name: ".text".into(),
                address: base,
                size: code.len() as u64,
                offset: 0,
                file_size: code.len(),
                executable: true,
                writable: false,
                data: None,
            });
            let fnames = if named {
                ["helper_a", "helper_b", "wrap_a", "wrap_b"]
            } else {
                ["sub_0", "sub_1", "sub_2", "sub_3"]
            };
            let addrs = [base, base + 0x10, base + 0x20, base + 0x34];
            let ends = [base + 0x10, base + 0x20, base + 0x34, base + 0x48];
            for (idx, (&addr, &end)) in addrs.iter().zip(ends.iter()).enumerate() {
                layout.function_starts.push(addr);
                if named {
                    layout.symbols.push(Symbol {
                        name: fnames[idx].into(),
                        address: Some(addr),
                        size: end - addr,
                        kind: SymbolKind::Function,
                    });
                }
            }
            let mut analysis = Analysis::with_layout(code.into(), layout, &mut |_| {});
            for (idx, (&addr, _end)) in addrs.iter().zip(ends.iter()).enumerate() {
                analysis.define_code(addr, 32, Some(fnames[idx].into()));
            }
            analysis
        };

        let src_a = make_img(0x1000, true);
        let dst_stripped = make_img(0x8000_0000, false);

        let dir = tempfile::tempdir().unwrap();
        let pack_path = dir.path().join("test.zsigpack");

        // Build pack directly via internal helper & test redb persistence + matching
        let src_fps = compute_analysis_fingerprints_with_uuids(&src_a, &BTreeMap::new());
        let mut buckets: BTreeMap<String, Vec<WarpEntry>> = BTreeMap::new();
        for f in &src_a.functions {
            let fp = src_fps.get(&f.start).unwrap().fingerprint.clone();
            buckets
                .entry(fp.basic_guid.clone())
                .or_default()
                .push(WarpEntry {
                    symbol_name: f.name.clone(),
                    demangled_name: None,
                    prototype: Some(format!("int {}(int x);", f.name)),
                    source_member: "libtest.a:test.o".into(),
                    fingerprint: fp,
                });
        }
        // wrap_a and wrap_b intentionally collide on basic_guid!
        assert_eq!(
            src_fps[&0x1020].fingerprint.basic_guid, src_fps[&0x1034].fingerprint.basic_guid,
            "wrap_a and wrap_b should share basic_guid"
        );
        {
            let db = Database::create(&pack_path).unwrap();
            let w = db.begin_write().unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .insert("version", PACK_VERSION)
                .unwrap();
            w.open_table(META_TABLE)
                .unwrap()
                .insert("architecture", "Arm64")
                .unwrap();
            let mut ft = w.open_table(FUNC_TABLE).unwrap();
            for (g, v) in &buckets {
                ft.insert(g.as_str(), serde_json::to_string(v).unwrap().as_str())
                    .unwrap();
            }
            drop(ft);
            w.open_table(TYPES_TABLE)
                .unwrap()
                .insert(
                    "type_library",
                    serde_json::to_string(&TypeLibrary::default())
                        .unwrap()
                        .as_str(),
                )
                .unwrap();
            w.commit().unwrap();
        }

        let report = match_warp_pack(&dst_stripped, &pack_path, 0.75).unwrap();
        assert_eq!(report.match_count, 4, "{report:?}");
        assert!(report.disambiguated_count >= 2, "{report:?}");
        let by_addr: BTreeMap<u64, &str> = report
            .matches
            .iter()
            .map(|m| (m.address, m.matched_symbol.as_str()))
            .collect();
        assert_eq!(by_addr[&0x8000_0000], "helper_a");
        assert_eq!(by_addr[&0x8000_0010], "helper_b");
        assert_eq!(by_addr[&0x8000_0020], "wrap_a");
        assert_eq!(by_addr[&0x8000_0034], "wrap_b");
    }

    /// A pack built from a stripped binary must be able to match that same
    /// binary: unnamed functions carry no symbol, but their fingerprints are
    /// still the identity signal (issue #9: self-match used to report 5 of
    /// 1770 functions because the builder skipped every `sub_*` entry).
    #[test]
    fn sigpack_self_match_covers_unnamed_functions() {
        // Three distinct x86-64 bodies chained by direct calls so the
        // recursive-descent analysis discovers all of them from the entry.
        let code: [u8; 29] = [
            0xb8, 0x01, 0x00, 0x00, 0x00, // f0: mov eax,1
            0xe8, 0x02, 0x00, 0x00, 0x00, // call -> f1
            0x90, 0xc3, // nop; ret
            0xb8, 0x02, 0x00, 0x00, 0x00, // f1: mov eax,2
            0xe8, 0x02, 0x00, 0x00, 0x00, // call -> f2
            0x90, 0xc3, // nop; ret
            0x31, 0xc0, // f2: xor eax,eax
            0x01, 0xc0, // add eax,eax
            0xc3, // ret
        ];
        let code_len = code.len();
        let code_off = 0x1000usize;
        let base = 0x401_000u64;
        let mut elf = vec![0u8; 0x1600 + code.len()];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&base.to_le_bytes()); // entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&0x1200u64.to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx
        let ph = &mut elf[64..120];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // R+X
        ph[8..16].copy_from_slice(&(code_off as u64).to_le_bytes());
        ph[16..24].copy_from_slice(&base.to_le_bytes());
        ph[24..32].copy_from_slice(&base.to_le_bytes());
        ph[32..40].copy_from_slice(&((code_off + code_len) as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&0x1000u64.to_le_bytes());
        ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[code_off..][..code.len()].copy_from_slice(&code);
        // Sections: NULL, .text, .shstrtab, .symtab, .strtab
        let mut section = |off: usize,
                           name: u32,
                           ty: u32,
                           flags: u64,
                           addr: u64,
                           file_off: u64,
                           size: u64,
                           link: u32,
                           entsize: u64| {
            let e = &mut elf[off..off + 64];
            e[0..4].copy_from_slice(&name.to_le_bytes());
            e[4..8].copy_from_slice(&ty.to_le_bytes());
            e[8..16].copy_from_slice(&flags.to_le_bytes());
            e[16..24].copy_from_slice(&addr.to_le_bytes());
            e[24..32].copy_from_slice(&file_off.to_le_bytes());
            e[32..40].copy_from_slice(&size.to_le_bytes());
            e[40..44].copy_from_slice(&link.to_le_bytes()); // sh_link (sh_info stays 0)
            e[56..64].copy_from_slice(&entsize.to_le_bytes());
        };
        section(0x1300, 6, 3, 0, 0, 0x1300, 7, 0, 0); // .shstrtab
        section(
            0x1240,
            1,
            1,
            0x6,
            base,
            code_off as u64,
            code_len as u64,
            0,
            0,
        ); // .text
        section(0x1280, 11, 2, 0, 0, 0x1400, 48, 3, 24); // .symtab
        section(0x12c0, 20, 3, 0, 0, 0x1500, 6, 0, 0); // .strtab
        elf[0x1300..0x1307].copy_from_slice(b"\x00.text\x00");
        // One STT_FUNC symbol at the entry so the loader trusts .symtab;
        // the empty .strtab keeps every function name generated (`sub_*`).
        elf[0x1408..0x140a].copy_from_slice(&1u16.to_le_bytes()); // st_name
        elf[0x140a] = 0x12; // STB_GLOBAL | STT_FUNC
        elf[0x140c..0x140e].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        elf[0x1410..0x1418].copy_from_slice(&base.to_le_bytes()); // st_value

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("stripped.bin");
        std::fs::write(&bin, &elf).unwrap();
        let pack = dir.path().join("self.zsigpack");
        let built = build_warp_pack(std::slice::from_ref(&bin), &pack, None).unwrap();
        assert!(built.entry_count >= 3, "{built:?}");

        let bytes: std::sync::Arc<[u8]> = elf.into();
        let analysis = Analysis::analyze(bytes, None, None).unwrap();
        assert!(
            analysis.functions.len() >= 3,
            "{:?}",
            analysis.functions.len()
        );
        let report = match_warp_pack(&analysis, &pack, 0.5).unwrap();
        assert!(
            report.match_count >= 3,
            "self-match should cover unnamed functions, got {:?}",
            report
        );
    }

    #[test]
    fn classifies_arm_thumb_and_xtensa_registers_and_targets() {
        assert_eq!(classify_reg(Architecture::Thumb, "r0"), Some("GPR32"));
        assert_eq!(classify_reg(Architecture::Thumb, "r12"), Some("GPR32"));
        assert_eq!(classify_reg(Architecture::Thumb, "sp"), Some("SP"));
        assert_eq!(classify_reg(Architecture::Thumb, "r14"), Some("LR"));
        assert_eq!(classify_reg(Architecture::Arm, "pc"), Some("PC"));
        assert_eq!(classify_reg(Architecture::Thumb, "s15"), Some("VEC"));
        assert_eq!(classify_reg(Architecture::Xtensa, "a1"), Some("SP"));
        assert_eq!(classify_reg(Architecture::Xtensa, "a0"), Some("LR"));
        assert_eq!(classify_reg(Architecture::Xtensa, "a2"), Some("GPR32"));
        assert_eq!(classify_reg(Architecture::Xtensa, "f3"), Some("VEC"));

        let xtensa_layout = zeus_core::arch::Layout::new(
            "ESP32",
            Architecture::Xtensa,
            zeus_core::arch::Endian::Little,
            32,
        );
        assert!(arch_matches_warp_target(&xtensa_layout, "xtensa"));
        assert!(arch_matches_warp_target(&xtensa_layout, "esp32"));
        assert!(!arch_matches_warp_target(&xtensa_layout, "x86_64"));

        let thumb_layout = zeus_core::arch::Layout::new(
            "ELF",
            Architecture::Thumb,
            zeus_core::arch::Endian::Little,
            32,
        );
        assert!(arch_matches_warp_target(&thumb_layout, "thumb"));
        assert!(arch_matches_warp_target(&thumb_layout, "arm"));
    }

    #[test]
    fn skips_tiny_leaf_getters_but_matches_complex_functions() {
        let mut code = vec![0u8; 0x40];
        // 3-instruction single-block leaf at 0x0800_0000 (should be skipped)
        code[0x00..0x06].copy_from_slice(&[
            0x01, 0x20, // movs r0, #1
            0x02, 0x21, // movs r1, #2
            0x70, 0x47, // bx lr
        ]);
        // 5-instruction single-block function at 0x0800_0010 (should match)
        code[0x10..0x1A].copy_from_slice(&[
            0x01, 0x20, // movs r0, #1
            0x02, 0x21, // movs r1, #2
            0x03, 0x22, // movs r2, #3
            0x08, 0x18, // adds r0, r1, r0
            0x70, 0x47, // bx lr
        ]);

        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..code.len();
        layout.entry = Some(0x0800_0000);
        layout.function_starts.push(0x0800_0000);
        layout.function_starts.push(0x0800_0010);
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x0800_0000,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(std::sync::Arc::from(code), layout, &mut |_| {});
        let fps = compute_analysis_fingerprints_with_uuids(&analysis, &BTreeMap::new());
        let tiny_fp = &fps[&0x0800_0000].fingerprint;
        let complex_fp = &fps[&0x0800_0010].fingerprint;
        assert!(tiny_fp.insn_count < 5);
        assert!(complex_fp.insn_count >= 5);

        let mut buckets: BTreeMap<String, Vec<WarpEntry>> = BTreeMap::new();
        buckets.insert(
            tiny_fp.basic_guid.clone(),
            vec![WarpEntry {
                symbol_name: "uxTaskGetNumberOfTasks".into(),
                demangled_name: None,
                prototype: None,
                source_member: "tasks.o".into(),
                fingerprint: tiny_fp.clone(),
            }],
        );
        buckets.insert(
            complex_fp.basic_guid.clone(),
            vec![WarpEntry {
                symbol_name: "vListInitialiseItem".into(),
                demangled_name: None,
                prototype: None,
                source_member: "list.o".into(),
                fingerprint: complex_fp.clone(),
            }],
        );

        let report = match_with_buckets(
            &analysis,
            Path::new("test.zsigpack"),
            1,
            &buckets,
            TypeLibrary::default(),
            0.55,
            false,
        )
        .unwrap();
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].address, 0x0800_0010);
        assert_eq!(report.matches[0].matched_symbol, "vListInitialiseItem");
    }

    #[test]
    fn thumb_unrelocated_wide_tail_jump_matches_linked_tail_call() {
        let make = |tail_bytes: [u8; 4], ext_len: usize| -> Analysis {
            let mut code = vec![0u8; ext_len];
            code[0x00..0x0C].copy_from_slice(&[
                0x70, 0xb5, // push {r4, r5, r6, lr}
                0x04, 0x46, // mov r4, r0
                0x00, 0x28, // cmp r0, #0
                0x02, 0xd0, // beq +4 (to 0x0C)
                0x01, 0x20, // movs r0, #1
                0x01, 0x21, // movs r1, #1
            ]);
            // 0x0C: ldmia.w sp!, {r4, r5, r6, lr}
            code[0x0C..0x10].copy_from_slice(&[0xbd, 0xe8, 0x70, 0x40]);
            // 0x10: b.w <target>
            code[0x10..0x14].copy_from_slice(&tail_bytes);
            if ext_len >= 0x40 {
                // External callee at 0x20
                code[0x20..0x22].copy_from_slice(&[0x70, 0x47]); // bx lr
            }
            let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
            layout.slice = 0..code.len();
            layout.entry = Some(0x0800_0000);
            layout.function_starts.push(0x0800_0000);
            if ext_len >= 0x40 {
                layout.function_starts.push(0x0800_0020);
            }
            layout.sections.push(Section {
                group: "Code".into(),
                name: ".text".into(),
                address: 0x0800_0000,
                size: code.len() as u64,
                offset: 0,
                file_size: code.len(),
                executable: true,
                writable: false,
                data: None,
            });
            Analysis::with_layout(std::sync::Arc::from(code), layout, &mut |_| {})
        };
        // Unrelocated `.o` `b.w .` (`f7ff bffe`)
        let obj = make([0xff, 0xf7, 0xfe, 0xbf], 0x14);
        // Linked `.elf` `b.w +0x0C` (0x0800_0010 + 4 + 12 = 0x0800_0020 -> `f000 b806`)
        let linked = make([0x00, 0xf0, 0x06, 0xb8], 0x40);
        let obj_fps = compute_analysis_fingerprints_with_uuids(&obj, &BTreeMap::new());
        let lnk_fps = compute_analysis_fingerprints_with_uuids(&linked, &BTreeMap::new());
        let ofp = &obj_fps[&0x0800_0000].fingerprint;
        let lfp = &lnk_fps[&0x0800_0000].fingerprint;
        assert_eq!(ofp.basic_guid, lfp.basic_guid, "basic_guid mismatch");
        assert_eq!(ofp.cfg_guid, lfp.cfg_guid, "cfg_guid mismatch");
    }

    #[test]
    fn xtensa_memw_barrier_does_not_split_basic_guid() {
        let make = |code: Vec<u8>| -> Analysis {
            let mut layout = Layout::new("Raw", Architecture::Xtensa, Endian::Little, 32);
            layout.slice = 0..code.len();
            layout.entry = Some(0x4008_0000);
            layout.function_starts.push(0x4008_0000);
            layout.sections.push(Section {
                group: "Code".into(),
                name: ".text".into(),
                address: 0x4008_0000,
                size: code.len() as u64,
                offset: 0,
                file_size: code.len(),
                executable: true,
                writable: false,
                data: None,
            });
            Analysis::with_layout(std::sync::Arc::from(code), layout, &mut |_| {})
        };
        // entry a1,0; movi.n a8,0; s32i.n a8,a2,4; [memw]; retw.n
        let with_memw = make(vec![
            0x36, 0x41, 0x00, 0x0c, 0x08, 0x89, 0x42, 0xc0, 0x20, 0x00, 0x1d, 0xf0,
        ]);
        let without_memw = make(vec![0x36, 0x41, 0x00, 0x0c, 0x08, 0x89, 0x42, 0x1d, 0xf0]);
        let fp_a = &compute_analysis_fingerprints_with_uuids(&with_memw, &BTreeMap::new())
            [&0x4008_0000]
            .fingerprint;
        let fp_b = &compute_analysis_fingerprints_with_uuids(&without_memw, &BTreeMap::new())
            [&0x4008_0000]
            .fingerprint;
        assert_eq!(fp_a.basic_guid, fp_b.basic_guid);
    }
}
