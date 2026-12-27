#![forbid(unsafe_code)]
//! `zeus-probe`: Pure-Rust, zero-`unsafe` stealth dynamic instrumentation specification,
//! ARM64/x86_64 instruction-relocating detour assembler, lock-free `ZEUSPRB1` shared-memory
//! ring buffer codec, and static↔dynamic feedback aggregator.

use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;

/// Maximum compiled payload footprint for `zeus-probe` (< 100 KB).
pub const MAX_PROBE_PAYLOAD_BYTES: usize = 100 * 1024;
pub use zeus_stub::probe_ring::{
    PROBE_RING_HEADER_BYTES, PROBE_RING_MAGIC, PROBE_RING_VERSION, ProbeEventKind,
    ProbeEventRecord, ProbeRingSnapshot, decode_probe_ring, encode_probe_ring,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    InlineTrampoline,
    HardwareBreakpoint,
    SyscallHook,
    ObjcMethod,
    SwiftMethod,
    ArtMethod,
    ClrMethod,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HookSpec {
    pub id: u32,
    pub kind: HookKind,
    pub target_address: u64,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_descriptor: Option<String>,
    #[serde(default = "default_args_capture")]
    pub args_to_capture: u8,
    #[serde(default = "default_true")]
    pub capture_return: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deref_arg_strings: Vec<u8>,
    #[serde(default)]
    pub capture_indirect_target: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhai_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_filter_wat: Option<String>,
}

fn default_args_capture() -> u8 {
    4
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompiledDetour {
    pub hook_id: u32,
    pub kind: HookKind,
    pub target_address: u64,
    pub trampoline_address: u64,
    pub symbol: String,
    pub patch_bytes: Vec<u8>,
    pub stolen_len: usize,
    pub trampoline_bytes: Vec<u8>,
    pub hw_slot: Option<u8>,
    pub stealth_zero_text_patch: bool,
    pub wasm_filter_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompiledProbePlan {
    pub architecture: Architecture,
    pub hooks: Vec<CompiledDetour>,
    pub total_payload_bytes: usize,
    pub text_bytes_patched: usize,
    pub zero_text_patch: bool,
    pub runtime_descriptors: Vec<String>,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicIndirectObservation {
    pub call_site: u64,
    pub target: u64,
    pub target_symbol: Option<String>,
    pub hit_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicFunctionObservation {
    pub address: u64,
    pub symbol: Option<String>,
    pub call_count: u64,
    pub sample_args: Vec<u64>,
    pub last_return: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicBufferObservation {
    pub address: u64,
    pub size: usize,
    pub utf8_preview: String,
    pub hook_id: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicFeedbackBundle {
    pub hook_events_total: usize,
    pub indirect_calls: Vec<DynamicIndirectObservation>,
    pub function_observations: Vec<DynamicFunctionObservation>,
    pub recovered_strings: Vec<DynamicBufferObservation>,
    pub heap_allocations: Vec<(u64, u64)>,
}

fn parse_hook_int(tok: &str) -> Result<i64, String> {
    let t = tok.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        let clean: String = hex.chars().filter(|&c| c != '_').collect();
        u64::from_str_radix(&clean, 16)
            .map(|v| v as i64)
            .map_err(|_| format!("Invalid hex integer '{t}'"))
    } else {
        let clean: String = t.chars().filter(|&c| c != '_').collect();
        clean
            .parse::<i64>()
            .map_err(|_| format!("Invalid integer '{t}'"))
    }
}

fn parse_hook_string(tok: &str) -> Result<String, String> {
    let t = tok.trim();
    let inner = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("Expected quoted string literal, got '{t}'"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("Unterminated escape in string literal".into()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn split_hook_args(raw: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    for ch in raw.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            cur.push(ch);
        } else if ch == ',' {
            args.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_str {
        return Err("Unterminated string literal in hook specification".into());
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        args.push(tail.to_owned());
    }
    Ok(args)
}

/// Compile a bounded hook specification script into structured [`HookSpec`] records.
pub fn compile_rhai_hook_script(script: &str) -> Result<Vec<HookSpec>, String> {
    let mut hooks = Vec::new();
    let mut next_id = 1u32;

    for raw_line in script.lines() {
        // Strip `//` line comments outside string literals
        let mut stripped = String::with_capacity(raw_line.len());
        let mut in_str = false;
        let mut esc = false;
        let mut chars = raw_line.chars().peekable();
        while let Some(ch) = chars.next() {
            if in_str {
                stripped.push(ch);
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
                stripped.push(ch);
            } else if ch == '/' && chars.peek() == Some(&'/') {
                break;
            } else {
                stripped.push(ch);
            }
        }

        // Split statements on `;` outside string literals
        let mut stmts = Vec::new();
        let mut cur = String::new();
        in_str = false;
        esc = false;
        for ch in stripped.chars() {
            if in_str {
                cur.push(ch);
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
                cur.push(ch);
            } else if ch == ';' {
                stmts.push(cur.trim().to_owned());
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        if !cur.trim().is_empty() {
            stmts.push(cur.trim().to_owned());
        }

        for stmt in stmts {
            let mut s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(rest) = s.strip_prefix("let ")
                && let Some((_, rhs)) = rest.split_once('=')
            {
                s = rhs.trim();
            }
            let (fn_name, arg_part) = s
                .split_once('(')
                .ok_or_else(|| format!("Expected hook call in '{s}'"))?;
            let fn_name = fn_name.trim();
            let arg_inner = arg_part
                .strip_suffix(')')
                .ok_or_else(|| format!("Missing closing ')' in '{s}'"))?;
            let args = split_hook_args(arg_inner)?;
            let id = next_id;
            next_id = next_id.saturating_add(1);

            match fn_name {
                "hook_inline" => {
                    if args.len() != 3 {
                        return Err("hook_inline expects 3 arguments (addr, sym, args)".into());
                    }
                    let addr = parse_hook_int(&args[0])? as u64;
                    let sym = parse_hook_string(&args[1])?;
                    let n_args = parse_hook_int(&args[2])?.clamp(0, 8) as u8;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::InlineTrampoline,
                        target_address: addr,
                        symbol: sym,
                        runtime_descriptor: None,
                        args_to_capture: n_args,
                        capture_return: true,
                        deref_arg_strings: vec![0, 1],
                        capture_indirect_target: true,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_hwbp" => {
                    if args.len() != 3 {
                        return Err("hook_hwbp expects 3 arguments (addr, sym, args)".into());
                    }
                    let addr = parse_hook_int(&args[0])? as u64;
                    let sym = parse_hook_string(&args[1])?;
                    let n_args = parse_hook_int(&args[2])?.clamp(0, 8) as u8;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::HardwareBreakpoint,
                        target_address: addr,
                        symbol: sym,
                        runtime_descriptor: None,
                        args_to_capture: n_args,
                        capture_return: true,
                        deref_arg_strings: vec![0],
                        capture_indirect_target: true,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_syscall" => {
                    if args.len() != 2 {
                        return Err("hook_syscall expects 2 arguments (num, sym)".into());
                    }
                    let num = parse_hook_int(&args[0])?;
                    let sym = parse_hook_string(&args[1])?;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::SyscallHook,
                        target_address: num as u64,
                        symbol: sym.clone(),
                        runtime_descriptor: Some(format!("syscall#{num}:{sym}")),
                        args_to_capture: 6,
                        capture_return: true,
                        deref_arg_strings: Vec::new(),
                        capture_indirect_target: false,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_objc" => {
                    if args.len() != 2 {
                        return Err("hook_objc expects 2 arguments (cls, sel)".into());
                    }
                    let cls = parse_hook_string(&args[0])?;
                    let sel = parse_hook_string(&args[1])?;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::ObjcMethod,
                        target_address: 0,
                        symbol: format!("-[{cls} {sel}]"),
                        runtime_descriptor: Some(format!("objc:{cls}:{sel}")),
                        args_to_capture: 4,
                        capture_return: true,
                        deref_arg_strings: vec![2],
                        capture_indirect_target: false,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_swift" => {
                    if args.len() != 1 {
                        return Err("hook_swift expects 1 argument (sym)".into());
                    }
                    let sym = parse_hook_string(&args[0])?;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::SwiftMethod,
                        target_address: 0,
                        symbol: sym.clone(),
                        runtime_descriptor: Some(format!("swift:{sym}")),
                        args_to_capture: 4,
                        capture_return: true,
                        deref_arg_strings: Vec::new(),
                        capture_indirect_target: false,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_art" => {
                    if args.len() != 2 {
                        return Err("hook_art expects 2 arguments (cls, method)".into());
                    }
                    let cls = parse_hook_string(&args[0])?;
                    let method = parse_hook_string(&args[1])?;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::ArtMethod,
                        target_address: 0,
                        symbol: format!("{cls}->{method}"),
                        runtime_descriptor: Some(format!("art:{cls}:{method}")),
                        args_to_capture: 4,
                        capture_return: true,
                        deref_arg_strings: Vec::new(),
                        capture_indirect_target: false,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                "hook_clr" => {
                    if args.len() != 2 {
                        return Err("hook_clr expects 2 arguments (cls, method)".into());
                    }
                    let cls = parse_hook_string(&args[0])?;
                    let method = parse_hook_string(&args[1])?;
                    hooks.push(HookSpec {
                        id,
                        kind: HookKind::ClrMethod,
                        target_address: 0,
                        symbol: format!("{cls}::{method}"),
                        runtime_descriptor: Some(format!("clr:{cls}:{method}")),
                        args_to_capture: 4,
                        capture_return: true,
                        deref_arg_strings: Vec::new(),
                        capture_indirect_target: false,
                        rhai_filter: None,
                        wasm_filter_wat: None,
                    });
                }
                other => return Err(format!("Unsupported hook directive '{other}'")),
            }
        }
    }

    if hooks.is_empty() {
        return Err("Hook specification produced zero hooks.".into());
    }
    Ok(hooks)
}

fn push_arm64_mov64(buf: &mut Vec<u8>, rd: u8, val: u64) {
    let rd = u32::from(rd & 0x1F);
    let imm0 = (val & 0xFFFF) as u32;
    let imm1 = ((val >> 16) & 0xFFFF) as u32;
    let imm2 = ((val >> 32) & 0xFFFF) as u32;
    let imm3 = ((val >> 48) & 0xFFFF) as u32;
    // MOVZ Xd, #imm0
    buf.extend_from_slice(&(0xD280_0000u32 | (imm0 << 5) | rd).to_le_bytes());
    if imm1 != 0 {
        buf.extend_from_slice(&(0xF2A0_0000u32 | (imm1 << 5) | rd).to_le_bytes());
    }
    if imm2 != 0 {
        buf.extend_from_slice(&(0xF2C0_0000u32 | (imm2 << 5) | rd).to_le_bytes());
    }
    if imm3 != 0 {
        buf.extend_from_slice(&(0xF2E0_0000u32 | (imm3 << 5) | rd).to_le_bytes());
    }
}

fn push_arm64_abs_jump(buf: &mut Vec<u8>, scratch_reg: u8, target: u64) {
    let r = u32::from(scratch_reg & 0x1F);
    // LDR Xscratch, #8 ; BR Xscratch ; .quad target
    buf.extend_from_slice(&(0x5800_0040u32 | r).to_le_bytes());
    buf.extend_from_slice(&(0xD61F_0000u32 | (r << 5)).to_le_bytes());
    buf.extend_from_slice(&target.to_le_bytes());
}

fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

/// Assemble an ARM64 instruction-relocating inline detour + executable trampoline island.
pub fn assemble_arm64_detour(
    target_va: u64,
    trampoline_va: u64,
    orig_bytes: &[u8],
) -> Result<(Vec<u8>, usize, Vec<u8>), String> {
    if target_va & 3 != 0 || trampoline_va & 3 != 0 {
        return Err("ARM64 detour target and trampoline addresses must be 4-byte aligned.".into());
    }
    let delta = (trampoline_va as i128) - (target_va as i128);
    let use_short = (-0x0800_0000..=0x07FF_FFFC).contains(&delta);
    let stolen_len = if use_short { 4 } else { 16 };
    if orig_bytes.len() < stolen_len {
        return Err(format!(
            "Need at least {stolen_len} original bytes for ARM64 detour, got {}.",
            orig_bytes.len()
        ));
    }

    let mut patch = Vec::with_capacity(stolen_len);
    if use_short {
        let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
        patch.extend_from_slice(&(0x1400_0000u32 | imm26).to_le_bytes());
    } else {
        push_arm64_abs_jump(&mut patch, 16, trampoline_va);
    }

    let mut trampoline = Vec::with_capacity(64);
    for (idx, &chunk) in orig_bytes[..stolen_len]
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
    {
        let insn = u32::from_le_bytes(chunk);
        let cur_pc = target_va + (idx as u64) * 4;
        let cur_tramp = trampoline_va + trampoline.len() as u64;

        if (insn & 0x9F00_0000) == 0x1000_0000 {
            // ADR Rd, label
            let immlo = u64::from((insn >> 29) & 3);
            let immhi = u64::from((insn >> 5) & 0x7FFFF);
            let imm = sign_extend((immhi << 2) | immlo, 21);
            let resolved = cur_pc.wrapping_add_signed(imm);
            push_arm64_mov64(&mut trampoline, (insn & 0x1F) as u8, resolved);
        } else if (insn & 0x9F00_0000) == 0x9000_0000 {
            // ADRP Rd, page
            let immlo = u64::from((insn >> 29) & 3);
            let immhi = u64::from((insn >> 5) & 0x7FFFF);
            let imm = sign_extend((immhi << 2) | immlo, 21) << 12;
            let resolved = (cur_pc & !0xFFF).wrapping_add_signed(imm);
            push_arm64_mov64(&mut trampoline, (insn & 0x1F) as u8, resolved);
        } else if (insn & 0x7C00_0000) == 0x1400_0000 {
            // B / BL imm26
            let is_link = (insn & 0x8000_0000) != 0;
            let imm = sign_extend(u64::from(insn & 0x03FF_FFFF), 26) << 2;
            let dest = cur_pc.wrapping_add_signed(imm);
            let new_delta = (dest as i128) - (cur_tramp as i128);
            if (-0x0800_0000..=0x07FF_FFFC).contains(&new_delta) {
                let opcode = if is_link {
                    0x9400_0000u32
                } else {
                    0x1400_0000u32
                };
                let enc = opcode | (((new_delta >> 2) as u32) & 0x03FF_FFFF);
                trampoline.extend_from_slice(&enc.to_le_bytes());
            } else if is_link {
                // ADR X30, #16; LDR X17, #8; BR X17; .quad dest (4+4+4+8 = 20B)
                // Offset from ADR (0) past .quad is +20 bytes (imm = 20)
                let adr_lr = 0x1000_0000u32 | ((5u32) << 5) | 30; // imm=20 => immlo=0, immhi=5
                trampoline.extend_from_slice(&adr_lr.to_le_bytes());
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            } else {
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            }
        } else if (insn & 0xFF00_0010) == 0x5400_0000 {
            // B.cond imm19
            let imm = sign_extend(u64::from((insn >> 5) & 0x7FFFF), 19) << 2;
            let dest = cur_pc.wrapping_add_signed(imm);
            let new_delta = (dest as i128) - (cur_tramp as i128);
            if (-0x0010_0000..=0x000F_FFFC).contains(&new_delta) {
                let enc = (insn & 0xFF00_001F) | ((((new_delta >> 2) as u32) & 0x7FFFF) << 5);
                trampoline.extend_from_slice(&enc.to_le_bytes());
            } else {
                // Invert cond (bit 0) to skip abs jump (16 bytes = 4 insns +1 = +20B)
                let inv = ((insn & 0xFF00_001F) ^ 1) | (5u32 << 5);
                trampoline.extend_from_slice(&inv.to_le_bytes());
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            }
        } else if (insn & 0x7E00_0000) == 0x3400_0000 {
            // CBZ / CBNZ imm19
            let imm = sign_extend(u64::from((insn >> 5) & 0x7FFFF), 19) << 2;
            let dest = cur_pc.wrapping_add_signed(imm);
            let new_delta = (dest as i128) - (cur_tramp as i128);
            if (-0x0010_0000..=0x000F_FFFC).contains(&new_delta) {
                let enc = (insn & 0xFF00_001F) | ((((new_delta >> 2) as u32) & 0x7FFFF) << 5);
                trampoline.extend_from_slice(&enc.to_le_bytes());
            } else {
                // Invert bit 24 (CBZ <-> CBNZ) to skip 16-byte abs jump (+20B = imm 5)
                let inv = ((insn & 0xFF00_001F) ^ 0x0100_0000) | (5u32 << 5);
                trampoline.extend_from_slice(&inv.to_le_bytes());
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            }
        } else if (insn & 0x7E00_0000) == 0x3600_0000 {
            // TBZ / TBNZ imm14
            let imm = sign_extend(u64::from((insn >> 5) & 0x3FFF), 14) << 2;
            let dest = cur_pc.wrapping_add_signed(imm);
            let new_delta = (dest as i128) - (cur_tramp as i128);
            if (-0x8000..=0x7FFC).contains(&new_delta) {
                let enc = (insn & 0xFFF8_001F) | ((((new_delta >> 2) as u32) & 0x3FFF) << 5);
                trampoline.extend_from_slice(&enc.to_le_bytes());
            } else {
                // Invert bit 24 (TBZ <-> TBNZ) to skip 16-byte abs jump (+20B = imm 5)
                let inv = ((insn & 0xFFF8_001F) ^ 0x0100_0000) | (5u32 << 5);
                trampoline.extend_from_slice(&inv.to_le_bytes());
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            }
        } else if (insn & 0xFF00_0000) == 0x5800_0000 || (insn & 0xFF00_0000) == 0x1800_0000 {
            // LDR Xt / LDR Wt, literal
            let is_64 = (insn & 0xFF00_0000) == 0x5800_0000;
            let rt = (insn & 0x1F) as u8;
            let imm = sign_extend(u64::from((insn >> 5) & 0x7FFFF), 19) << 2;
            let literal_va = cur_pc.wrapping_add_signed(imm);
            push_arm64_mov64(&mut trampoline, rt, literal_va);
            let rn = u32::from(rt);
            let ldr_op = if is_64 {
                0xF940_0000u32
            } else {
                0xB940_0000u32
            };
            trampoline.extend_from_slice(&(ldr_op | (rn << 5) | rn).to_le_bytes());
        } else {
            trampoline.extend_from_slice(&insn.to_le_bytes());
        }
    }
    push_arm64_abs_jump(&mut trampoline, 16, target_va + stolen_len as u64);
    Ok((patch, stolen_len, trampoline))
}

/// Assemble an x86_64 instruction-relocating inline detour + executable trampoline island.
pub fn assemble_x86_64_detour(
    target_va: u64,
    trampoline_va: u64,
    orig_bytes: &[u8],
) -> Result<(Vec<u8>, usize, Vec<u8>), String> {
    let rel_delta = (trampoline_va as i128) - ((target_va as i128) + 5);
    let use_rel32 = (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(rel_delta as i64));
    let min_patch = if use_rel32 { 5usize } else { 14usize };
    if orig_bytes.len() < min_patch {
        return Err(format!(
            "Need at least {min_patch} original bytes for x86_64 detour, got {}.",
            orig_bytes.len()
        ));
    }

    let mut decoder = Decoder::with_ip(64, orig_bytes, target_va, DecoderOptions::NONE);
    let mut stolen_insns = Vec::new();
    let mut stolen_len = 0usize;
    while stolen_len < min_patch && decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_invalid() {
            return Err("Invalid x86_64 instruction encountered while building detour.".into());
        }
        let coff = decoder.get_constant_offsets(&insn);
        stolen_len += insn.len();
        stolen_insns.push((insn, coff));
    }
    if stolen_len < min_patch {
        return Err("Insufficient decodable bytes for x86_64 detour.".into());
    }

    let mut patch = Vec::with_capacity(stolen_len);
    if use_rel32 {
        patch.push(0xE9);
        patch.extend_from_slice(&(rel_delta as i32).to_le_bytes());
    } else {
        patch.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        patch.extend_from_slice(&trampoline_va.to_le_bytes());
    }
    patch.resize(stolen_len, 0x90); // NOP pad remainder of last stolen instruction

    let mut trampoline = Vec::with_capacity(64);
    let mut cursor = 0usize;
    for (insn, coff) in &stolen_insns {
        let raw = &orig_bytes[cursor..cursor + insn.len()];
        cursor += insn.len();
        let cur_tramp_ip = trampoline_va + trampoline.len() as u64;

        if insn.is_ip_rel_memory_operand() {
            let mem_va = insn.ip_rel_memory_address();
            if coff.has_displacement() && coff.displacement_size() == 4 {
                let next_tramp_ip = cur_tramp_ip + raw.len() as u64;
                let new_disp = (mem_va as i128) - (next_tramp_ip as i128);
                let doff = coff.displacement_offset();
                if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(new_disp as i64))
                    && doff + 4 <= raw.len()
                {
                    let mut relocated = raw.to_vec();
                    relocated[doff..doff + 4].copy_from_slice(&(new_disp as i32).to_le_bytes());
                    trampoline.extend_from_slice(&relocated);
                    continue;
                }
                if insn.mnemonic() == Mnemonic::Jmp {
                    // movabs r11, mem_va; jmp qword ptr [r11]
                    trampoline.extend_from_slice(&[0x49, 0xBB]);
                    trampoline.extend_from_slice(&mem_va.to_le_bytes());
                    trampoline.extend_from_slice(&[0x41, 0xFF, 0x23]);
                    continue;
                }
                if insn.mnemonic() == Mnemonic::Call {
                    // movabs r11, mem_va; call qword ptr [r11]
                    trampoline.extend_from_slice(&[0x49, 0xBB]);
                    trampoline.extend_from_slice(&mem_va.to_le_bytes());
                    trampoline.extend_from_slice(&[0x41, 0xFF, 0x13]);
                    continue;
                }
                if doff >= 2
                    && doff + 4 <= raw.len()
                    && (raw[doff - 1] & 0xC7) == 0x05
                    && let Some(rewritten) = relocate_x64_rip_via_r11(raw, doff)
                {
                    // push r11; movabs r11, mem_va; <insn [r11]>; pop r11
                    trampoline.extend_from_slice(&[0x41, 0x53, 0x49, 0xBB]);
                    trampoline.extend_from_slice(&mem_va.to_le_bytes());
                    trampoline.extend_from_slice(&rewritten);
                    trampoline.extend_from_slice(&[0x41, 0x5B]);
                    continue;
                }
            }
            return Err(format!(
                "RIP-relative operand at 0x{:X} exceeds +/-2 GiB relocation window.",
                insn.ip()
            ));
        } else if insn.mnemonic() == Mnemonic::Call && insn.op0_kind() == OpKind::NearBranch64 {
            let dest = insn.near_branch_target();
            let d = (dest as i128) - ((cur_tramp_ip + 5) as i128);
            if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(d as i64)) {
                trampoline.push(0xE8);
                trampoline.extend_from_slice(&(d as i32).to_le_bytes());
            } else {
                // mov r11, dest; call r11
                trampoline.extend_from_slice(&[0x49, 0xBB]);
                trampoline.extend_from_slice(&dest.to_le_bytes());
                trampoline.extend_from_slice(&[0x41, 0xFF, 0xD3]);
            }
        } else if insn.mnemonic() == Mnemonic::Jmp && insn.op0_kind() == OpKind::NearBranch64 {
            let dest = insn.near_branch_target();
            let d = (dest as i128) - ((cur_tramp_ip + 5) as i128);
            if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(d as i64)) {
                trampoline.push(0xE9);
                trampoline.extend_from_slice(&(d as i32).to_le_bytes());
            } else {
                trampoline.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
                trampoline.extend_from_slice(&dest.to_le_bytes());
            }
        } else if insn.is_jcc_short_or_near() && insn.op0_kind() == OpKind::NearBranch64 {
            let dest = insn.near_branch_target();
            let cc = match insn.code() {
                Code::Jo_rel8_64 | Code::Jo_rel32_64 => 0x80u8,
                Code::Jno_rel8_64 | Code::Jno_rel32_64 => 0x81,
                Code::Jb_rel8_64 | Code::Jb_rel32_64 => 0x82,
                Code::Jae_rel8_64 | Code::Jae_rel32_64 => 0x83,
                Code::Je_rel8_64 | Code::Je_rel32_64 => 0x84,
                Code::Jne_rel8_64 | Code::Jne_rel32_64 => 0x85,
                Code::Jbe_rel8_64 | Code::Jbe_rel32_64 => 0x86,
                Code::Ja_rel8_64 | Code::Ja_rel32_64 => 0x87,
                Code::Js_rel8_64 | Code::Js_rel32_64 => 0x88,
                Code::Jns_rel8_64 | Code::Jns_rel32_64 => 0x89,
                Code::Jp_rel8_64 | Code::Jp_rel32_64 => 0x8A,
                Code::Jnp_rel8_64 | Code::Jnp_rel32_64 => 0x8B,
                Code::Jl_rel8_64 | Code::Jl_rel32_64 => 0x8C,
                Code::Jge_rel8_64 | Code::Jge_rel32_64 => 0x8D,
                Code::Jle_rel8_64 | Code::Jle_rel32_64 => 0x8E,
                _ => 0x8F,
            };
            let d = (dest as i128) - ((cur_tramp_ip + 6) as i128);
            if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(d as i64)) {
                trampoline.push(0x0F);
                trampoline.push(cc);
                trampoline.extend_from_slice(&(d as i32).to_le_bytes());
            } else {
                // J!cc +14; jmp [rip+0]; .quad dest
                trampoline.push((cc - 0x10) ^ 1);
                trampoline.push(14);
                trampoline.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
                trampoline.extend_from_slice(&dest.to_le_bytes());
            }
        } else {
            trampoline.extend_from_slice(raw);
        }
    }

    let back_va = target_va + stolen_len as u64;
    let back_ip = trampoline_va + trampoline.len() as u64;
    let back_rel = (back_va as i128) - ((back_ip + 5) as i128);
    if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(back_rel as i64)) {
        trampoline.push(0xE9);
        trampoline.extend_from_slice(&(back_rel as i32).to_le_bytes());
    } else {
        trampoline.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        trampoline.extend_from_slice(&back_va.to_le_bytes());
    }
    Ok((patch, stolen_len, trampoline))
}

fn relocate_x64_rip_via_r11(raw: &[u8], doff: usize) -> Option<Vec<u8>> {
    if doff < 2 || doff + 4 > raw.len() {
        return None;
    }
    let mut prefix_end = 0usize;
    while prefix_end < doff - 1
        && matches!(
            raw[prefix_end],
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
        )
    {
        prefix_end += 1;
    }
    let modrm = raw[doff - 1];
    let new_modrm = (modrm & !0x07) | 0x03; // [r11] when REX.B=1
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..prefix_end]);
    if (raw[prefix_end] & 0xF0) == 0x40 {
        out.push(raw[prefix_end] | 0x01); // Set REX.B
        out.extend_from_slice(&raw[prefix_end + 1..doff - 1]);
    } else {
        out.push(0x41); // Insert REX.B
        out.extend_from_slice(&raw[prefix_end..doff - 1]);
    }
    out.push(new_modrm);
    out.extend_from_slice(&raw[doff + 4..]);
    Some(out)
}

/// Emit an ARM64 hook bridge that preserves caller argument/link/SIMD context (`x0..x7`, `x29`, `x30`),
/// invokes `callback_va(hook_id, regs_ptr)` where `regs_ptr[0..8]` hold `x0..x7` and `regs_ptr[8] = lr`,
/// restores `x0..x7`, `x29`, `x30`, and branches to `trampoline_va`.
pub fn emit_arm64_hook_bridge(hook_id: u32, callback_va: u64, trampoline_va: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    // stp x29, x30, [sp, #-96]!  -> 0xA9BA_7BFD
    // stp x0,  x1,  [sp, #16]     -> 0xA901_07E0
    // stp x2,  x3,  [sp, #32]     -> 0xA902_0FE2
    // stp x4,  x5,  [sp, #48]     -> 0xA903_17E4
    // stp x6,  x7,  [sp, #64]     -> 0xA904_1FE6
    // str x30,      [sp, #80]     -> 0xF900_2BFE
    // mov x0, #hook_id
    // add x1, sp, #16             -> 0x9100_43E1
    // mov x16, callback_va; blr x16
    // ldp x6,  x7,  [sp, #64]     -> 0xA944_1FE6
    // ldp x4,  x5,  [sp, #48]     -> 0xA943_17E4
    // ldp x2,  x3,  [sp, #32]     -> 0xA942_0FE2
    // ldp x0,  x1,  [sp, #16]     -> 0xA941_07E0
    // ldp x29, x30, [sp], #96     -> 0xA8C6_7BFD
    // ldr x16, #8; br x16; .quad trampoline_va
    for word in [
        0xA9BA_7BFDu32,
        0xA901_07E0,
        0xA902_0FE2,
        0xA903_17E4,
        0xA904_1FE6,
        0xF900_2BFE,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    push_arm64_mov64(&mut out, 0, u64::from(hook_id));
    out.extend_from_slice(&0x9100_43E1u32.to_le_bytes());
    push_arm64_mov64(&mut out, 16, callback_va);
    out.extend_from_slice(&0xD63F_0200u32.to_le_bytes()); // blr x16
    for word in [
        0xA944_1FE6u32,
        0xA943_17E4,
        0xA942_0FE2,
        0xA941_07E0,
        0xA8C6_7BFD,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    push_arm64_abs_jump(&mut out, 16, trampoline_va);
    out
}

/// Emit an x86_64 SysV ABI hook bridge preserving `rdi, rsi, rdx, rcx, r8, r9, rax`, invoking
/// `callback_va(rdi = hook_id, rsi = regs_ptr)`, restoring argument registers, and jumping to `trampoline_va`.
///
/// Pushes 7 qwords so that together with the caller's 8-byte return address `rsp % 16 == 0`
/// prior to `call rax`, satisfying SysV ABI 16-byte stack alignment (`regs[7]` holds `ret_addr`).
pub fn emit_x86_64_hook_bridge(hook_id: u32, callback_va: u64, trampoline_va: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&[
        0x50, // push rax
        0x41, 0x51, // push r9
        0x41, 0x50, // push r8
        0x51, // push rcx
        0x52, // push rdx
        0x56, // push rsi
        0x57, // push rdi
        0xBF, // mov edi, hook_id
    ]);
    out.extend_from_slice(&hook_id.to_le_bytes());
    out.extend_from_slice(&[
        0x48, 0x89, 0xE6, // mov rsi, rsp
        0x48, 0xB8, // movabs rax, callback_va
    ]);
    out.extend_from_slice(&callback_va.to_le_bytes());
    out.extend_from_slice(&[
        0xFF, 0xD0, // call rax
        0x5F, // pop rdi
        0x5E, // pop rsi
        0x5A, // pop rdx
        0x59, // pop rcx
        0x41, 0x58, // pop r8
        0x41, 0x59, // pop r9
        0x58, // pop rax
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip+0]
    ]);
    out.extend_from_slice(&trampoline_va.to_le_bytes());
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X64StalkInsnKind {
    Normal,
    RipRelative,
    Store,
    DirectJump,
    DirectCall,
    CondBranch,
    IndirectJump,
    IndirectCall,
    Ret,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct X64StalkInsnPlan {
    pub pc: u64,
    pub len: usize,
    pub kind: X64StalkInsnKind,
    pub target: Option<u64>,
    pub rip_disp_offset: Option<usize>,
    pub store_width: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct X64StalkBlockPlan {
    pub start_pc: u64,
    pub record_stores: bool,
    pub insns: Vec<X64StalkInsnPlan>,
}

/// Plan basic-block relocation and store-TTD instrumentation for an x86_64 code block using `iced-x86`.
pub fn plan_x86_64_stalk_block(
    code: &[u8],
    start_pc: u64,
    record_stores: bool,
) -> Result<X64StalkBlockPlan, String> {
    if code.is_empty() {
        return Err("Empty code slice for x86_64 stalker block plan.".into());
    }
    let mut decoder = Decoder::with_ip(64, code, start_pc, DecoderOptions::NONE);
    let mut insns = Vec::new();
    while decoder.can_decode() && insns.len() < 64 {
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        let pc = insn.ip();
        let len = insn.len();
        let coff = decoder.get_constant_offsets(&insn);
        let mn = insn.mnemonic();
        let has_mem_op0 = insn.op_count() > 0 && insn.op0_kind() == OpKind::Memory;
        let mem_base = insn.memory_base();
        let is_stack_base = matches!(mem_base, iced_x86::Register::RSP | iced_x86::Register::RBP);
        let mem_sz = insn.memory_size().size();
        let writes_mem = record_stores
            && !is_stack_base
            && mem_sz > 0
            && (has_mem_op0
                && !matches!(
                    mn,
                    Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Prefetch | Mnemonic::Prefetchw
                )
                || matches!(
                    mn,
                    Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq
                ));

        let (kind, target, rip_disp_offset) = if matches!(mn, Mnemonic::Ret | Mnemonic::Retf) {
            (X64StalkInsnKind::Ret, None, None)
        } else if mn == Mnemonic::Jmp && insn.op0_kind() == OpKind::NearBranch64 {
            (
                X64StalkInsnKind::DirectJump,
                Some(insn.near_branch_target()),
                None,
            )
        } else if mn == Mnemonic::Call && insn.op0_kind() == OpKind::NearBranch64 {
            (
                X64StalkInsnKind::DirectCall,
                Some(insn.near_branch_target()),
                None,
            )
        } else if insn.is_jcc_short_or_near() && insn.op0_kind() == OpKind::NearBranch64 {
            (
                X64StalkInsnKind::CondBranch,
                Some(insn.near_branch_target()),
                None,
            )
        } else if mn == Mnemonic::Jmp {
            (
                X64StalkInsnKind::IndirectJump,
                insn.is_ip_rel_memory_operand()
                    .then(|| insn.ip_rel_memory_address()),
                coff.has_displacement().then(|| coff.displacement_offset()),
            )
        } else if mn == Mnemonic::Call {
            (
                X64StalkInsnKind::IndirectCall,
                insn.is_ip_rel_memory_operand()
                    .then(|| insn.ip_rel_memory_address()),
                coff.has_displacement().then(|| coff.displacement_offset()),
            )
        } else if insn.is_ip_rel_memory_operand() {
            (
                X64StalkInsnKind::RipRelative,
                Some(insn.ip_rel_memory_address()),
                coff.has_displacement().then(|| coff.displacement_offset()),
            )
        } else if writes_mem {
            (X64StalkInsnKind::Store, None, None)
        } else {
            (X64StalkInsnKind::Normal, None, None)
        };

        let stop = matches!(
            kind,
            X64StalkInsnKind::DirectJump
                | X64StalkInsnKind::CondBranch
                | X64StalkInsnKind::IndirectJump
                | X64StalkInsnKind::Ret
        );
        insns.push(X64StalkInsnPlan {
            pc,
            len,
            kind,
            target,
            rip_disp_offset,
            store_width: if writes_mem { mem_sz.max(1) } else { 0 },
        });
        if stop {
            break;
        }
    }
    if insns.is_empty() {
        return Err("No valid x86_64 instructions decoded for stalker block.".into());
    }
    Ok(X64StalkBlockPlan {
        start_pc,
        record_stores,
        insns,
    })
}

/// Embedded C runtime library source (`libzeus_probe.dylib` / `libzeus_probe.so`) for live
/// `DYLD_INSERT_LIBRARIES` / `LD_PRELOAD` injection into unmodified macOS/Linux processes.
///
/// Supports both `mode=inline` (`MAP_JIT` + relocated detour patching) and `mode=stealth`
/// (zero-`.text`-patch hardware breakpoint / guard trap), with automatic ASLR slide normalization
/// back to static image offsets and lock-free `ZEUSPRB1` shared-memory ring telemetry.
pub fn probe_runtime_c_source() -> &'static str {
    PROBE_RUNTIME_C_SRC
}

const PROBE_RUNTIME_C_SRC: &str = include_str!("probe_runtime.c");

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "snake_case")]
pub enum ProbeTemplate {
    ObjcMsgSend {
        class_pattern: String,
        selector_pattern: String,
        #[serde(default)]
        args_to_capture: Option<u8>,
    },
    SwiftDemangled {
        symbol_pattern: String,
        #[serde(default)]
        args_to_capture: Option<u8>,
        #[serde(default)]
        capture_return: Option<bool>,
    },
    CApiBuffer {
        symbol: String,
        #[serde(default)]
        buffer_arg: u8,
        #[serde(default)]
        length_arg: Option<u8>,
        #[serde(default)]
        args_to_capture: Option<u8>,
        #[serde(default)]
        capture_return: Option<bool>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompiledProbeTemplate {
    pub plan: CompiledProbePlan,
    pub runtime_targets: Vec<String>,
    pub targets_env: String,
}

/// Compile high-level declarative ObjC/Swift/C-buffer probe templates into a [`CompiledProbePlan`]
/// plus `ZEUS_PROBE_TARGETS` descriptors for `libzeus_probe`.
pub fn compile_probe_template(
    templates: &[ProbeTemplate],
    arch: Architecture,
    analysis: Option<&Analysis>,
    trampoline_base: u64,
) -> Result<CompiledProbeTemplate, String> {
    if templates.is_empty() {
        return Err("Provide at least one probe template.".into());
    }
    let mut specs = Vec::with_capacity(templates.len());
    let mut runtime_targets = Vec::with_capacity(templates.len());
    for (idx, tpl) in templates.iter().enumerate() {
        let id = (idx + 1) as u32;
        match tpl {
            ProbeTemplate::ObjcMsgSend {
                class_pattern,
                selector_pattern,
                args_to_capture,
            } => {
                let target = format!("objc_filter:{class_pattern}:{selector_pattern}");
                runtime_targets.push(target.clone());
                specs.push(HookSpec {
                    id,
                    kind: HookKind::ObjcMethod,
                    target_address: 0,
                    symbol: format!("-[{class_pattern} {selector_pattern}]"),
                    runtime_descriptor: Some(target),
                    args_to_capture: args_to_capture.unwrap_or(4).min(8),
                    capture_return: true,
                    deref_arg_strings: Vec::new(),
                    capture_indirect_target: false,
                    rhai_filter: None,
                    wasm_filter_wat: None,
                });
            }
            ProbeTemplate::SwiftDemangled {
                symbol_pattern,
                args_to_capture,
                capture_return,
            } => {
                let target = format!("swift_trace:{symbol_pattern}");
                runtime_targets.push(target.clone());
                specs.push(HookSpec {
                    id,
                    kind: HookKind::SwiftMethod,
                    target_address: 0,
                    symbol: symbol_pattern.clone(),
                    runtime_descriptor: Some(target),
                    args_to_capture: args_to_capture.unwrap_or(6).min(8),
                    capture_return: capture_return.unwrap_or(true),
                    deref_arg_strings: Vec::new(),
                    capture_indirect_target: false,
                    rhai_filter: None,
                    wasm_filter_wat: None,
                });
            }
            ProbeTemplate::CApiBuffer {
                symbol,
                buffer_arg,
                length_arg,
                args_to_capture,
                capture_return,
            } => {
                let len_part = length_arg
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "cstr".to_owned());
                let target = format!("cbuf:{symbol}:{buffer_arg}:{len_part}");
                runtime_targets.push(target.clone());
                specs.push(HookSpec {
                    id,
                    kind: HookKind::InlineTrampoline,
                    target_address: 0,
                    symbol: symbol.clone(),
                    runtime_descriptor: Some(target),
                    args_to_capture: args_to_capture.unwrap_or(4).min(8),
                    capture_return: capture_return.unwrap_or(true),
                    deref_arg_strings: vec![*buffer_arg],
                    capture_indirect_target: false,
                    rhai_filter: None,
                    wasm_filter_wat: None,
                });
            }
        }
    }
    let plan = compile_probe_plan(&specs, arch, analysis, trampoline_base)?;
    let targets_env = runtime_targets.join(",");
    Ok(CompiledProbeTemplate {
        plan,
        runtime_targets,
        targets_env,
    })
}

/// Compile a list of [`HookSpec`]s into a `< 100 KB` [`CompiledProbePlan`] using optional static [`Analysis`] bytes.
pub fn compile_probe_plan(
    specs: &[HookSpec],
    arch: Architecture,
    analysis: Option<&Analysis>,
    trampoline_base: u64,
) -> Result<CompiledProbePlan, String> {
    let mut hooks = Vec::with_capacity(specs.len());
    let mut runtime_descriptors = Vec::new();
    let mut next_hw_slot = 0u8;
    let mut next_tramp = trampoline_base;
    let mut text_bytes_patched = 0usize;
    let mut total_payload_bytes = 256usize; // compact ring header + descriptor table overhead
    let mut hasher = Sha256::new();

    for spec in specs {
        let resolved_addr = if spec.target_address != 0 {
            spec.target_address
        } else if let Some(an) = analysis {
            an.functions
                .iter()
                .find(|f| f.name == spec.symbol || f.name.contains(&spec.symbol))
                .map(|f| f.start)
                .unwrap_or(0)
        } else {
            0
        };
        if let Some(desc) = &spec.runtime_descriptor {
            runtime_descriptors.push(desc.clone());
        }
        if spec.wasm_filter_wat.is_some() {
            return Err(
                "Wasm hook filter predicates are not executed by the native probe runtime; omit `wasm_filter_wat`."
                    .into(),
            );
        }
        let wasm_filter_bytes = 0usize;
        total_payload_bytes += 64 + wasm_filter_bytes;

        match spec.kind {
            HookKind::HardwareBreakpoint => {
                let slot = next_hw_slot;
                next_hw_slot = next_hw_slot.saturating_add(1);
                if slot >= 4 {
                    return Err("Hardware breakpoint stealth plan exceeds 4 debug registers (DR0-DR3 / BVR0-BVR3).".into());
                }
                hooks.push(CompiledDetour {
                    hook_id: spec.id,
                    kind: spec.kind,
                    target_address: resolved_addr,
                    trampoline_address: 0,
                    symbol: spec.symbol.clone(),
                    patch_bytes: Vec::new(),
                    stolen_len: 0,
                    trampoline_bytes: Vec::new(),
                    hw_slot: Some(slot),
                    stealth_zero_text_patch: true,
                    wasm_filter_bytes,
                });
            }
            HookKind::InlineTrampoline => {
                let orig = analysis
                    .map(|an| an.bytes_at(resolved_addr, 32))
                    .filter(|b| !b.is_empty())
                    .map(|b| b.to_vec())
                    .unwrap_or_else(|| {
                        if arch == Architecture::Arm64 {
                            // NOP x 8
                            [0x1F, 0x20, 0x03, 0xD5].repeat(8)
                        } else {
                            vec![0x90; 32]
                        }
                    });
                let tramp_va = next_tramp;
                let (patch_bytes, stolen_len, trampoline_bytes) = match arch {
                    Architecture::Arm64 => assemble_arm64_detour(resolved_addr, tramp_va, &orig)?,
                    Architecture::X86_64 => assemble_x86_64_detour(resolved_addr, tramp_va, &orig)?,
                    other => {
                        return Err(format!(
                            "Inline trampoline assembly unsupported for architecture {}",
                            other.label()
                        ));
                    }
                };
                text_bytes_patched += patch_bytes.len();
                total_payload_bytes += patch_bytes.len() + trampoline_bytes.len();
                hasher.update(&patch_bytes);
                hasher.update(&trampoline_bytes);
                next_tramp =
                    next_tramp.saturating_add(((trampoline_bytes.len() + 15) & !15) as u64);
                hooks.push(CompiledDetour {
                    hook_id: spec.id,
                    kind: spec.kind,
                    target_address: resolved_addr,
                    trampoline_address: tramp_va,
                    symbol: spec.symbol.clone(),
                    patch_bytes,
                    stolen_len,
                    trampoline_bytes,
                    hw_slot: None,
                    stealth_zero_text_patch: false,
                    wasm_filter_bytes,
                });
            }
            HookKind::SyscallHook
            | HookKind::ObjcMethod
            | HookKind::SwiftMethod
            | HookKind::ArtMethod
            | HookKind::ClrMethod => {
                hooks.push(CompiledDetour {
                    hook_id: spec.id,
                    kind: spec.kind,
                    target_address: resolved_addr,
                    trampoline_address: 0,
                    symbol: spec.symbol.clone(),
                    patch_bytes: Vec::new(),
                    stolen_len: 0,
                    trampoline_bytes: Vec::new(),
                    hw_slot: None,
                    stealth_zero_text_patch: true,
                    wasm_filter_bytes,
                });
            }
        }
    }

    if total_payload_bytes > MAX_PROBE_PAYLOAD_BYTES {
        return Err(format!(
            "Compiled probe payload ({total_payload_bytes} bytes) exceeds 100 KB limit."
        ));
    }
    let payload_sha256 = crate::gdb_rsp::hex_encode(&hasher.finalize());

    Ok(CompiledProbePlan {
        architecture: arch,
        hooks,
        total_payload_bytes,
        text_bytes_patched,
        zero_text_patch: text_bytes_patched == 0,
        runtime_descriptors,
        payload_sha256,
    })
}

/// Aggregate captured [`ProbeEventRecord`]s into static-analysis feedback for `Workspace` & `zeus_decompile_ssa`.
pub fn aggregate_probe_feedback(
    events: &[ProbeEventRecord],
    analysis: Option<&Analysis>,
) -> DynamicFeedbackBundle {
    let resolve_sym = |addr: u64| -> Option<String> {
        let an = analysis?;
        if let Some(s) = an.display_name(addr) {
            return Some(s.to_owned());
        }
        an.function(addr).map(|f| f.name.clone())
    };

    let mut indirect_counts: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut fn_obs: BTreeMap<u64, DynamicFunctionObservation> = BTreeMap::new();
    let mut recovered_strings = Vec::new();
    let mut heap_allocations = Vec::new();

    for ev in events {
        if ev.indirect_target != 0 {
            *indirect_counts
                .entry((ev.pc, ev.indirect_target))
                .or_default() += 1;
        }
        if ev.pc != 0 {
            let entry = fn_obs
                .entry(ev.pc)
                .or_insert_with(|| DynamicFunctionObservation {
                    address: ev.pc,
                    symbol: resolve_sym(ev.pc),
                    call_count: 0,
                    sample_args: ev.args[..4].to_vec(),
                    last_return: None,
                });
            entry.call_count += 1;
            if matches!(ev.event_kind, ProbeEventKind::Leave) || ev.ret_val != 0 {
                entry.last_return = Some(ev.ret_val);
            }
        }
        if ev.event_kind == ProbeEventKind::HeapAlloc && ev.ret_val != 0 {
            heap_allocations.push((ev.ret_val, ev.args[0]));
        }
        if !ev.payload.is_empty() && !matches!(ev.event_kind, ProbeEventKind::MemWrite) {
            let clean: String = ev
                .payload
                .iter()
                .take_while(|&&b| b != 0)
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .collect();
            if !clean.is_empty() {
                recovered_strings.push(DynamicBufferObservation {
                    address: ev.pc,
                    size: ev.payload.len(),
                    utf8_preview: clean,
                    hook_id: ev.hook_id,
                });
            }
        }
    }

    let indirect_calls = indirect_counts
        .into_iter()
        .map(
            |((call_site, target), hit_count)| DynamicIndirectObservation {
                call_site,
                target,
                target_symbol: resolve_sym(target),
                hit_count,
            },
        )
        .collect();

    DynamicFeedbackBundle {
        hook_events_total: events.len(),
        indirect_calls,
        function_observations: fn_obs.into_values().collect(),
        recovered_strings,
        heap_allocations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rhai_hook_compiler_and_arm64_x86_detours_and_ring_codec() {
        let script = r#"
            let a = hook_inline(0x10000400, "dispatch", 3);
            let b = hook_hwbp(0x10000800, "secret_dec", 2);
            let c = hook_objc("NSURLSession", "dataTaskWithRequest:");
            let d = hook_syscall(4, "sys_write");
        "#;
        let specs = compile_rhai_hook_script(script).unwrap();
        assert_eq!(specs.len(), 4);

        // ARM64 relocation with ADRP + BL + ADD
        let arm64_orig = [
            0x00u8, 0x00, 0x00, 0x90, // adrp x0, #0
            0x00, 0x04, 0x00, 0x91, // add x0, x0, #1
            0x10, 0x00, 0x00, 0x94, // bl +0x40
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ];
        let (patch64, stolen64, tramp64) =
            assemble_arm64_detour(0x1000_0000, 0x1000_4000, &arm64_orig).unwrap();
        assert_eq!(stolen64, 4);
        assert_eq!(patch64.len(), 4);
        assert!(tramp64.len() >= 16);

        // x86_64 relocation with >2 GiB RIP-relative operand + CALL
        let x64_orig = [
            0x48u8, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, // lea rax, [rip+0x10]
            0xC3, // ret
        ];
        let (patch_x64, stolen_x64, tramp_x64) =
            assemble_x86_64_detour(0x40_1000, 0x40_2000, &x64_orig).unwrap();
        assert_eq!(stolen_x64, 7);
        assert_eq!(patch_x64.len(), 7);
        assert!(tramp_x64.len() >= 12);
        let x64_far_orig = [
            0x48u8, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, // mov rax, [rip+0x10]
            0x48, 0x83, 0xC0, 0x01, // add rax, 1
            0x48, 0x89, 0xC2, // mov rdx, rax
            0xC3,
        ];
        let (_, far_stolen, far_tramp) =
            assemble_x86_64_detour(0x0000_0001_0000_1000, 0x0000_7FF0_0000_0000, &x64_far_orig)
                .unwrap();
        assert!(far_stolen >= 14);
        assert!(far_tramp.windows(4).any(|w| w == [0x41, 0x53, 0x49, 0xBB]));

        // ARM64 CBZ/TBZ/LDR Wt literal + hook bridges
        let arm64_branch_orig = [
            0x60u8, 0x00, 0x00, 0x34, // cbz w0, +0x0c
            0x41, 0x00, 0x00, 0x36, // tbz w1, #0, +0x08
            0x42, 0x00, 0x00, 0x18, // ldr w2, +0x08
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ];
        let (_, _, br_tramp) =
            assemble_arm64_detour(0x1000_0000, 0x3000_0000, &arm64_branch_orig).unwrap();
        assert!(br_tramp.len() >= 16);
        assert!(emit_arm64_hook_bridge(1, 0x2000_0000, 0x3000_0000).len() >= 64);
        assert!(emit_x86_64_hook_bridge(1, 0x2000_0000, 0x3000_0000).len() >= 48);
        assert!(probe_runtime_c_source().contains("zeus_probe_init"));

        // Hardware-breakpoint stealth plan produces zero .text bytes patched
        let hwbp_specs =
            compile_rhai_hook_script(r#"hook_hwbp(0x401000, "stealth_fn", 2);"#).unwrap();
        let plan = compile_probe_plan(&hwbp_specs, Architecture::Arm64, None, 0x2000_0000).unwrap();
        assert!(plan.zero_text_patch);
        assert_eq!(plan.text_bytes_patched, 0);
        assert!(plan.total_payload_bytes < MAX_PROBE_PAYLOAD_BYTES);

        // Shared-memory ZEUSPRB1 ring encode/decode round-trip
        let ev = ProbeEventRecord {
            event_kind: ProbeEventKind::IndirectCall,
            seq: 1,
            timestamp_ns: 999,
            tid: 42,
            hook_id: 1,
            pc: 0x40_1010,
            ret_addr: 0x40_1050,
            indirect_target: 0x40_2000,
            ret_val: 77,
            args: [10, 20, 0, 0, 0, 0, 0, 0],
            payload: b"ZEUS_SECRET".to_vec(),
        };
        let raw_ring = encode_probe_ring(std::slice::from_ref(&ev), 4096);
        let decoded = decode_probe_ring(&raw_ring).unwrap();
        assert_eq!(decoded.events, vec![ev]);
        let fb = aggregate_probe_feedback(&decoded.events, None);
        assert_eq!(fb.indirect_calls.len(), 1);
        assert_eq!(fb.recovered_strings[0].utf8_preview, "ZEUS_SECRET");

        // x86_64 stalker block planner (RIP-relative + store + conditional + call + indirect + ret)
        let x64_block = [
            0x48u8, 0x8D, 0x05, 0x20, 0x00, 0x00, 0x00, // lea rax, [rip+0x20]
            0x31, 0x1F, // xor dword ptr [rdi], ebx (store!)
            0xE8, 0x10, 0x00, 0x00, 0x00, // call +0x10
            0xFF, 0xD0, // call rax (indirect)
            0x75, 0x05, // jne +5
        ];
        let plan_x64 = plan_x86_64_stalk_block(&x64_block, 0x1000_0100, true).unwrap();
        assert_eq!(plan_x64.insns.len(), 5);
        assert_eq!(plan_x64.insns[0].kind, X64StalkInsnKind::RipRelative);
        assert_eq!(plan_x64.insns[1].kind, X64StalkInsnKind::Store);
        assert_eq!(plan_x64.insns[1].store_width, 4);
        assert_eq!(plan_x64.insns[2].kind, X64StalkInsnKind::DirectCall);
        assert_eq!(plan_x64.insns[3].kind, X64StalkInsnKind::IndirectCall);
        assert_eq!(plan_x64.insns[4].kind, X64StalkInsnKind::CondBranch);
        assert!(probe_runtime_c_source().contains("zeus_stalk_pre_store"));

        // Declarative probe templates (ObjC, Swift, C buffer)
        let tpl = compile_probe_template(
            &[
                ProbeTemplate::ObjcMsgSend {
                    class_pattern: "VaultObjC".into(),
                    selector_pattern: "sealToken:".into(),
                    args_to_capture: Some(4),
                },
                ProbeTemplate::SwiftDemangled {
                    symbol_pattern: "decryptToken".into(),
                    args_to_capture: Some(6),
                    capture_return: Some(true),
                },
                ProbeTemplate::CApiBuffer {
                    symbol: "xor_crypt".into(),
                    buffer_arg: 0,
                    length_arg: Some(1),
                    args_to_capture: Some(3),
                    capture_return: Some(true),
                },
            ],
            Architecture::Arm64,
            None,
            0x2000_0000,
        )
        .unwrap();
        assert_eq!(
            tpl.runtime_targets,
            vec![
                "objc_filter:VaultObjC:sealToken:",
                "swift_trace:decryptToken",
                "cbuf:xor_crypt:0:1",
            ]
        );
    }
}
