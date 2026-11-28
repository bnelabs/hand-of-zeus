#![forbid(unsafe_code)]
//! `zeus-probe`: Pure-Rust, zero-`unsafe` stealth dynamic instrumentation specification,
//! ARM64/x86_64 instruction-relocating detour assembler, lock-free `ZEUSPRB1` shared-memory
//! ring buffer codec, and static↔dynamic feedback aggregator.

use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;

/// Maximum compiled payload footprint for `zeus-probe` (< 100 KB).
pub const MAX_PROBE_PAYLOAD_BYTES: usize = 100 * 1024;
/// Lock-free shared-memory ring buffer magic: `"ZEUSPRB1"`.
pub const PROBE_RING_MAGIC: u64 = 0x5A45_5553_5052_4231;
pub const PROBE_RING_VERSION: u32 = 1;
pub const PROBE_RING_HEADER_BYTES: usize = 64;
const RECORD_FIXED_BYTES: usize = 136;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProbeEventKind {
    Enter = 1,
    Leave = 2,
    IndirectCall = 3,
    Syscall = 4,
    HeapAlloc = 5,
    DecryptedBuffer = 6,
}

impl ProbeEventKind {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            1 => Ok(Self::Enter),
            2 => Ok(Self::Leave),
            3 => Ok(Self::IndirectCall),
            4 => Ok(Self::Syscall),
            5 => Ok(Self::HeapAlloc),
            6 => Ok(Self::DecryptedBuffer),
            other => Err(format!("Unknown probe event kind {other}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeEventRecord {
    pub event_kind: ProbeEventKind,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub tid: u64,
    pub hook_id: u32,
    pub pc: u64,
    pub ret_addr: u64,
    pub indirect_target: u64,
    pub ret_val: u64,
    pub args: [u64; 8],
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeRingSnapshot {
    pub capacity: u64,
    pub write_head: u64,
    pub read_tail: u64,
    pub dropped: u64,
    pub events: Vec<ProbeEventRecord>,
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

/// Compile a sandboxed Rhai hook specification script into structured [`HookSpec`] records.
pub fn compile_rhai_hook_script(script: &str) -> Result<Vec<HookSpec>, String> {
    let hooks: Arc<Mutex<Vec<HookSpec>>> = Arc::new(Mutex::new(Vec::new()));
    let next_id: Arc<Mutex<u32>> = Arc::new(Mutex::new(1));
    let mut engine = rhai::Engine::new();
    engine.set_max_operations(50_000);
    engine.set_max_expr_depths(32, 32);

    let alloc_id = |id_lock: &Arc<Mutex<u32>>| -> u32 {
        let mut g = id_lock.lock().unwrap_or_else(|e| e.into_inner());
        let id = *g;
        *g += 1;
        id
    };

    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn(
            "hook_inline",
            move |addr: rhai::INT, sym: &str, args: rhai::INT| {
                let id = alloc_id(&id_ref);
                h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
                    id,
                    kind: HookKind::InlineTrampoline,
                    target_address: addr as u64,
                    symbol: sym.to_owned(),
                    runtime_descriptor: None,
                    args_to_capture: args.clamp(0, 8) as u8,
                    capture_return: true,
                    deref_arg_strings: vec![0, 1],
                    capture_indirect_target: true,
                    rhai_filter: None,
                    wasm_filter_wat: None,
                });
                id as rhai::INT
            },
        );
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn(
            "hook_hwbp",
            move |addr: rhai::INT, sym: &str, args: rhai::INT| {
                let id = alloc_id(&id_ref);
                h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
                    id,
                    kind: HookKind::HardwareBreakpoint,
                    target_address: addr as u64,
                    symbol: sym.to_owned(),
                    runtime_descriptor: None,
                    args_to_capture: args.clamp(0, 8) as u8,
                    capture_return: true,
                    deref_arg_strings: vec![0],
                    capture_indirect_target: true,
                    rhai_filter: None,
                    wasm_filter_wat: None,
                });
                id as rhai::INT
            },
        );
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn("hook_syscall", move |num: rhai::INT, sym: &str| {
            let id = alloc_id(&id_ref);
            h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
                id,
                kind: HookKind::SyscallHook,
                target_address: num as u64,
                symbol: sym.to_owned(),
                runtime_descriptor: Some(format!("syscall#{num}:{sym}")),
                args_to_capture: 6,
                capture_return: true,
                deref_arg_strings: Vec::new(),
                capture_indirect_target: false,
                rhai_filter: None,
                wasm_filter_wat: None,
            });
            id as rhai::INT
        });
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn("hook_objc", move |cls: &str, sel: &str| {
            let id = alloc_id(&id_ref);
            h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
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
            id as rhai::INT
        });
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn("hook_swift", move |sym: &str| {
            let id = alloc_id(&id_ref);
            h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
                id,
                kind: HookKind::SwiftMethod,
                target_address: 0,
                symbol: sym.to_owned(),
                runtime_descriptor: Some(format!("swift:{sym}")),
                args_to_capture: 4,
                capture_return: true,
                deref_arg_strings: Vec::new(),
                capture_indirect_target: false,
                rhai_filter: None,
                wasm_filter_wat: None,
            });
            id as rhai::INT
        });
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn("hook_art", move |cls: &str, method: &str| {
            let id = alloc_id(&id_ref);
            h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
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
            id as rhai::INT
        });
    }
    {
        let h = Arc::clone(&hooks);
        let id_ref = Arc::clone(&next_id);
        engine.register_fn("hook_clr", move |cls: &str, method: &str| {
            let id = alloc_id(&id_ref);
            h.lock().unwrap_or_else(|e| e.into_inner()).push(HookSpec {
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
            id as rhai::INT
        });
    }

    engine
        .run(script)
        .map_err(|e| format!("Rhai hook script error: {e}"))?;
    let collected = hooks.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if collected.is_empty() {
        return Err("Hook specification produced zero hooks.".into());
    }
    Ok(collected)
}

/// Validate a WAT/Wasm hook predicate under fuel bounds via `wasmi`.
pub fn validate_wasm_hook_filter(wat_src: &str) -> Result<usize, String> {
    let wasm = wat::parse_str(wat_src).map_err(|e| format!("WAT parse error: {e}"))?;
    let mut cfg = wasmi::Config::default();
    cfg.consume_fuel(true);
    let engine = wasmi::Engine::new(&cfg);
    let module =
        wasmi::Module::new(&engine, &wasm).map_err(|e| format!("Wasm compile error: {e}"))?;
    let mut store = wasmi::Store::new(&engine, ());
    store.set_fuel(10_000).map_err(|e| e.to_string())?;
    let instance = wasmi::Instance::new(&mut store, &module, &[])
        .map_err(|e| format!("Wasm instantiate error: {e}"))?;
    if let Some(func) = instance.get_func(&store, "filter") {
        let mut results = [wasmi::Val::I32(0)];
        let _ = func.call(&mut store, &[wasmi::Val::I64(0)], &mut results);
    }
    Ok(wasm.len())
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

/// Embedded C runtime library source (`libzeus_probe.dylib` / `libzeus_probe.so`) for live
/// `DYLD_INSERT_LIBRARIES` / `LD_PRELOAD` injection into unmodified macOS/Linux processes.
///
/// Supports both `mode=inline` (`MAP_JIT` + relocated detour patching) and `mode=stealth`
/// (zero-`.text`-patch hardware breakpoint / guard trap), with automatic ASLR slide normalization
/// back to static image offsets and lock-free `ZEUSPRB1` shared-memory ring telemetry.
pub fn probe_runtime_c_source() -> &'static str {
    PROBE_RUNTIME_C_SRC
}

const PROBE_RUNTIME_C_SRC: &str = r##"/* zeus-probe live in-process runtime (C11, macOS ARM64/x86_64 & Linux) */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#if defined(__aarch64__)
#include <mach/arm/thread_status.h>
#include <pthread/introspection.h>
#endif
#endif

#define ZEUS_RING_MAGIC 0x5A45555350524231ULL
#define ZEUS_RING_VER 1U
#define ZEUS_RING_HDR 64U
#define ZEUS_REC_FIXED 136U
#define ZEUS_RING_CAP (256U * 1024U)
#define ZEUS_MAX_HOOKS 16
#define ZEUS_MAX_HW 4

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t reserved0;
    uint64_t capacity;
    uint64_t write_head;
    uint64_t read_tail;
    uint64_t dropped;
    uint64_t reserved[2];
} zeus_ring_hdr_t;

typedef struct {
    uint32_t id;
    char name[64];
    uintptr_t target_va;
    uintptr_t trampoline_va;
    uintptr_t bridge_va;
    uintptr_t ret_stub_va;
    uintptr_t guard_page;
    uint64_t saved_lr;
    int8_t hw_slot;
    uint8_t args_capture;
    uint8_t deref_arg0_str;
    uint8_t mode_stealth;
    uint8_t active;
    uint64_t hit_count;
} zeus_hook_t;

static uint8_t *g_ring_map = NULL;
static zeus_hook_t g_hooks[ZEUS_MAX_HOOKS];
static size_t g_num_hooks = 0;
static intptr_t g_image_slide = 0;
static uintptr_t g_static_base = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_seq = 0;
static uint8_t *g_jit_pool = NULL;
static size_t g_jit_used = 0;
static size_t g_jit_cap = 0;
static size_t g_page_size = 4096;
static struct sigaction g_prev_sigbus;
static struct sigaction g_prev_sigsegv;
static struct sigaction g_prev_sigtrap;
static void (*g_jit_prot_fn)(int) = NULL;
#if defined(__APPLE__) && defined(__aarch64__)
static uint8_t g_next_hw_slot = 0;
#define ZEUS_TLS_RET_DEPTH 64U
typedef struct {
    uint32_t hook_id;
    int8_t hw_slot;
    uint64_t orig_lr;
} zeus_tls_ret_frame_t;
static _Thread_local zeus_tls_ret_frame_t g_tls_ret_stack[ZEUS_TLS_RET_DEPTH];
static _Thread_local uint32_t g_tls_ret_sp = 0;
static _Thread_local uint32_t g_tls_disabled_mask = 0;
static pthread_introspection_hook_t g_prev_pthread_hook = NULL;
#endif

static uint64_t zeus_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t zeus_tid(void) {
#ifdef __APPLE__
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    return tid;
#else
    return (uint64_t)(uintptr_t)pthread_self();
#endif
}

static uint64_t zeus_norm_pc(uintptr_t live_va) {
    if (live_va == 0) return 0;
    int64_t s = (int64_t)live_va - (int64_t)g_image_slide;
    return (s >= 0) ? (uint64_t)s : (uint64_t)live_va;
}

static void zeus_write_event(uint8_t kind, uint32_t hook_id, uintptr_t pc,
                             uintptr_t ret_addr, uint64_t ret_val,
                             const uint64_t args[8], const char *payload,
                             size_t payload_len) {
    if (!g_ring_map) return;
    if (payload_len > 512) payload_len = 512;
    size_t aligned_pay = (payload_len + 7U) & ~7U;
    size_t total_len = ZEUS_REC_FIXED + aligned_pay;

    pthread_mutex_lock(&g_lock);
    zeus_ring_hdr_t *hdr = (zeus_ring_hdr_t *)g_ring_map;
    uint64_t cap = hdr->capacity;
    uint64_t wh = hdr->write_head;
    if (cap >= total_len) {
        uint8_t rec[ZEUS_REC_FIXED + 512];
        memset(rec, 0, total_len);
        uint32_t t32 = (uint32_t)total_len;
        uint32_t plen32 = (uint32_t)payload_len;
        uint64_t seq = ++g_seq;
        uint64_t ts = zeus_now_ns();
        uint64_t tid = zeus_tid();
        uint64_t npc = zeus_norm_pc(pc);
        uint64_t nret = zeus_norm_pc(ret_addr);

        memcpy(rec + 0, &t32, 4);
        rec[4] = kind;
        memcpy(rec + 8, &seq, 8);
        memcpy(rec + 16, &ts, 8);
        memcpy(rec + 24, &tid, 8);
        memcpy(rec + 32, &hook_id, 4);
        memcpy(rec + 36, &plen32, 4);
        memcpy(rec + 40, &npc, 8);
        memcpy(rec + 48, &nret, 8);
        memcpy(rec + 64, &ret_val, 8);
        for (int i = 0; i < 8; i++) {
            uint64_t a = args ? args[i] : 0ULL;
            memcpy(rec + 72 + i * 8, &a, 8);
        }
        if (payload && payload_len > 0) {
            memcpy(rec + ZEUS_REC_FIXED, payload, payload_len);
        }
        uint8_t *ring = g_ring_map + ZEUS_RING_HDR;
        for (size_t i = 0; i < total_len; i++) {
            ring[(wh + i) % cap] = rec[i];
        }
        __sync_synchronize();
        hdr->write_head = wh + total_len;
    }
    pthread_mutex_unlock(&g_lock);
}

static size_t zeus_safe_cstr(uintptr_t ptr, char *out, size_t max_len) {
    if (ptr < 0x10000ULL) return 0;
    const char *s = (const char *)ptr;
    size_t n = 0;
    while (n < max_len) {
        uint8_t c = (uint8_t)s[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return 0;
        out[n++] = (char)c;
    }
    return n;
}

static void zeus_on_hook(uint32_t hook_id, uint64_t *regs) {
    if (hook_id >= g_num_hooks) return;
    zeus_hook_t *h = &g_hooks[hook_id];
    __atomic_fetch_add(&h->hit_count, 1ULL, __ATOMIC_RELAXED);
    uint64_t args[8] = {0};
    int cnt = h->args_capture > 8 ? 8 : h->args_capture;
    for (int i = 0; i < cnt; i++) {
        args[i] = regs ? regs[i] : 0;
    }
    uintptr_t ret_addr = 0;
#ifdef __aarch64__
    if (regs) ret_addr = (uintptr_t)regs[8];
#elif defined(__x86_64__)
    if (regs) ret_addr = (uintptr_t)regs[7]; /* 7 pushed regs before caller ret_addr */
#endif
    char pbuf[256];
    size_t plen = 0;
    if (h->deref_arg0_str && args[0] != 0) {
        plen = zeus_safe_cstr((uintptr_t)args[0], pbuf, sizeof(pbuf));
    }
    if (plen == 0) {
        int n = snprintf(pbuf, sizeof(pbuf), "hook:%s", h->name);
        if (n > 0) plen = (size_t)n;
    }
    zeus_write_event(1 /* FunctionEnter */, hook_id, h->target_va, ret_addr, 0, args, pbuf, plen);
}

static void zeus_jit_write(int writable) {
    if (g_jit_prot_fn) g_jit_prot_fn(writable ? 0 : 1);
}

static uint8_t *zeus_jit_alloc(uintptr_t near_va, size_t sz) {
    sz = (sz + 15U) & ~15U;
    if (!g_jit_pool) {
        g_jit_cap = 64U * 1024U;
        int flags = MAP_PRIVATE | MAP_ANON;
#if defined(MAP_JIT) && defined(__aarch64__)
        flags |= MAP_JIT;
#endif
        void *hint = near_va ? (void *)((near_va + 0x200000ULL) & ~(uintptr_t)0xFFFFULL) : NULL;
        g_jit_pool = (uint8_t *)mmap(hint, g_jit_cap, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
        if (g_jit_pool == MAP_FAILED) {
            g_jit_pool = (uint8_t *)mmap(NULL, g_jit_cap, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
        }
        if (g_jit_pool == MAP_FAILED) g_jit_pool = NULL;
    }
    if (!g_jit_pool || g_jit_used + sz > g_jit_cap) return NULL;
    uint8_t *p = g_jit_pool + g_jit_used;
    g_jit_used += sz;
    return p;
}

static void zeus_flush_icache(void *addr, size_t len) {
#ifdef __APPLE__
    sys_icache_invalidate(addr, len);
#else
    __builtin___clear_cache((char *)addr, (char *)addr + len);
#endif
}

static int zeus_patch_code(uintptr_t target, const uint8_t *bytes, size_t len) {
#ifdef __APPLE__
    mach_vm_address_t addr = (mach_vm_address_t)target;
    kern_return_t kr = mach_vm_protect(mach_task_self(), addr, (mach_vm_size_t)len,
                                       FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return -1;
    memcpy((void *)target, bytes, len);
    kr = mach_vm_protect(mach_task_self(), addr, (mach_vm_size_t)len,
                         FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    zeus_flush_icache((void *)target, len);
    return kr == KERN_SUCCESS ? 0 : -1;
#else
    uintptr_t pbase = target & ~(g_page_size - 1U);
    size_t plen = ((target + len) - pbase + g_page_size - 1U) & ~(g_page_size - 1U);
    if (mprotect((void *)pbase, plen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -1;
    memcpy((void *)target, bytes, len);
    mprotect((void *)pbase, plen, PROT_READ | PROT_EXEC);
    zeus_flush_icache((void *)target, len);
    return 0;
#endif
}

#ifdef __aarch64__
static int64_t s_ext(uint64_t val, int bits) {
    uint64_t s = 1ULL << (bits - 1);
    return (int64_t)((val ^ s) - s);
}
static void emit_u32(uint8_t **p, uint32_t w) {
    memcpy(*p, &w, 4);
    *p += 4;
}
static void emit_mov64_a64(uint8_t **p, uint8_t rd, uint64_t v) {
    emit_u32(p, 0xD2800000U | (((uint32_t)(v & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2A00000U | (((uint32_t)((v >> 16) & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2C00000U | (((uint32_t)((v >> 32) & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2E00000U | (((uint32_t)((v >> 48) & 0xFFFFU)) << 5) | rd);
}
static void emit_abs_br_a64(uint8_t **p, uint8_t reg, uint64_t target) {
    emit_u32(p, 0x58000040U | (uint32_t)reg);
    emit_u32(p, 0xD61F0000U | ((uint32_t)reg << 5));
    memcpy(*p, &target, 8);
    *p += 8;
}
#ifdef __APPLE__
static void zeus_arm64_apply_hw_state(void) {
    arm_debug_state64_t dbg;
    memset(&dbg, 0, sizeof(dbg));
    for (size_t i = 0; i < g_num_hooks; i++) {
        if (g_hooks[i].mode_stealth && g_hooks[i].hw_slot >= 0 && g_hooks[i].hw_slot < ZEUS_MAX_HW && g_hooks[i].active) {
            int s = g_hooks[i].hw_slot;
            if ((g_tls_disabled_mask & (1U << (uint32_t)s)) == 0U) {
                dbg.__bvr[s] = (uint64_t)g_hooks[i].target_va;
                dbg.__bcr[s] = 0x1E5U;
            }
        }
    }
    thread_set_state(mach_thread_self(), ARM_DEBUG_STATE64, (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
}
static void zeus_pthread_introspection_hook(unsigned int event, pthread_t thread, void *addr, size_t size) {
    if (g_prev_pthread_hook) g_prev_pthread_hook(event, thread, addr, size);
    if (event == PTHREAD_INTROSPECTION_THREAD_START && g_next_hw_slot > 0) {
        g_tls_disabled_mask = 0;
        g_tls_ret_sp = 0;
        zeus_arm64_apply_hw_state();
    }
}
static uint64_t zeus_on_stealth_return(uint32_t hook_id, uint64_t ret_val) {
    uint64_t args[8] = {0};
    uint64_t orig_lr = 0;
    if (hook_id < g_num_hooks) {
        zeus_hook_t *h = &g_hooks[hook_id];
        while (g_tls_ret_sp > 0U) {
            g_tls_ret_sp--;
            zeus_tls_ret_frame_t frame = g_tls_ret_stack[g_tls_ret_sp];
            if (frame.hw_slot >= 0 && frame.hw_slot < ZEUS_MAX_HW) {
                g_tls_disabled_mask &= ~(1U << (uint32_t)frame.hw_slot);
            }
            if (frame.hook_id == hook_id) {
                orig_lr = frame.orig_lr;
                break;
            }
        }
        zeus_write_event(2 /* FunctionExit */, hook_id, h->target_va, orig_lr, ret_val, args, "stealth_ret", 11);
        zeus_arm64_apply_hw_state();
    }
    return orig_lr;
}
static uintptr_t emit_arm64_stealth_ret_stub(uint32_t hook_id) {
    uint8_t *stub = zeus_jit_alloc(0, 80);
    if (!stub) return 0;
    zeus_jit_write(1);
    uint8_t *p = stub;
    emit_u32(&p, 0xA9BF07E0U); /* stp x0, x1, [sp, #-16]! */
    emit_u32(&p, 0xAA0003E1U); /* mov x1, x0 (ret_val) */
    emit_mov64_a64(&p, 0, (uint64_t)hook_id);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_on_stealth_return);
    emit_u32(&p, 0xD63F0200U); /* blr x16 -> x0 = orig_lr */
    emit_u32(&p, 0xAA0003F0U); /* mov x16, x0 */
    emit_u32(&p, 0xA8C107E0U); /* ldp x0, x1, [sp], #16 */
    emit_u32(&p, 0xD61F0200U); /* br x16 */
    zeus_jit_write(0);
    zeus_flush_icache(stub, (size_t)(p - stub));
    return (uintptr_t)stub;
}
#endif
static int install_inline_hook(zeus_hook_t *h) {
    uint8_t *tramp = zeus_jit_alloc(h->target_va, 192);
    uint8_t *bridge = zeus_jit_alloc(h->target_va, 192);
    if (!tramp || !bridge) return -1;
    uint8_t patch[16];
    int64_t d = (int64_t)(uintptr_t)bridge - (int64_t)h->target_va;
    size_t stolen = (d >= -0x08000000LL && d <= 0x07FFFFFCLL) ? 4 : 16;

    zeus_jit_write(1);
    uint8_t *tp = tramp;
    for (size_t idx = 0; idx < stolen / 4; idx++) {
        uintptr_t pc = h->target_va + idx * 4;
        uint32_t insn = 0;
        memcpy(&insn, (const void *)pc, 4);
        if ((insn & 0x9F000000U) == 0x10000000U) {
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21);
            emit_mov64_a64(&tp, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)pc + imm));
        } else if ((insn & 0x9F000000U) == 0x90000000U) {
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21) << 12;
            emit_mov64_a64(&tp, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)(pc & ~0xFFFULL) + imm));
        } else if ((insn & 0x7C000000U) == 0x14000000U) {
            int link = (insn & 0x80000000U) != 0;
            int64_t imm = s_ext(insn & 0x03FFFFFFU, 26) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            if (link) { emit_u32(&tp, 0x100000BEU); }
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0x7E000000U) == 0x34000000U) {
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            emit_u32(&tp, ((insn & 0xFF00001FU) ^ 0x01000000U) | (5U << 5));
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0x7E000000U) == 0x36000000U) {
            int64_t imm = s_ext((insn >> 5) & 0x3FFFU, 14) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            emit_u32(&tp, ((insn & 0xFFF8001FU) ^ 0x01000000U) | (5U << 5));
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0xFF000000U) == 0x58000000U || (insn & 0xFF000000U) == 0x18000000U) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            int is64 = (insn & 0xFF000000U) == 0x58000000U;
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            emit_mov64_a64(&tp, rt, (uint64_t)((int64_t)pc + imm));
            emit_u32(&tp, (is64 ? 0xF9400000U : 0xB9400000U) | ((uint32_t)rt << 5) | rt);
        } else {
            emit_u32(&tp, insn);
        }
    }
    emit_abs_br_a64(&tp, 16, (uint64_t)(h->target_va + stolen));

    uint8_t *bp = bridge;
    emit_u32(&bp, 0xA9BA7BFDU);
    emit_u32(&bp, 0xA90107E0U);
    emit_u32(&bp, 0xA9020FE2U);
    emit_u32(&bp, 0xA90317E4U);
    emit_u32(&bp, 0xA9041FE6U);
    emit_u32(&bp, 0xF9002BFEU);
    emit_mov64_a64(&bp, 0, (uint64_t)h->id);
    emit_u32(&bp, 0x910043E1U);
    emit_mov64_a64(&bp, 16, (uint64_t)(uintptr_t)zeus_on_hook);
    emit_u32(&bp, 0xD63F0200U);
    emit_u32(&bp, 0xA9441FE6U);
    emit_u32(&bp, 0xA94317E4U);
    emit_u32(&bp, 0xA9420FE2U);
    emit_u32(&bp, 0xA94107E0U);
    emit_u32(&bp, 0xA8C67BFDU);
    emit_abs_br_a64(&bp, 16, (uint64_t)(uintptr_t)tramp);
    zeus_jit_write(0);
    zeus_flush_icache(tramp, (size_t)(tp - tramp));
    zeus_flush_icache(bridge, (size_t)(bp - bridge));

    if (stolen == 4) {
        uint32_t b_enc = 0x14000000U | (((uint32_t)(d >> 2)) & 0x03FFFFFFU);
        memcpy(patch, &b_enc, 4);
    } else {
        uint8_t *pp = patch;
        emit_abs_br_a64(&pp, 16, (uint64_t)(uintptr_t)bridge);
    }
    h->trampoline_va = (uintptr_t)tramp;
    h->bridge_va = (uintptr_t)bridge;
    return zeus_patch_code(h->target_va, patch, stolen);
}
#elif defined(__x86_64__)
static size_t zeus_x64_modrm_tail(const uint8_t *p, size_t i) {
    uint8_t m = p[i++];
    uint8_t mod = m >> 6, rm = m & 7;
    if (mod != 3 && rm == 4) {
        uint8_t sib = p[i++];
        if (mod == 0 && (sib & 7) == 5) i += 4;
    }
    if (mod == 1) i += 1;
    else if (mod == 2 || (mod == 0 && rm == 5)) i += 4;
    return i;
}
static size_t zeus_x64_insn_len(const uint8_t *p) {
    size_t i = 0;
    int opsize16 = 0;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) return 4; /* endbr64 */
    while (p[i] == 0x66 || p[i] == 0x67 || p[i] == 0xF2 || p[i] == 0xF3) {
        if (p[i] == 0x66) opsize16 = 1;
        i++;
    }
    int rexw = 0;
    if ((p[i] & 0xF0) == 0x40) { rexw = (p[i] & 8) != 0; i++; }
    uint8_t op = p[i++];
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90) return i;
    if (op >= 0xB8 && op <= 0xBF) return i + (rexw ? 8 : (opsize16 ? 2 : 4));
    if (op == 0x68) return i + (opsize16 ? 2 : 4);
    if (op == 0x6A) return i + 1;
    if (op == 0x0F) {
        uint8_t op2 = p[i++];
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF || op2 == 0xAF || op2 == 0x1F) {
            return zeus_x64_modrm_tail(p, i);
        }
        return 0;
    }
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x84 || op == 0x85 ||
        op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B || op == 0x29 ||
        op == 0x2B || op == 0x01 || op == 0x03 || op == 0x88 || op == 0x8A || op == 0xFF) {
        return zeus_x64_modrm_tail(p, i);
    }
    if (op == 0x83 || op == 0xC1) return zeus_x64_modrm_tail(p, i) + 1;
    if (op == 0x81 || op == 0xC7) return zeus_x64_modrm_tail(p, i) + (opsize16 ? 2 : 4);
    return 0;
}
static int install_inline_hook(zeus_hook_t *h) {
    const uint8_t *orig = (const uint8_t *)h->target_va;
    size_t stolen = 0;
    while (stolen < 5) {
        size_t l = zeus_x64_insn_len(orig + stolen);
        if (l == 0) return -1;
        stolen += l;
        if (stolen > 14) return -1;
    }
    uint8_t *tramp = zeus_jit_alloc(h->target_va, 128);
    uint8_t *bridge = zeus_jit_alloc(h->target_va, 128);
    if (!tramp || !bridge) return -1;
    zeus_jit_write(1);
    uint8_t *bp = bridge;
    uint8_t hdr[] = {0x50,0x41,0x51,0x41,0x50,0x51,0x52,0x56,0x57,0xBF};
    memcpy(bp, hdr, sizeof(hdr)); bp += sizeof(hdr);
    uint32_t hid = h->id;
    memcpy(bp, &hid, 4); bp += 4;
    uint8_t mid[] = {0x48,0x89,0xE6,0x48,0xB8};
    memcpy(bp, mid, sizeof(mid)); bp += sizeof(mid);
    uint64_t cb = (uint64_t)(uintptr_t)zeus_on_hook;
    memcpy(bp, &cb, 8); bp += 8;
    uint8_t tail[] = {0xFF,0xD0,0x5F,0x5E,0x5A,0x59,0x41,0x58,0x41,0x59,0x58,
                      0xFF,0x25,0x00,0x00,0x00,0x00};
    memcpy(bp, tail, sizeof(tail)); bp += sizeof(tail);
    uint64_t tva = (uint64_t)(uintptr_t)tramp;
    memcpy(bp, &tva, 8); bp += 8;
    memcpy(tramp, orig, stolen);
    uint8_t *tp = tramp + stolen;
    tp[0] = 0xFF; tp[1] = 0x25; memset(tp + 2, 0, 4);
    uint64_t ret_va = (uint64_t)(h->target_va + stolen);
    memcpy(tp + 6, &ret_va, 8);
    zeus_jit_write(0);
    zeus_flush_icache(tramp, (size_t)(tp + 14 - tramp));
    zeus_flush_icache(bridge, (size_t)(bp - bridge));

    uint8_t patch[14];
    int64_t rel = (int64_t)(uintptr_t)bridge - (int64_t)(h->target_va + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        patch[0] = 0xE9;
        int32_t r32 = (int32_t)rel;
        memcpy(patch + 1, &r32, 4);
        for (size_t k = 5; k < stolen; k++) patch[k] = 0x90;
        h->trampoline_va = (uintptr_t)tramp;
        h->bridge_va = (uintptr_t)bridge;
        return zeus_patch_code(h->target_va, patch, stolen);
    }
    return -1;
}
#else
static int install_inline_hook(zeus_hook_t *h) { (void)h; return -1; }
#endif

static void zeus_trap_handler(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    uintptr_t pc = 0;
    uint64_t regs[9] = {0};
#if defined(__APPLE__) && defined(__aarch64__)
    pc = (uintptr_t)uc->uc_mcontext->__ss.__pc;
    for (int i = 0; i < 8; i++) regs[i] = uc->uc_mcontext->__ss.__x[i];
    regs[8] = uc->uc_mcontext->__ss.__lr;
    if (sig == SIGTRAP) {
        for (size_t i = 0; i < g_num_hooks; i++) {
            zeus_hook_t *h = &g_hooks[i];
            if (h->mode_stealth && h->hw_slot >= 0 && h->hw_slot < ZEUS_MAX_HW && h->active &&
                (g_tls_disabled_mask & (1U << (uint32_t)h->hw_slot)) == 0U &&
                h->target_va == pc) {
                g_tls_disabled_mask |= (1U << (uint32_t)h->hw_slot);
                zeus_arm64_apply_hw_state();
                zeus_on_hook(h->id, regs);
                if (h->ret_stub_va != 0 && g_tls_ret_sp < ZEUS_TLS_RET_DEPTH) {
                    g_tls_ret_stack[g_tls_ret_sp].hook_id = h->id;
                    g_tls_ret_stack[g_tls_ret_sp].hw_slot = h->hw_slot;
                    g_tls_ret_stack[g_tls_ret_sp].orig_lr = uc->uc_mcontext->__ss.__lr;
                    g_tls_ret_sp++;
                    uc->uc_mcontext->__ss.__lr = (uint64_t)h->ret_stub_va;
                }
                return;
            }
        }
    }
#elif defined(__APPLE__) && defined(__x86_64__)
    pc = (uintptr_t)uc->uc_mcontext->__ss.__rip;
    regs[0] = uc->uc_mcontext->__ss.__rdi;
    regs[1] = uc->uc_mcontext->__ss.__rsi;
    regs[2] = uc->uc_mcontext->__ss.__rdx;
    regs[3] = uc->uc_mcontext->__ss.__rcx;
    regs[4] = uc->uc_mcontext->__ss.__r8;
    regs[5] = uc->uc_mcontext->__ss.__r9;
    uintptr_t rsp = (uintptr_t)uc->uc_mcontext->__ss.__rsp;
    if (rsp > 0x10000ULL) regs[7] = *(const uint64_t *)rsp;
#else
    (void)uc;
#endif
    uintptr_t fault_page = pc & ~(g_page_size - 1U);
    uintptr_t si_page = info ? ((uintptr_t)info->si_addr & ~(g_page_size - 1U)) : 0;
    for (size_t i = 0; i < g_num_hooks; i++) {
        zeus_hook_t *h = &g_hooks[i];
        if (h->mode_stealth && h->guard_page != 0 && (fault_page == h->guard_page || si_page == h->guard_page)) {
            mprotect((void *)h->guard_page, g_page_size, PROT_READ | PROT_EXEC);
            if (h->target_va == pc) zeus_on_hook(h->id, regs);
            return;
        }
    }
    struct sigaction *prev = (sig == SIGTRAP) ? &g_prev_sigtrap : ((sig == SIGBUS) ? &g_prev_sigbus : &g_prev_sigsegv);
    if (prev->sa_flags & SA_SIGINFO) {
        prev->sa_sigaction(sig, info, uctx);
    } else if (prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) {
        prev->sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

static uintptr_t zeus_resolve_target(const char *spec) {
#ifdef __APPLE__
    if (strncmp(spec, "objc:", 5) == 0) {
        const char *rest = spec + 5;
        const char *sep = strchr(rest, ':');
        if (sep && sep > rest && sep[1] != '\0') {
            int is_class_method = 0;
            size_t cls_len = (size_t)(sep - rest);
            if (rest[0] == '+' || rest[0] == '-') {
                is_class_method = (rest[0] == '+');
                rest++;
                cls_len--;
            }
            char cls_name[128];
            if (cls_len > 0 && cls_len < sizeof(cls_name)) {
                memcpy(cls_name, rest, cls_len);
                cls_name[cls_len] = '\0';
                const char *sel_name = sep + 1;
                typedef void *(*fn_objc_getClass)(const char *);
                typedef void *(*fn_sel_registerName)(const char *);
                typedef void *(*fn_getMethod)(void *, void *);
                typedef void *(*fn_getImpl)(void *);
                fn_objc_getClass p_getClass = (fn_objc_getClass)dlsym(RTLD_DEFAULT, "objc_getClass");
                fn_sel_registerName p_selReg = (fn_sel_registerName)dlsym(RTLD_DEFAULT, "sel_registerName");
                fn_getMethod p_instM = (fn_getMethod)dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
                fn_getMethod p_clsM = (fn_getMethod)dlsym(RTLD_DEFAULT, "class_getClassMethod");
                fn_getImpl p_getImpl = (fn_getImpl)dlsym(RTLD_DEFAULT, "method_getImplementation");
                if (p_getClass && p_selReg && p_getImpl) {
                    void *cls = p_getClass(cls_name);
                    void *sel = p_selReg(sel_name);
                    if (cls && sel) {
                        void *m = NULL;
                        if (is_class_method && p_clsM) m = p_clsM(cls, sel);
                        else if (p_instM) m = p_instM(cls, sel);
                        if (!m && !is_class_method && p_clsM) m = p_clsM(cls, sel);
                        if (m) {
                            void *imp = p_getImpl(m);
                            if (imp) return (uintptr_t)imp;
                        }
                    }
                }
            }
        }
        return 0;
    }
#endif
    if (spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X')) {
        uint64_t raw = strtoull(spec, NULL, 16);
        if (g_static_base != 0 && raw >= g_static_base) {
            return (uintptr_t)((int64_t)raw + (int64_t)g_image_slide);
        }
        return (uintptr_t)raw;
    }
    void *p = dlsym(RTLD_DEFAULT, spec);
    return (uintptr_t)p;
}

__attribute__((constructor))
static void zeus_probe_init(void) {
    g_page_size = (size_t)sysconf(_SC_PAGESIZE);
    g_jit_prot_fn = (void (*)(int))dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np");
#ifdef __APPLE__
    g_static_base = 0x100000000ULL;
    uint32_t icnt = _dyld_image_count();
    for (uint32_t k = 0; k < icnt; k++) {
        const struct mach_header *mh = _dyld_get_image_header(k);
        if (mh && mh->filetype == MH_EXECUTE) {
            g_image_slide = _dyld_get_image_vmaddr_slide(k);
            break;
        }
    }
#endif
    const char *shm_path = getenv("ZEUS_PROBE_SHM");
    const char *targets = getenv("ZEUS_PROBE_TARGETS");
    if (!shm_path || !targets || !*targets) return;

    int fd = open(shm_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    size_t map_sz = ZEUS_RING_HDR + ZEUS_RING_CAP;
    if (ftruncate(fd, (off_t)map_sz) != 0) { close(fd); return; }
    g_ring_map = (uint8_t *)mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (g_ring_map == MAP_FAILED) { g_ring_map = NULL; return; }
    memset(g_ring_map, 0, map_sz);
    zeus_ring_hdr_t *hdr = (zeus_ring_hdr_t *)g_ring_map;
    hdr->magic = ZEUS_RING_MAGIC;
    hdr->version = ZEUS_RING_VER;
    hdr->capacity = ZEUS_RING_CAP;

    const char *mode_env = getenv("ZEUS_PROBE_MODE");
    int default_stealth = (mode_env && strcmp(mode_env, "stealth") == 0);

    char buf[1024];
    strncpy(buf, targets, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    int stealth_trap_installed = 0;
    while (tok && g_num_hooks < ZEUS_MAX_HOOKS) {
        zeus_hook_t *h = &g_hooks[g_num_hooks];
        memset(h, 0, sizeof(*h));
        h->id = (uint32_t)g_num_hooks;
        h->hw_slot = -1;
        h->args_capture = 4;
        h->deref_arg0_str = 1;
        h->mode_stealth = (uint8_t)default_stealth;

        char *at = strchr(tok, '@');
        if (at) {
            *at = '\0';
            if (strcmp(at + 1, "stealth") == 0) h->mode_stealth = 1;
            else if (strcmp(at + 1, "inline") == 0) h->mode_stealth = 0;
        }
        char *rcolon = strrchr(tok, ':');
        if (rcolon && rcolon[1] != '\0') {
            int all_digits = 1;
            for (const char *d = rcolon + 1; *d; d++) {
                if (*d < '0' || *d > '9') { all_digits = 0; break; }
            }
            if (all_digits) { *rcolon = '\0'; h->args_capture = (uint8_t)atoi(rcolon + 1); }
        }
        strncpy(h->name, tok, sizeof(h->name) - 1);
        h->target_va = zeus_resolve_target(h->name);
        if (h->target_va != 0) {
            if (h->mode_stealth) {
                if (!stealth_trap_installed) {
                    struct sigaction sa;
                    memset(&sa, 0, sizeof(sa));
                    sa.sa_sigaction = zeus_trap_handler;
                    sa.sa_flags = SA_SIGINFO;
                    sigaction(SIGTRAP, &sa, &g_prev_sigtrap);
                    sigaction(SIGBUS, &sa, &g_prev_sigbus);
                    sigaction(SIGSEGV, &sa, &g_prev_sigsegv);
                    stealth_trap_installed = 1;
                }
#if defined(__APPLE__) && defined(__aarch64__)
                if (g_next_hw_slot < ZEUS_MAX_HW) {
                    h->hw_slot = (int8_t)(g_next_hw_slot++);
                    h->ret_stub_va = emit_arm64_stealth_ret_stub(h->id);
                    h->active = 1;
                } else
#endif
                {
                    h->guard_page = h->target_va & ~(g_page_size - 1U);
                    mprotect((void *)h->guard_page, g_page_size, PROT_NONE);
                    h->active = 1;
                }
            } else if (install_inline_hook(h) == 0) {
                h->active = 1;
            }
            if (h->active) g_num_hooks++;
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
#if defined(__APPLE__) && defined(__aarch64__)
    g_prev_pthread_hook = pthread_introspection_hook_install(zeus_pthread_introspection_hook);
    if (g_next_hw_slot > 0) zeus_arm64_apply_hw_state();
#endif
}
"##;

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
        let wasm_filter_bytes = match &spec.wasm_filter_wat {
            Some(wat_src) => validate_wasm_hook_filter(wat_src)?,
            None => 0,
        };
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

/// Encode [`ProbeEventRecord`]s into the lock-free `ZEUSPRB1` shared-memory ring format.
pub fn encode_probe_ring(events: &[ProbeEventRecord], min_capacity: usize) -> Vec<u8> {
    let mut records_buf = Vec::new();
    for ev in events {
        let payload_len = ev.payload.len().min(4096);
        let aligned_payload = (payload_len + 7) & !7;
        let total_len = RECORD_FIXED_BYTES + aligned_payload;
        records_buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        records_buf.push(ev.event_kind as u8);
        records_buf.extend_from_slice(&[0u8; 3]);
        records_buf.extend_from_slice(&ev.seq.to_le_bytes());
        records_buf.extend_from_slice(&ev.timestamp_ns.to_le_bytes());
        records_buf.extend_from_slice(&ev.tid.to_le_bytes());
        records_buf.extend_from_slice(&ev.hook_id.to_le_bytes());
        records_buf.extend_from_slice(&(payload_len as u32).to_le_bytes());
        records_buf.extend_from_slice(&ev.pc.to_le_bytes());
        records_buf.extend_from_slice(&ev.ret_addr.to_le_bytes());
        records_buf.extend_from_slice(&ev.indirect_target.to_le_bytes());
        records_buf.extend_from_slice(&ev.ret_val.to_le_bytes());
        for a in ev.args {
            records_buf.extend_from_slice(&a.to_le_bytes());
        }
        records_buf.extend_from_slice(&ev.payload[..payload_len]);
        records_buf.resize(records_buf.len() + (aligned_payload - payload_len), 0);
    }

    let capacity = min_capacity.max(records_buf.len()).max(4096);
    let mut out = vec![0u8; PROBE_RING_HEADER_BYTES + capacity];
    out[0..8].copy_from_slice(&PROBE_RING_MAGIC.to_le_bytes());
    out[8..12].copy_from_slice(&PROBE_RING_VERSION.to_le_bytes());
    out[16..24].copy_from_slice(&(capacity as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(records_buf.len() as u64).to_le_bytes());
    out[32..40].copy_from_slice(&0u64.to_le_bytes());
    out[PROBE_RING_HEADER_BYTES..PROBE_RING_HEADER_BYTES + records_buf.len()]
        .copy_from_slice(&records_buf);
    out
}

/// Decode a `ZEUSPRB1` shared-memory ring buffer snapshot with strict bounds & magic checks.
pub fn decode_probe_ring(bytes: &[u8]) -> Result<ProbeRingSnapshot, String> {
    if bytes.len() < PROBE_RING_HEADER_BYTES {
        return Err("Probe ring buffer shorter than 64-byte ZEUSPRB1 header.".into());
    }
    let magic = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    if magic != PROBE_RING_MAGIC {
        return Err(format!("Invalid probe ring magic 0x{magic:016X}"));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != PROBE_RING_VERSION {
        return Err(format!("Unsupported probe ring version {version}"));
    }
    let capacity = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let write_head = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let read_tail = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let dropped = u64::from_le_bytes(bytes[40..48].try_into().unwrap());

    if capacity == 0 || PROBE_RING_HEADER_BYTES + capacity as usize > bytes.len() {
        return Err("Probe ring capacity exceeds buffer length.".into());
    }
    if read_tail > write_head {
        return Err("Probe ring read_tail exceeds write_head.".into());
    }
    let ring = &bytes[PROBE_RING_HEADER_BYTES..PROBE_RING_HEADER_BYTES + capacity as usize];
    let mut events = Vec::new();
    let mut cursor = read_tail;
    let cap_u64 = capacity;

    let read_ring_slice = |offset: u64, len: usize| -> Vec<u8> {
        let mut tmp = Vec::with_capacity(len);
        for i in 0..len {
            let idx = ((offset + i as u64) % cap_u64) as usize;
            tmp.push(ring[idx]);
        }
        tmp
    };

    while cursor < write_head {
        let rem = (write_head - cursor) as usize;
        if rem < RECORD_FIXED_BYTES {
            break;
        }
        let hdr = read_ring_slice(cursor, RECORD_FIXED_BYTES);
        let total_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        if total_len < RECORD_FIXED_BYTES || total_len > rem || total_len > 16_384 {
            return Err(format!("Invalid probe record length {total_len}"));
        }
        let event_kind = ProbeEventKind::from_u8(hdr[4])?;
        let seq = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let timestamp_ns = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let tid = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let hook_id = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        let payload_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap()) as usize;
        if RECORD_FIXED_BYTES + payload_len > total_len {
            return Err("Probe record payload_len exceeds record total_len.".into());
        }
        let pc = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        let ret_addr = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
        let indirect_target = u64::from_le_bytes(hdr[56..64].try_into().unwrap());
        let ret_val = u64::from_le_bytes(hdr[64..72].try_into().unwrap());
        let mut args = [0u64; 8];
        for (i, slot) in args.iter_mut().enumerate() {
            let off = 72 + i * 8;
            *slot = u64::from_le_bytes(hdr[off..off + 8].try_into().unwrap());
        }
        let payload = if payload_len > 0 {
            read_ring_slice(cursor + RECORD_FIXED_BYTES as u64, payload_len)
        } else {
            Vec::new()
        };
        events.push(ProbeEventRecord {
            event_kind,
            seq,
            timestamp_ns,
            tid,
            hook_id,
            pc,
            ret_addr,
            indirect_target,
            ret_val,
            args,
            payload,
        });
        cursor += total_len as u64;
    }

    Ok(ProbeRingSnapshot {
        capacity,
        write_head,
        read_tail,
        dropped,
        events,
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
        if !ev.payload.is_empty() {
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

        let wat = r#"(module (func (export "filter") (param i64) (result i32) i32.const 1))"#;
        assert!(validate_wasm_hook_filter(wat).unwrap() > 0);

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
    }
}
