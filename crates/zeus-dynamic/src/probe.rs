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
    MemWrite = 7,
    BasicBlock = 8,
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
            7 => Ok(Self::MemWrite),
            8 => Ok(Self::BasicBlock),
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
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#if defined(__aarch64__)
#include <mach/arm/thread_status.h>
#include <pthread/introspection.h>
#endif
#elif defined(__linux__)
#include <elf.h>
#include <link.h>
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
    uint8_t mode_stalk;
    uint8_t tpl_kind; /* 0=plain, 1=objc_filter, 2=swift_trace, 3=cbuf */
    uint8_t buf_arg_idx;
    int8_t len_arg_idx;
    uint8_t capture_ret;
    uint8_t active;
    uint8_t orig_bytes[32];
    uint64_t hit_count;
    char filter_cls[64];
    char filter_sel[64];
} zeus_hook_t;

static uint8_t *g_ring_map = NULL;
static zeus_hook_t g_hooks[ZEUS_MAX_HOOKS];
static size_t g_num_hooks = 0;
static intptr_t g_image_slide = 0;
static uintptr_t g_static_base = 0;
static uintptr_t g_exec_text_start = 0;
static uintptr_t g_exec_text_end = 0;
#ifdef __APPLE__
static const struct mach_header *g_exec_mh = NULL;
#endif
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
#define ZEUS_INLINE_RET_DEPTH 64U
typedef struct {
    uint32_t hook_id;
    uint64_t orig_ret;
} zeus_inline_ret_frame_t;
static _Thread_local zeus_inline_ret_frame_t g_inline_ret_stack[ZEUS_INLINE_RET_DEPTH];
static _Thread_local uint32_t g_inline_ret_sp = 0;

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

static void zeus_write_event_ex(uint8_t kind, uint32_t hook_id, uintptr_t pc,
                                uintptr_t ret_addr, uintptr_t indirect_target,
                                uint64_t ret_val, const uint64_t args[8],
                                const char *payload, size_t payload_len) {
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
        uint64_t nind = zeus_norm_pc(indirect_target);

        memcpy(rec + 0, &t32, 4);
        rec[4] = kind;
        memcpy(rec + 8, &seq, 8);
        memcpy(rec + 16, &ts, 8);
        memcpy(rec + 24, &tid, 8);
        memcpy(rec + 32, &hook_id, 4);
        memcpy(rec + 36, &plen32, 4);
        memcpy(rec + 40, &npc, 8);
        memcpy(rec + 48, &nret, 8);
        memcpy(rec + 56, &nind, 8);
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
static void zeus_write_event(uint8_t kind, uint32_t hook_id, uintptr_t pc,
                             uintptr_t ret_addr, uint64_t ret_val,
                             const uint64_t args[8], const char *payload,
                             size_t payload_len) {
    zeus_write_event_ex(kind, hook_id, pc, ret_addr, 0, ret_val, args, payload, payload_len);
}

static size_t zeus_safe_cstr(uintptr_t ptr, char *out, size_t max_len) {
    if (ptr < 0x10000ULL || max_len == 0) return 0;
#ifdef __APPLE__
    char tmp[256];
    size_t cap = max_len < sizeof(tmp) ? max_len : sizeof(tmp);
    size_t pg = g_page_size ? g_page_size : 4096U;
    size_t n = 0;
    while (n < cap) {
        uintptr_t cur = ptr + n;
        size_t rem_page = pg - (size_t)(cur & (pg - 1U));
        size_t chunk = cap - n;
        if (chunk > rem_page) chunk = rem_page;
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cur, (mach_vm_size_t)chunk,
                                   (mach_vm_address_t)(tmp + n), &got) != KERN_SUCCESS ||
            got == 0) {
            return 0;
        }
        for (size_t j = 0; j < (size_t)got; j++) {
            uint8_t c = (uint8_t)tmp[n];
            if (c == 0) return n;
            if (c < 0x20 || c > 0x7E) return 0;
            out[n++] = (char)c;
        }
    }
    return n;
#else
    if (ptr > 0x00007FFFFFFFFFFFULL) return 0;
    const char *s = (const char *)ptr;
    size_t n = 0;
    while (n < max_len) {
        uint8_t c = (uint8_t)s[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return 0;
        out[n++] = (char)c;
    }
    return n;
#endif
}

static size_t zeus_safe_bytes(uintptr_t ptr, uint8_t *out, size_t max_len) {
    if (ptr < 0x10000ULL || max_len == 0) return 0;
    if (max_len > 256U) max_len = 256U;
#ifdef __APPLE__
    size_t pg = g_page_size ? g_page_size : 4096U;
    size_t n = 0;
    while (n < max_len) {
        uintptr_t cur = ptr + n;
        size_t rem_page = pg - (size_t)(cur & (pg - 1U));
        size_t chunk = max_len - n;
        if (chunk > rem_page) chunk = rem_page;
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cur, (mach_vm_size_t)chunk,
                                   (mach_vm_address_t)(out + n), &got) != KERN_SUCCESS ||
            got == 0) {
            return n;
        }
        n += (size_t)got;
    }
    return n;
#else
    if (ptr > 0x00007FFFFFFFFFFFULL) return 0;
    memcpy(out, (const void *)ptr, max_len);
    return max_len;
#endif
}

static uint64_t zeus_on_inline_return(uint32_t hook_id, uint64_t ret_val) {
    uint64_t orig_ret = 0;
    while (g_inline_ret_sp > 0U) {
        g_inline_ret_sp--;
        zeus_inline_ret_frame_t frame = g_inline_ret_stack[g_inline_ret_sp];
        if (frame.hook_id == hook_id) {
            orig_ret = frame.orig_ret;
            break;
        }
    }
    if (hook_id < g_num_hooks) {
        zeus_hook_t *h = &g_hooks[hook_id];
        uint64_t args[8] = {0};
        char pbuf[128];
        int n = snprintf(pbuf, sizeof(pbuf), "ret:%s=0x%llx", h->name, (unsigned long long)ret_val);
        size_t plen = (n > 0) ? (size_t)n : 0;
        zeus_write_event(2 /* FunctionExit */, hook_id, h->target_va, (uintptr_t)orig_ret, ret_val, args, pbuf, plen);
    }
    return orig_ret;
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
    if (h->tpl_kind == 1U) {
#ifdef __APPLE__
        typedef void *(*fn_obj_getClass)(void *);
        typedef const char *(*fn_cls_getName)(void *);
        typedef const char *(*fn_sel_getName)(void *);
        static fn_obj_getClass p_objCls = NULL;
        static fn_cls_getName p_clsName = NULL;
        static fn_sel_getName p_selName = NULL;
        static int objc_syms_init = 0;
        if (!objc_syms_init) {
            p_objCls = (fn_obj_getClass)dlsym(RTLD_DEFAULT, "object_getClass");
            p_clsName = (fn_cls_getName)dlsym(RTLD_DEFAULT, "class_getName");
            p_selName = (fn_sel_getName)dlsym(RTLD_DEFAULT, "sel_getName");
            objc_syms_init = 1;
        }
        const char *cname = (p_objCls && p_clsName && args[0] >= 0x10000ULL) ? p_clsName(p_objCls((void *)(uintptr_t)args[0])) : "?";
        const char *sname = (p_selName && args[1] >= 0x10000ULL) ? p_selName((void *)(uintptr_t)args[1]) : "?";
        int n = snprintf(pbuf, sizeof(pbuf), "objc:[%s %s]", cname ? cname : "?", sname ? sname : "?");
        if (n > 0) plen = (size_t)n;
#endif
    } else if (h->tpl_kind == 2U) {
        int n = snprintf(pbuf, sizeof(pbuf), "swift:%s", h->name);
        if (n > 0) plen = (size_t)n;
    } else if (h->tpl_kind == 3U) {
        uintptr_t bptr = (uintptr_t)args[h->buf_arg_idx & 7U];
        uint8_t bbuf[256];
        size_t blen = 0;
        if (h->len_arg_idx >= 0) {
            size_t req_len = (size_t)args[h->len_arg_idx & 7U];
            if (req_len > sizeof(bbuf)) req_len = sizeof(bbuf);
            if (req_len > 0) blen = zeus_safe_bytes(bptr, bbuf, req_len);
        } else {
            blen = zeus_safe_cstr(bptr, (char *)bbuf, sizeof(bbuf));
        }
        if (blen > 0) {
            zeus_write_event(6 /* DecryptedBuffer */, hook_id, h->target_va, ret_addr, (uint64_t)bptr, args, (const char *)bbuf, blen);
        }
        int n = snprintf(pbuf, sizeof(pbuf), "cbuf:%s len=%zu", h->name, blen);
        if (n > 0) plen = (size_t)n;
    } else if (h->deref_arg0_str && args[0] != 0) {
        plen = zeus_safe_cstr((uintptr_t)args[0], pbuf, sizeof(pbuf));
    }
    if (plen == 0) {
        int n = snprintf(pbuf, sizeof(pbuf), "hook:%s", h->name);
        if (n > 0) plen = (size_t)n;
    }
    zeus_write_event(1 /* FunctionEnter */, hook_id, h->target_va, ret_addr, 0, args, pbuf, plen);
    if (h->capture_ret && h->ret_stub_va != 0 && !h->mode_stealth && regs && g_inline_ret_sp < ZEUS_INLINE_RET_DEPTH) {
#ifdef __aarch64__
        g_inline_ret_stack[g_inline_ret_sp].hook_id = hook_id;
        g_inline_ret_stack[g_inline_ret_sp].orig_ret = regs[-1];
        g_inline_ret_sp++;
        regs[-1] = (uint64_t)h->ret_stub_va;
#elif defined(__x86_64__)
        g_inline_ret_stack[g_inline_ret_sp].hook_id = hook_id;
        g_inline_ret_stack[g_inline_ret_sp].orig_ret = regs[7];
        g_inline_ret_sp++;
        regs[7] = (uint64_t)h->ret_stub_va;
#endif
    }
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
#endif
#if defined(__aarch64__) || defined(__x86_64__)
#define ZEUS_STALK_MAX_BLOCKS 512U
typedef struct {
    uintptr_t orig_pc;
    uintptr_t jit_va;
    uint32_t record_stores;
} zeus_stalk_entry_t;
static zeus_stalk_entry_t g_stalk_cache[ZEUS_STALK_MAX_BLOCKS];
static size_t g_stalk_count = 0;
static uint8_t *g_stalk_pool = NULL;
static size_t g_stalk_used = 0;
static size_t g_stalk_cap = 0;
static pthread_mutex_t g_stalk_lock = PTHREAD_MUTEX_INITIALIZER;
#ifdef __x86_64__
static _Thread_local uintptr_t g_stalk_store_addr = 0;
static _Thread_local uint32_t g_stalk_store_width = 0;
static _Thread_local uint8_t g_stalk_store_old[16];
static _Thread_local uint8_t g_stalk_store_active = 0;
#endif

static uint8_t *zeus_stalk_alloc(size_t sz) {
    sz = (sz + 15U) & ~15U;
    if (!g_stalk_pool) {
        g_stalk_cap = 512U * 1024U;
        int flags = MAP_PRIVATE | MAP_ANON;
#if defined(MAP_JIT) && defined(__aarch64__)
        flags |= MAP_JIT;
#endif
        g_stalk_pool = (uint8_t *)mmap(NULL, g_stalk_cap, PROT_READ | PROT_WRITE | PROT_EXEC,
                                       flags, -1, 0);
        if (g_stalk_pool == MAP_FAILED) g_stalk_pool = NULL;
    }
    if (!g_stalk_pool || g_stalk_used + sz > g_stalk_cap) return NULL;
    uint8_t *p = g_stalk_pool + g_stalk_used;
    g_stalk_used += sz;
    return p;
}
static void zeus_stalk_read_bytes(uintptr_t pc, uint8_t *dst, size_t n) {
    for (size_t off = 0; off < n; off++) {
        uintptr_t cur = pc + off;
        int patched = 0;
        for (size_t i = 0; i < g_num_hooks; i++) {
            if (g_hooks[i].mode_stalk && cur >= g_hooks[i].target_va && cur < g_hooks[i].target_va + 32U) {
                dst[off] = g_hooks[i].orig_bytes[cur - g_hooks[i].target_va];
                patched = 1;
                break;
            }
        }
        if (!patched) dst[off] = *(const uint8_t *)cur;
    }
}
#ifdef __aarch64__
static uint32_t zeus_stalk_read_insn(uintptr_t pc) {
    uint32_t w = 0;
    zeus_stalk_read_bytes(pc, (uint8_t *)&w, 4);
    return w;
}
#endif
static void zeus_stalk_on_bb(uintptr_t orig_pc) {
    uint64_t args[8] = {0};
    zeus_write_event_ex(8 /* BasicBlock */, 0, orig_pc, 0, 0, 0, args, NULL, 0);
}
#ifdef __aarch64__
static void zeus_stalk_on_store(uintptr_t orig_pc, uintptr_t addr, uint64_t new_val, uint32_t width) {
    if (addr < 0x10000ULL || width == 0 || width > 8) return;
    uint8_t buf[16];
    memcpy(buf, (const void *)addr, width);
    memcpy(buf + width, &new_val, width);
    uint64_t args[8] = {(uint64_t)addr, (uint64_t)width, new_val, 0, 0, 0, 0, 0};
    zeus_write_event_ex(7 /* MemWrite */, 0, orig_pc, 0, 0, 0, args, (const char *)buf, (size_t)width * 2U);
}
#endif
#ifdef __x86_64__
static void zeus_stalk_pre_store(uintptr_t addr, uint32_t width) {
    if (addr < 0x10000ULL || width == 0 || width > 16U) {
        g_stalk_store_active = 0;
        return;
    }
    g_stalk_store_addr = addr;
    g_stalk_store_width = width;
    memcpy(g_stalk_store_old, (const void *)addr, width);
    g_stalk_store_active = 1;
}
static void zeus_stalk_post_store(uintptr_t orig_pc) {
    if (!g_stalk_store_active || g_stalk_store_width == 0 || g_stalk_store_width > 16U) return;
    uint32_t w = g_stalk_store_width;
    uintptr_t addr = g_stalk_store_addr;
    uint8_t buf[32];
    memcpy(buf, g_stalk_store_old, w);
    memcpy(buf + w, (const void *)addr, w);
    uint64_t new_val = 0;
    memcpy(&new_val, buf + w, w < 8U ? w : 8U);
    uint64_t args[8] = {(uint64_t)addr, (uint64_t)w, new_val, 0, 0, 0, 0, 0};
    zeus_write_event_ex(7 /* MemWrite */, 0, orig_pc, 0, 0, 0, args, (const char *)buf, (size_t)w * 2U);
    g_stalk_store_active = 0;
}
#endif
static uintptr_t zeus_stalk_lookup(uintptr_t orig_pc, uint32_t record_stores);
static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores);
static uintptr_t zeus_stalk_on_indirect(uintptr_t call_site, uintptr_t target, uint32_t record_stores) {
    uint64_t args[8] = {(uint64_t)target, 0, 0, 0, 0, 0, 0, 0};
    zeus_write_event_ex(3 /* IndirectCall */, 0, call_site, 0, target, 0, args, "stalk_ind", 9);
    return zeus_stalk_lookup(target, record_stores);
}
#endif
#ifdef __aarch64__
static void zeus_stalk_emit_save(uint8_t **p) {
    emit_u32(p, 0xD102C3FFU); /* sub sp, sp, #176 */
    emit_u32(p, 0xA90007E0U); /* stp x0, x1, [sp, #0] */
    emit_u32(p, 0xA9010FE2U); /* stp x2, x3, [sp, #16] */
    emit_u32(p, 0xA90217E4U); /* stp x4, x5, [sp, #32] */
    emit_u32(p, 0xA9031FE6U); /* stp x6, x7, [sp, #48] */
    emit_u32(p, 0xA90427E8U); /* stp x8, x9, [sp, #64] */
    emit_u32(p, 0xA9052FEAU); /* stp x10, x11, [sp, #80] */
    emit_u32(p, 0xA90637ECU); /* stp x12, x13, [sp, #96] */
    emit_u32(p, 0xA9073FEEU); /* stp x14, x15, [sp, #112] */
    emit_u32(p, 0xA90847F0U); /* stp x16, x17, [sp, #128] */
    emit_u32(p, 0xA90977F2U); /* stp x18, x29, [sp, #144] */
    emit_u32(p, 0xF90053FEU); /* str x30, [sp, #160] */
    emit_u32(p, 0xD53B4211U); /* mrs x17, nzcv */
    emit_u32(p, 0xF90057F1U); /* str x17, [sp, #168] */
}
static void zeus_stalk_emit_restore(uint8_t **p, int ret_to_x16) {
    if (ret_to_x16) {
        emit_u32(p, 0xF90043E0U); /* str x0, [sp, #128] */
    }
    emit_u32(p, 0xF94057F1U); /* ldr x17, [sp, #168] */
    emit_u32(p, 0xD51B4211U); /* msr nzcv, x17 */
    emit_u32(p, 0xA94007E0U); /* ldp x0, x1, [sp, #0] */
    emit_u32(p, 0xA9410FE2U); /* ldp x2, x3, [sp, #16] */
    emit_u32(p, 0xA94217E4U); /* ldp x4, x5, [sp, #32] */
    emit_u32(p, 0xA9431FE6U); /* ldp x6, x7, [sp, #48] */
    emit_u32(p, 0xA94427E8U); /* ldp x8, x9, [sp, #64] */
    emit_u32(p, 0xA9452FEAU); /* ldp x10, x11, [sp, #80] */
    emit_u32(p, 0xA94637ECU); /* ldp x12, x13, [sp, #96] */
    emit_u32(p, 0xA9473FEEU); /* ldp x14, x15, [sp, #112] */
    emit_u32(p, 0xA94847F0U); /* ldp x16, x17, [sp, #128] */
    emit_u32(p, 0xA94977F2U); /* ldp x18, x29, [sp, #144] */
    emit_u32(p, 0xF94053FEU); /* ldr x30, [sp, #160] */
    emit_u32(p, 0x9102C3FFU); /* add sp, sp, #176 */
}
static void zeus_stalk_emit_load_reg(uint8_t **p, uint8_t dst, uint8_t src) {
    if (src <= 18U) {
        uint32_t imm = (uint32_t)src; /* [sp, #(src*8)] */
        emit_u32(p, 0xF94003E0U | (imm << 10) | dst);
    } else if (src <= 28U) {
        emit_u32(p, 0xAA0003E0U | ((uint32_t)src << 16) | dst); /* mov dst, src */
    } else if (src == 29U) {
        emit_u32(p, 0xF94003E0U | (19U << 10) | dst); /* [sp, #152] */
    } else if (src == 30U) {
        emit_u32(p, 0xF94003E0U | (20U << 10) | dst); /* [sp, #160] */
    } else {
        emit_u32(p, 0xD2800000U | dst); /* mov dst, #0 (xzr) */
    }
}
static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores) {
    uint8_t *blk = zeus_stalk_alloc(4096);
    if (!blk) return start_pc;
    zeus_jit_write(1);
    uint8_t *p = blk;

    /* Emit BasicBlock log at block entry */
    zeus_stalk_emit_save(&p);
    emit_mov64_a64(&p, 0, (uint64_t)start_pc);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_bb);
    emit_u32(&p, 0xD63F0200U); /* blr x16 */
    zeus_stalk_emit_restore(&p, 0);

    uintptr_t cur = start_pc;
    for (size_t step = 0; step < 64 && (size_t)(p - blk) < 3500U; step++, cur += 4U) {
        uint32_t insn = zeus_stalk_read_insn(cur);

        /* Record non-stack stores (imm, unscaled, pre/post-index, register-offset) when record_stores != 0 */
        if (record_stores && ((insn & 0x3FC00000U) == 0x39000000U || (insn & 0x3FC00400U) == 0x38000000U ||
                              (insn & 0x3FE00C00U) == 0x38000400U || (insn & 0x3FE00C00U) == 0x38200800U)) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            uint8_t rn = (uint8_t)((insn >> 5) & 0x1FU);
            if (rn != 31U) {
                uint32_t scale = insn >> 30;
                uint32_t width = 1U << scale;
                zeus_stalk_emit_save(&p);
                zeus_stalk_emit_load_reg(&p, 1, rn);
                if ((insn & 0x3FC00000U) == 0x39000000U) {
                    int64_t disp = (int64_t)(((insn >> 10) & 0xFFFU) << scale);
                    emit_mov64_a64(&p, 17, (uint64_t)disp);
                    emit_u32(&p, 0x8B110021U); /* add x1, x1, x17 */
                } else if ((insn & 0x3FE00C00U) == 0x38200800U) {
                    uint8_t rm = (uint8_t)((insn >> 16) & 0x1FU);
                    uint32_t opt = (insn >> 13) & 0x7U;
                    uint32_t sh = ((insn >> 12) & 1U) ? scale : 0U;
                    zeus_stalk_emit_load_reg(&p, 17, rm);
                    if (opt == 2U) emit_u32(&p, 0x2A1103F1U); /* uxtw x17, w17 */
                    else if (opt == 6U) emit_u32(&p, 0x93407E31U); /* sxtw x17, w17 */
                    emit_u32(&p, 0x8B110021U | (sh << 10)); /* add x1, x1, x17, lsl #sh */
                } else if ((insn & 0x3FE00C00U) == 0x38000000U || (insn & 0x3FE00C00U) == 0x38000C00U) {
                    int64_t disp = s_ext((insn >> 12) & 0x1FFU, 9);
                    emit_mov64_a64(&p, 17, (uint64_t)disp);
                    emit_u32(&p, 0x8B110021U);
                }
                zeus_stalk_emit_load_reg(&p, 2, rt);
                emit_mov64_a64(&p, 0, (uint64_t)cur);
                emit_mov64_a64(&p, 3, (uint64_t)width);
                emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_store);
                emit_u32(&p, 0xD63F0200U);
                zeus_stalk_emit_restore(&p, 0);
            }
        }

        if ((insn & 0x9F000000U) == 0x10000000U) { /* ADR */
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21);
            emit_mov64_a64(&p, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)cur + imm));
        } else if ((insn & 0x9F000000U) == 0x90000000U) { /* ADRP */
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21) << 12;
            emit_mov64_a64(&p, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)(cur & ~0xFFFULL) + imm));
        } else if ((insn & 0xFF000000U) == 0x58000000U || (insn & 0xFF000000U) == 0x18000000U) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            int is64 = (insn & 0xFF000000U) == 0x58000000U;
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            emit_mov64_a64(&p, rt, (uint64_t)((int64_t)cur + imm));
            emit_u32(&p, (is64 ? 0xF9400000U : 0xB9400000U) | ((uint32_t)rt << 5) | rt);
        } else if ((insn & 0x7C000000U) == 0x14000000U) { /* B / BL imm26 */
            int link = (insn & 0x80000000U) != 0;
            int64_t imm = s_ext(insn & 0x03FFFFFFU, 26) << 2;
            uint64_t dest = (uint64_t)((int64_t)cur + imm);
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, dest);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            if (link) {
                emit_u32(&p, 0xD63F0200U); /* blr x16 */
            } else {
                emit_u32(&p, 0xD61F0200U); /* br x16 */
                break;
            }
        } else if ((insn & 0xFF000010U) == 0x54000000U || (insn & 0x7E000000U) == 0x34000000U ||
                   (insn & 0x7E000000U) == 0x36000000U) { /* B.cond / CBZ / CBNZ / TBZ / TBNZ */
            int is_tbz = (insn & 0x7E000000U) == 0x36000000U;
            int64_t imm = is_tbz ? (s_ext((insn >> 5) & 0x3FFFU, 14) << 2)
                                 : (s_ext((insn >> 5) & 0x7FFFFU, 19) << 2);
            uint64_t taken_pc = (uint64_t)((int64_t)cur + imm);
            uint64_t fall_pc = (uint64_t)(cur + 4U);
            uint32_t inv_op = ((insn & 0xFF000010U) == 0x54000000U)
                ? (insn ^ 0x1U)
                : (insn ^ 0x01000000U);
            uint8_t *patch_at = p;
            emit_u32(&p, 0); /* patched below once taken trampoline size is known */
            /* Taken branch path */
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, taken_pc);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            emit_u32(&p, 0xD61F0200U); /* br x16 */
            uint32_t words = (uint32_t)((p - patch_at) / 4);
            uint32_t patched = is_tbz
                ? ((inv_op & 0xFFF8001FU) | ((words & 0x3FFFU) << 5))
                : ((inv_op & 0xFF00001FU) | ((words & 0x7FFFFU) << 5));
            memcpy(patch_at, &patched, 4);
            /* Fallthrough path */
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, fall_pc);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            emit_u32(&p, 0xD61F0200U); /* br x16 */
            break;
        } else if ((insn & 0xFFFFFC1FU) == 0xD63F0000U || (insn & 0xFFFFFC1FU) == 0xD61F0000U) { /* BLR / BR Xn */
            int is_blr = (insn & 0xFFFFFC1FU) == 0xD63F0000U;
            uint8_t rn = (uint8_t)((insn >> 5) & 0x1FU);
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, (uint64_t)cur);
            zeus_stalk_emit_load_reg(&p, 1, rn);
            emit_mov64_a64(&p, 2, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_indirect);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            if (is_blr) {
                emit_u32(&p, 0xD63F0200U); /* blr x16 */
            } else {
                emit_u32(&p, 0xD61F0200U); /* br x16 */
                break;
            }
        } else if (insn == 0xD65F03C0U) { /* RET */
            emit_u32(&p, insn);
            break;
        } else {
            emit_u32(&p, insn);
        }
    }
    zeus_jit_write(0);
    zeus_flush_icache(blk, (size_t)(p - blk));
    return (uintptr_t)blk;
}
static int install_stalk_hook(zeus_hook_t *h) {
    memcpy(h->orig_bytes, (const void *)h->target_va, 32);
    uint8_t *entry = zeus_jit_alloc(h->target_va, 256);
    if (!entry) return -1;
    uint8_t patch[16];
    int64_t d = (int64_t)(uintptr_t)entry - (int64_t)h->target_va;
    size_t stolen = (d >= -0x08000000LL && d <= 0x07FFFFFCLL) ? 4 : 16;

    zeus_jit_write(1);
    uint8_t *p = entry;
    uint32_t rec_stores = (h->mode_stalk == 2U) ? 1U : 0U;
    zeus_stalk_emit_save(&p);
    emit_mov64_a64(&p, 0, (uint64_t)h->target_va);
    emit_mov64_a64(&p, 1, (uint64_t)rec_stores);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
    emit_u32(&p, 0xD63F0200U);
    zeus_stalk_emit_restore(&p, 1);
    emit_u32(&p, 0xD61F0200U); /* br x16 */
    zeus_jit_write(0);
    zeus_flush_icache(entry, (size_t)(p - entry));

    if (stolen == 4) {
        uint32_t b_enc = 0x14000000U | (((uint32_t)(d >> 2)) & 0x03FFFFFFU);
        memcpy(patch, &b_enc, 4);
    } else {
        uint8_t *pp = patch;
        emit_abs_br_a64(&pp, 16, (uint64_t)(uintptr_t)entry);
    }
    h->bridge_va = (uintptr_t)entry;
    return zeus_patch_code(h->target_va, patch, stolen);
}
#elif defined(__x86_64__)
static void emit_u8_x64(uint8_t **p, uint8_t b) {
    **p = b;
    (*p)++;
}
static void emit_u32_x64(uint8_t **p, uint32_t v) {
    memcpy(*p, &v, 4);
    *p += 4;
}
static void emit_u64_x64(uint8_t **p, uint64_t v) {
    memcpy(*p, &v, 8);
    *p += 8;
}
static void emit_movabs_x64(uint8_t **p, uint8_t reg, uint64_t val) {
    emit_u8_x64(p, (reg >= 8U) ? 0x49U : 0x48U);
    emit_u8_x64(p, (uint8_t)(0xB8U + (reg & 7U)));
    emit_u64_x64(p, val);
}
static void emit_x64_save_regs(uint8_t **p) {
    /* lea rsp, [rsp - 136] (preserves rflags + 128B red zone + 8B slot) */
    uint8_t lea_dn[] = {0x48, 0x8D, 0xA4, 0x24, 0x78, 0xFF, 0xFF, 0xFF};
    memcpy(*p, lea_dn, sizeof(lea_dn)); *p += sizeof(lea_dn);
    emit_u8_x64(p, 0x9C); /* pushfq */
    uint8_t pushes[] = {
        0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,
        0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
    };
    memcpy(*p, pushes, sizeof(pushes)); *p += sizeof(pushes);
}
static void emit_x64_align_call(uint8_t **p, uint64_t fn_addr) {
    /* mov r11, rsp; and rsp, -16; sub rsp, 8; push r11; sub rsp, 128; save xmm0..7; call r11; restore xmm0..7; add rsp, 128; pop rsp */
    uint8_t pre[] = {
        0x49, 0x89, 0xE3, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x08, 0x41, 0x53,
        0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00
    };
    memcpy(*p, pre, sizeof(pre)); *p += sizeof(pre);
    for (uint8_t r = 0; r < 8U; r++) {
        emit_u8_x64(p, 0xF3U); emit_u8_x64(p, 0x0FU); emit_u8_x64(p, 0x7FU);
        emit_u8_x64(p, (uint8_t)(0x44U | (r << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u8_x64(p, (uint8_t)(r * 16U));
    }
    emit_movabs_x64(p, 11, fn_addr);
    emit_u8_x64(p, 0x41); emit_u8_x64(p, 0xFF); emit_u8_x64(p, 0xD3); /* call r11 */
    for (uint8_t r = 0; r < 8U; r++) {
        emit_u8_x64(p, 0xF3U); emit_u8_x64(p, 0x0FU); emit_u8_x64(p, 0x6FU);
        emit_u8_x64(p, (uint8_t)(0x44U | (r << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u8_x64(p, (uint8_t)(r * 16U));
    }
    uint8_t post[] = {0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00, 0x5C};
    memcpy(*p, post, sizeof(post)); *p += sizeof(post);
}
static void emit_x64_restore_regs(uint8_t **p, int ret_to_slot) {
    if (ret_to_slot) {
        /* mov [rsp + 128], rax */
        uint8_t st[] = {0x48, 0x89, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00};
        memcpy(*p, st, sizeof(st)); *p += sizeof(st);
    }
    uint8_t pops[] = {
        0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C,
        0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58,
        0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58
    };
    memcpy(*p, pops, sizeof(pops)); *p += sizeof(pops);
    emit_u8_x64(p, 0x9D); /* popfq */
    /* lea rsp, [rsp + 136] */
    uint8_t lea_up[] = {0x48, 0x8D, 0xA4, 0x24, 0x88, 0x00, 0x00, 0x00};
    memcpy(*p, lea_up, sizeof(lea_up)); *p += sizeof(lea_up);
}
static void emit_x64_slot_jmp(uint8_t **p, int is_call) {
    /* jmp/call qword ptr [rsp - 136] */
    uint8_t code[] = {0xFF, is_call ? (uint8_t)0x94 : (uint8_t)0xA4, 0x24, 0x78, 0xFF, 0xFF, 0xFF};
    memcpy(*p, code, sizeof(code)); *p += sizeof(code);
}
static void emit_x64_load_saved_reg(uint8_t **p, uint8_t dst_reg, uint8_t src_reg) {
    static const int8_t slot_off[16] = {
        112, 104, 96, 88, -1, 80, 72, 64,
        56, 48, 40, 32, 24, 16, 8, 0
    };
    if (src_reg == 4U) {
        /* lea dst, [rsp + 264] */
        emit_u8_x64(p, (dst_reg >= 8U) ? 0x4CU : 0x48U);
        emit_u8_x64(p, 0x8DU);
        emit_u8_x64(p, (uint8_t)(0x84U | ((dst_reg & 7U) << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u32_x64(p, 264U);
        return;
    }
    uint8_t off = (uint8_t)slot_off[src_reg & 15U];
    emit_u8_x64(p, (dst_reg >= 8U) ? 0x4CU : 0x48U);
    emit_u8_x64(p, 0x8BU);
    emit_u8_x64(p, (uint8_t)(0x44U | ((dst_reg & 7U) << 3)));
    emit_u8_x64(p, 0x24U);
    emit_u8_x64(p, off);
}

enum {
    X64_FLOW_NORMAL = 0,
    X64_FLOW_JMP = 1,
    X64_FLOW_CALL = 2,
    X64_FLOW_JCC = 3,
    X64_FLOW_IND_JMP = 4,
    X64_FLOW_IND_CALL = 5,
    X64_FLOW_RET = 6
};

typedef struct {
    size_t len;
    size_t rex_off;
    size_t modrm_off;
    size_t modrm_end;
    size_t disp_off;
    uint8_t rex;
    uint8_t modrm;
    uint8_t has_rex;
    uint8_t has_modrm;
    uint8_t is_rip_rel;
    uint8_t is_mem_store;
    uint8_t is_stos;
    uint8_t is_stack_mem;
    uint8_t store_width;
    uint8_t flow;
    uint8_t jcc_cc;
    int64_t rel_disp;
    uint64_t rip_target;
} zeus_x64_insn_t;

static int zeus_x64_decode(const uint8_t *p, uintptr_t pc, zeus_x64_insn_t *out) {
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    int has_66 = 0, has_f2 = 0, has_f3 = 0;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) {
        out->len = 4;
        return 1;
    }
    while (i < 6 && (p[i] == 0x66 || p[i] == 0x67 || p[i] == 0xF0 || p[i] == 0xF2 ||
                     p[i] == 0xF3 || p[i] == 0x2E || p[i] == 0x36 || p[i] == 0x3E ||
                     p[i] == 0x26 || p[i] == 0x64 || p[i] == 0x65)) {
        if (p[i] == 0x66) has_66 = 1;
        else if (p[i] == 0xF2) has_f2 = 1;
        else if (p[i] == 0xF3) has_f3 = 1;
        i++;
    }
    if ((p[i] & 0xF0U) == 0x40U) {
        out->has_rex = 1;
        out->rex_off = i;
        out->rex = p[i++];
    }
    uint8_t rexw = (out->rex & 8U) != 0;
    uint8_t op = p[i++];
    int need_modrm = 0;
    size_t imm_bytes = 0;
    uint8_t op2 = 0;
    int is_0f = 0;

    if (op == 0x0F) {
        is_0f = 1;
        op2 = p[i++];
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            int32_t d = 0;
            memcpy(&d, p + i, 4);
            out->flow = X64_FLOW_JCC;
            out->jcc_cc = (uint8_t)(op2 & 0x0FU);
            out->rel_disp = (int64_t)d;
            out->len = i + 4;
            return 1;
        }
        if (op2 == 0x05U || op2 == 0x31U || op2 == 0x0BU || op2 == 0xA2U || op2 == 0xAEU) {
            if (op2 == 0xAEU) need_modrm = 1;
            else { out->len = i; return 1; }
        } else if (op2 == 0x38U || op2 == 0x3AU) {
            (void)p[i++]; /* 3-byte opcode op3 */
            need_modrm = 1;
            if (op2 == 0x3AU) imm_bytes = 1;
        } else {
            need_modrm = 1;
            if (op2 == 0xBAU || op2 == 0x70U || op2 == 0x71U || op2 == 0x72U || op2 == 0x73U ||
                op2 == 0xA4U || op2 == 0xACU || op2 == 0xC2U || (op2 >= 0xC4U && op2 <= 0xC6U)) {
                imm_bytes = 1;
            }
        }
    } else if ((op >= 0x50U && op <= 0x5FU) || op == 0x90U || op == 0x98U || op == 0x99U ||
               op == 0xC9U || op == 0xCCU || op == 0xF4U || (op >= 0xA4U && op <= 0xA7U) ||
               (op >= 0xACU && op <= 0xAFU)) {
        out->len = i;
        return 1;
    } else if (op == 0xAAU || op == 0xABU) {
        out->is_mem_store = 1;
        out->is_stos = 1;
        out->store_width = (op == 0xAAU) ? 1U : (rexw ? 8U : (has_66 ? 2U : 4U));
        out->len = i;
        return 1;
    } else if (op == 0xC3U || op == 0xC2U) {
        out->flow = X64_FLOW_RET;
        out->len = i + (op == 0xC2U ? 2U : 0U);
        return 1;
    } else if (op == 0xE8U || op == 0xE9U) {
        int32_t d = 0;
        memcpy(&d, p + i, 4);
        out->flow = (op == 0xE8U) ? X64_FLOW_CALL : X64_FLOW_JMP;
        out->rel_disp = (int64_t)d;
        out->len = i + 4;
        return 1;
    } else if (op == 0xEBU) {
        int8_t d = (int8_t)p[i];
        out->flow = X64_FLOW_JMP;
        out->rel_disp = (int64_t)d;
        out->len = i + 1;
        return 1;
    } else if (op >= 0x70U && op <= 0x7FU) {
        int8_t d = (int8_t)p[i];
        out->flow = X64_FLOW_JCC;
        out->jcc_cc = (uint8_t)(op & 0x0FU);
        out->rel_disp = (int64_t)d;
        out->len = i + 1;
        return 1;
    } else if (op == 0x68U || op == 0xA9U) {
        out->len = i + (has_66 ? 2U : 4U);
        return 1;
    } else if (op == 0x6AU || op == 0xA8U) {
        out->len = i + 1U;
        return 1;
    } else if (op >= 0xB0U && op <= 0xB7U) {
        out->len = i + 1U;
        return 1;
    } else if (op >= 0xB8U && op <= 0xBFU) {
        out->len = i + (rexw ? 8U : (has_66 ? 2U : 4U));
        return 1;
    } else if (op < 0x40U) {
        uint8_t sub = op & 7U;
        if (sub < 4U) need_modrm = 1;
        else if (sub == 4U) { out->len = i + 1U; return 1; }
        else if (sub == 5U) { out->len = i + (has_66 ? 2U : 4U); return 1; }
        else return 0;
    } else if (op == 0x63U || (op >= 0x84U && op <= 0x8FU) || op == 0xD0U || op == 0xD1U ||
               op == 0xD2U || op == 0xD3U || op == 0xFEU || op == 0xFFU) {
        need_modrm = 1;
    } else if (op == 0x80U || op == 0x82U || op == 0x83U || op == 0xC0U || op == 0xC1U ||
               op == 0xC6U || op == 0x6BU) {
        need_modrm = 1;
        imm_bytes = 1;
    } else if (op == 0x81U || op == 0xC7U || op == 0x69U) {
        need_modrm = 1;
        imm_bytes = has_66 ? 2U : 4U;
    } else if (op == 0xF6U || op == 0xF7U) {
        need_modrm = 1;
    } else {
        return 0;
    }

    if (need_modrm) {
        out->has_modrm = 1;
        out->modrm_off = i;
        uint8_t m = p[i++];
        out->modrm = m;
        uint8_t mod = m >> 6, reg = (m >> 3) & 7U, rm = m & 7U;
        if (op == 0xF6U && (reg == 0U || reg == 1U)) imm_bytes = 1;
        else if (op == 0xF7U && (reg == 0U || reg == 1U)) imm_bytes = has_66 ? 2U : 4U;

        if (mod != 3U && rm == 4U) {
            uint8_t sib = p[i++];
            uint8_t base_reg = (uint8_t)((sib & 7U) | ((out->rex & 1U) << 3));
            if (mod == 0U && (sib & 7U) == 5U) {
                out->disp_off = i;
                i += 4;
            } else if (base_reg == 4U || base_reg == 5U) {
                out->is_stack_mem = 1;
            }
        } else if (mod == 0U && rm == 5U) {
            out->disp_off = i;
            out->is_rip_rel = 1;
            i += 4;
        } else if (mod != 3U) {
            uint8_t base_reg = (uint8_t)(rm | ((out->rex & 1U) << 3));
            if (base_reg == 4U || base_reg == 5U) out->is_stack_mem = 1;
        }
        if (mod == 1U) {
            if (!out->disp_off) out->disp_off = i;
            i += 1;
        } else if (mod == 2U) {
            if (!out->disp_off) out->disp_off = i;
            i += 4;
        }
        out->modrm_end = i;

        if (!is_0f && op == 0xFFU) {
            if (reg == 2U) out->flow = X64_FLOW_IND_CALL;
            else if (reg == 4U) out->flow = X64_FLOW_IND_JMP;
        }
        if (mod != 3U) {
            if (!is_0f) {
                if (op == 0x88U || op == 0xC6U || op == 0xFEU ||
                    (op < 0x38U && (op & 7U) == 0U) ||
                    ((op == 0x80U || op == 0x82U || op == 0xC0U || op == 0xD0U || op == 0xD2U) && reg < 7U)) {
                    out->is_mem_store = 1;
                    out->store_width = 1U;
                } else if (op == 0x89U || op == 0xC7U ||
                           (op < 0x38U && (op & 7U) == 1U) ||
                           ((op == 0x81U || op == 0x83U || op == 0xC1U || op == 0xD1U || op == 0xD3U) && reg < 7U) ||
                           (op == 0xFFU && reg <= 1U) ||
                           ((op == 0xF6U || op == 0xF7U) && (reg == 2U || reg == 3U))) {
                    out->is_mem_store = 1;
                    out->store_width = (op == 0xF6U) ? 1U : (rexw ? 8U : (has_66 ? 2U : 4U));
                }
            } else if (op2 == 0x11U || op2 == 0x29U || op2 == 0x7FU || op2 == 0xE7U) {
                out->is_mem_store = 1;
                out->store_width = (has_f2 || has_f3 || has_66) ? 16U : 16U;
            } else if (op2 == 0x7EU) {
                out->is_mem_store = 1;
                out->store_width = rexw ? 8U : 4U;
            } else if (op2 == 0xB0U || op2 == 0xC0U) {
                out->is_mem_store = 1;
                out->store_width = 1U;
            } else if (op2 == 0xB1U || op2 == 0xC1U) {
                out->is_mem_store = 1;
                out->store_width = rexw ? 8U : (has_66 ? 2U : 4U);
            }
        }
    }
    i += imm_bytes;
    out->len = i;
    if (out->is_rip_rel) {
        int32_t d = 0;
        memcpy(&d, p + out->disp_off, 4);
        out->rip_target = (uint64_t)((int64_t)(pc + out->len) + (int64_t)d);
    }
    return 1;
}

static void emit_x64_rip_relocated(uint8_t **p, const uint8_t *raw, const zeus_x64_insn_t *ins) {
    int64_t new_disp = (int64_t)ins->rip_target - (int64_t)((uintptr_t)(*p) + ins->len);
    if (new_disp >= INT32_MIN && new_disp <= INT32_MAX) {
        memcpy(*p, raw, ins->len);
        int32_t d32 = (int32_t)new_disp;
        memcpy((*p) + ins->disp_off, &d32, 4);
        *p += ins->len;
        return;
    }
    /* Far RIP-relative relocation via r11 (or r10 if reg==r11), saving scratch below red zone at [rsp-136] */
    uint8_t reg_field = (uint8_t)(((ins->modrm >> 3) & 7U) | ((ins->rex & 4U) ? 8U : 0U));
    uint8_t sc = (reg_field == 11U) ? 10U : 11U;
    /* mov [rsp - 136], sc */
    emit_u8_x64(p, 0x4CU); emit_u8_x64(p, 0x89U);
    emit_u8_x64(p, (uint8_t)(0x84U | ((sc & 7U) << 3)));
    emit_u8_x64(p, 0x24U); emit_u32_x64(p, 0xFFFFFF78U);
    emit_movabs_x64(p, sc, ins->rip_target);
    /* Rewrite ModRM [rip+disp32] -> [sc] (mod=0, rm=sc&7, REX.B=1) */
    if (ins->has_rex) {
        memcpy(*p, raw, ins->modrm_off);
        (*p)[ins->rex_off] |= 0x01U;
        *p += ins->modrm_off;
    } else {
        size_t pre_len = ins->modrm_off > 0 ? ins->modrm_off - 1U : 0;
        /* Insert REX.B=0x41 right before opcode (Wait: handle 0F two-byte opcode!) */
        size_t op_off = (ins->modrm_off >= 2 && raw[ins->modrm_off - 2] == 0x0F)
            ? ins->modrm_off - 2U : ins->modrm_off - 1U;
        if (op_off > 0) { memcpy(*p, raw, op_off); *p += op_off; }
        emit_u8_x64(p, 0x41U);
        size_t op_bytes = ins->modrm_off - op_off;
        memcpy(*p, raw + op_off, op_bytes); *p += op_bytes;
        (void)pre_len;
    }
    emit_u8_x64(p, (uint8_t)((ins->modrm & ~0xC7U) | (sc & 7U)));
    size_t tail = ins->len - (ins->disp_off + 4U);
    if (tail > 0) { memcpy(*p, raw + ins->disp_off + 4U, tail); *p += tail; }
    /* mov sc, [rsp - 136] */
    emit_u8_x64(p, 0x4CU); emit_u8_x64(p, 0x8BU);
    emit_u8_x64(p, (uint8_t)(0x84U | ((sc & 7U) << 3)));
    emit_u8_x64(p, 0x24U); emit_u32_x64(p, 0xFFFFFF78U);
}

static void emit_x64_lea_ea_to_rdi(uint8_t **p, const uint8_t *raw, const zeus_x64_insn_t *ins) {
    if (ins->is_stos) {
        /* rdi already holds destination; mov rdi, rdi is a no-op */
        return;
    }
    if (ins->is_rip_rel) {
        emit_movabs_x64(p, 7 /* rdi */, ins->rip_target);
        return;
    }
    uint8_t lea_rex = (uint8_t)(0x48U | (ins->rex & 0x03U));
    emit_u8_x64(p, lea_rex);
    emit_u8_x64(p, 0x8DU);
    emit_u8_x64(p, (uint8_t)((ins->modrm & 0xC7U) | (7U << 3)));
    size_t extra = ins->modrm_end - (ins->modrm_off + 1U);
    if (extra > 0) {
        memcpy(*p, raw + ins->modrm_off + 1U, extra);
        *p += extra;
    }
}

static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores) {
    uint8_t *blk = zeus_stalk_alloc(8192);
    if (!blk) return start_pc;
    uint8_t *p = blk;

    /* Emit BasicBlock log at block entry */
    emit_x64_save_regs(&p);
    emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)start_pc);
    emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_on_bb);
    emit_x64_restore_regs(&p, 0);

    uintptr_t cur = start_pc;
    uint8_t raw[32];
    for (size_t step = 0; step < 64 && (size_t)(p - blk) < 7000U; step++) {
        zeus_stalk_read_bytes(cur, raw, 16);
        zeus_x64_insn_t ins;
        if (!zeus_x64_decode(raw, cur, &ins) || ins.len == 0 || ins.len > 15U) {
            emit_movabs_x64(&p, 11, (uint64_t)cur);
            emit_u8_x64(&p, 0x41); emit_u8_x64(&p, 0xFF); emit_u8_x64(&p, 0xE3); /* jmp r11 */
            break;
        }

        if (record_stores && ins.is_mem_store && !ins.is_stack_mem && ins.store_width > 0) {
            emit_x64_save_regs(&p);
            emit_x64_lea_ea_to_rdi(&p, raw, &ins);
            emit_movabs_x64(&p, 6 /* rsi */, (uint64_t)ins.store_width);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_pre_store);
            emit_x64_restore_regs(&p, 0);
        }

        if (ins.flow == X64_FLOW_JMP) {
            uint64_t dest = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, dest);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            break;
        } else if (ins.flow == X64_FLOW_CALL) {
            uint64_t dest = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, dest);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 1);
        } else if (ins.flow == X64_FLOW_JCC) {
            uint64_t taken_pc = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            uint64_t fall_pc = (uint64_t)(cur + ins.len);
            emit_u8_x64(&p, 0x0FU);
            emit_u8_x64(&p, (uint8_t)(0x80U | (ins.jcc_cc ^ 1U)));
            uint8_t *patch_disp = p;
            emit_u32_x64(&p, 0);
            /* Taken path */
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, taken_pc);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            int32_t skip_sz = (int32_t)(p - (patch_disp + 4));
            memcpy(patch_disp, &skip_sz, 4);
            /* Fallthrough path */
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, fall_pc);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            break;
        } else if (ins.flow == X64_FLOW_IND_CALL || ins.flow == X64_FLOW_IND_JMP) {
            int is_call = (ins.flow == X64_FLOW_IND_CALL);
            uint8_t mod = ins.modrm >> 6, rm = ins.modrm & 7U;
            emit_x64_save_regs(&p);
            if (mod == 3U) {
                uint8_t target_reg = (uint8_t)(rm | ((ins.rex & 1U) << 3));
                emit_x64_load_saved_reg(&p, 6 /* rsi */, target_reg);
            } else if (ins.is_rip_rel) {
                emit_movabs_x64(&p, 6, ins.rip_target);
                emit_u8_x64(&p, 0x48U); emit_u8_x64(&p, 0x8BU); emit_u8_x64(&p, 0x36U); /* mov rsi, [rsi] */
            } else {
                emit_x64_lea_ea_to_rdi(&p, raw, &ins);
                emit_u8_x64(&p, 0x48U); emit_u8_x64(&p, 0x8BU); emit_u8_x64(&p, 0x37U); /* mov rsi, [rdi] */
            }
            emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)cur);
            emit_movabs_x64(&p, 2 /* rdx */, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_on_indirect);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, is_call);
            if (!is_call) break;
        } else if (ins.flow == X64_FLOW_RET) {
            memcpy(p, raw, ins.len);
            p += ins.len;
            break;
        } else if (ins.is_rip_rel) {
            emit_x64_rip_relocated(&p, raw, &ins);
        } else {
            memcpy(p, raw, ins.len);
            p += ins.len;
        }

        if (record_stores && ins.is_mem_store && !ins.is_stack_mem && ins.store_width > 0) {
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)cur);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_post_store);
            emit_x64_restore_regs(&p, 0);
        }

        cur += ins.len;
    }
    zeus_flush_icache(blk, (size_t)(p - blk));
    return (uintptr_t)blk;
}
static int install_stalk_hook(zeus_hook_t *h) {
    memcpy(h->orig_bytes, (const void *)h->target_va, 32);
    uint8_t *entry = zeus_jit_alloc(h->target_va, 256);
    if (!entry) return -1;
    uint32_t rec_stores = (h->mode_stalk == 2U) ? 1U : 0U;
    uint8_t *p = entry;
    emit_x64_save_regs(&p);
    emit_movabs_x64(&p, 7, (uint64_t)h->target_va);
    emit_movabs_x64(&p, 6, (uint64_t)rec_stores);
    emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
    emit_x64_restore_regs(&p, 1);
    emit_x64_slot_jmp(&p, 0);
    zeus_flush_icache(entry, (size_t)(p - entry));

    int64_t rel = (int64_t)(uintptr_t)entry - (int64_t)(h->target_va + 5);
    size_t min_patch = (rel >= INT32_MIN && rel <= INT32_MAX) ? 5U : 14U;
    size_t stolen = 0;
    while (stolen < min_patch) {
        zeus_x64_insn_t ins;
        if (!zeus_x64_decode(h->orig_bytes + stolen, h->target_va + stolen, &ins) || ins.len == 0) {
            return -1;
        }
        stolen += ins.len;
        if (stolen > 32U) return -1;
    }
    uint8_t patch[32];
    if (min_patch == 5U) {
        patch[0] = 0xE9U;
        int32_t r32 = (int32_t)rel;
        memcpy(patch + 1, &r32, 4);
    } else {
        patch[0] = 0xFFU; patch[1] = 0x25U; memset(patch + 2, 0, 4);
        uint64_t eva = (uint64_t)(uintptr_t)entry;
        memcpy(patch + 6, &eva, 8);
    }
    for (size_t k = min_patch; k < stolen; k++) patch[k] = 0x90U;
    h->bridge_va = (uintptr_t)entry;
    return zeus_patch_code(h->target_va, patch, stolen);
}
#endif
#ifdef __aarch64__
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
    if (h->capture_ret && h->ret_stub_va == 0) {
        uint8_t *rstub = zeus_jit_alloc(0, 80);
        if (rstub) {
            zeus_jit_write(1);
            uint8_t *rp = rstub;
            emit_u32(&rp, 0xA9BF07E0U); /* stp x0, x1, [sp, #-16]! */
            emit_u32(&rp, 0xAA0003E1U); /* mov x1, x0 */
            emit_mov64_a64(&rp, 0, (uint64_t)h->id);
            emit_mov64_a64(&rp, 16, (uint64_t)(uintptr_t)zeus_on_inline_return);
            emit_u32(&rp, 0xD63F0200U); /* blr x16 -> x0 = orig_ret */
            emit_u32(&rp, 0xAA0003F0U); /* mov x16, x0 */
            emit_u32(&rp, 0xA8C107E0U); /* ldp x0, x1, [sp], #16 */
            emit_u32(&rp, 0xD61F0200U); /* br x16 */
            zeus_jit_write(0);
            zeus_flush_icache(rstub, (size_t)(rp - rstub));
            h->ret_stub_va = (uintptr_t)rstub;
        }
    }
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
        if (h->capture_ret && h->ret_stub_va == 0) {
            uint8_t *rstub = zeus_jit_alloc(0, 64);
            if (rstub) {
                uint8_t *rp = rstub;
                emit_u8_x64(&rp, 0x50U); /* push rax */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x83U); emit_u8_x64(&rp, 0xECU); emit_u8_x64(&rp, 0x08U); /* sub rsp, 8 */
                emit_u8_x64(&rp, 0xBFU); emit_u32_x64(&rp, h->id); /* mov edi, hook_id */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x89U); emit_u8_x64(&rp, 0xC6U); /* mov rsi, rax */
                emit_movabs_x64(&rp, 11, (uint64_t)(uintptr_t)zeus_on_inline_return);
                emit_u8_x64(&rp, 0x41U); emit_u8_x64(&rp, 0xFFU); emit_u8_x64(&rp, 0xD3U); /* call r11 */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x83U); emit_u8_x64(&rp, 0xC4U); emit_u8_x64(&rp, 0x08U); /* add rsp, 8 */
                emit_u8_x64(&rp, 0x49U); emit_u8_x64(&rp, 0x89U); emit_u8_x64(&rp, 0xC3U); /* mov r11, rax */
                emit_u8_x64(&rp, 0x58U); /* pop rax */
                emit_u8_x64(&rp, 0x41U); emit_u8_x64(&rp, 0xFFU); emit_u8_x64(&rp, 0xE3U); /* jmp r11 */
                zeus_flush_icache(rstub, (size_t)(rp - rstub));
                h->ret_stub_va = (uintptr_t)rstub;
            }
        }
        return zeus_patch_code(h->target_va, patch, stolen);
    }
    return -1;
}
#else
static int install_inline_hook(zeus_hook_t *h) { (void)h; return -1; }
#endif
#if defined(__aarch64__) || defined(__x86_64__)
static uintptr_t zeus_stalk_lookup(uintptr_t orig_pc, uint32_t record_stores) {
    if (orig_pc < g_exec_text_start || orig_pc >= g_exec_text_end) return orig_pc;
    pthread_mutex_lock(&g_stalk_lock);
    for (size_t i = 0; i < g_stalk_count; i++) {
        if (g_stalk_cache[i].orig_pc == orig_pc && g_stalk_cache[i].record_stores == record_stores) {
            uintptr_t hit = g_stalk_cache[i].jit_va;
            pthread_mutex_unlock(&g_stalk_lock);
            return hit;
        }
    }
    uintptr_t compiled = zeus_stalk_compile_block(orig_pc, record_stores);
    if (g_stalk_count < ZEUS_STALK_MAX_BLOCKS) {
        g_stalk_cache[g_stalk_count].orig_pc = orig_pc;
        g_stalk_cache[g_stalk_count].jit_va = compiled;
        g_stalk_cache[g_stalk_count].record_stores = record_stores;
        g_stalk_count++;
    }
    pthread_mutex_unlock(&g_stalk_lock);
    return compiled;
}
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

#ifdef __APPLE__
static uintptr_t zeus_resolve_macho_symtab(const char *pat, int substring) {
    if (!g_exec_mh || !pat || !*pat) return 0;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)g_exec_mh;
    const uint8_t *lc_ptr = (const uint8_t *)(mh64 + 1);
    uint64_t linkedit_vmaddr = 0;
    uint64_t linkedit_fileoff = 0;
    int has_linkedit = 0;
    const struct symtab_command *symcmd = NULL;

    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                linkedit_vmaddr = seg->vmaddr;
                linkedit_fileoff = seg->fileoff;
                has_linkedit = 1;
            }
        } else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(struct symtab_command)) {
            symcmd = (const struct symtab_command *)lc;
        }
        lc_ptr += lc->cmdsize;
    }
    if (!has_linkedit || !symcmd || linkedit_vmaddr < linkedit_fileoff) return 0;
    uintptr_t linkedit_base = (uintptr_t)((int64_t)(linkedit_vmaddr - linkedit_fileoff) + (int64_t)g_image_slide);
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + symcmd->symoff);
    const char *strs = (const char *)(linkedit_base + symcmd->stroff);
    uintptr_t best_sub = 0;
    uintptr_t best_swift = 0;
    for (uint32_t i = 0; i < symcmd->nsyms; i++) {
        if ((syms[i].n_type & N_TYPE) != N_SECT || syms[i].n_value == 0 || syms[i].n_un.n_strx == 0) continue;
        const char *nm = strs + syms[i].n_un.n_strx;
        uintptr_t va = (uintptr_t)((int64_t)syms[i].n_value + (int64_t)g_image_slide);
        if (g_exec_text_start != 0 && (va < g_exec_text_start || va >= g_exec_text_end)) continue;
        if (!substring) {
            if (strcmp(nm, pat) == 0 || (nm[0] == '_' && strcmp(nm + 1, pat) == 0)) return va;
        } else if (strstr(nm, pat) != NULL && strstr(nm, ".eh") == NULL) {
            if (strstr(nm, "_$s") != NULL) {
                if (strstr(nm, "Tf4") != NULL) return va;
                if (best_swift == 0) best_swift = va;
            }
            if (best_sub == 0) best_sub = va;
        }
    }
    return best_swift ? best_swift : best_sub;
}
#endif

static uintptr_t zeus_resolve_target(const char *spec) {
#ifdef __APPLE__
    if (strncmp(spec, "sym:", 4) == 0) {
        uintptr_t p = zeus_resolve_macho_symtab(spec + 4, 0);
        if (p == 0) p = zeus_resolve_macho_symtab(spec + 4, 1);
        return p;
    }
    if (strncmp(spec, "swift:", 6) == 0) {
        return zeus_resolve_macho_symtab(spec + 6, 1);
    }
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

#ifdef __linux__
static int zeus_linux_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size; (void)data;
    if (info->dlpi_name && info->dlpi_name[0] != '\0') return 0;
    g_image_slide = (intptr_t)info->dlpi_addr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) != 0U) {
            uintptr_t start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
            uintptr_t end = start + (uintptr_t)ph->p_memsz;
            if (g_exec_text_start == 0 || start < g_exec_text_start) g_exec_text_start = start;
            if (end > g_exec_text_end) g_exec_text_end = end;
        }
    }
    return 1;
}
#endif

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
            g_exec_mh = mh;
            g_image_slide = _dyld_get_image_vmaddr_slide(k);
            const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
            const uint8_t *lc_ptr = (const uint8_t *)(mh64 + 1);
            for (uint32_t i = 0; i < mh64->ncmds; i++) {
                const struct load_command *lc = (const struct load_command *)lc_ptr;
                if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                    const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                    if (strcmp(seg->segname, "__TEXT") == 0) {
                        g_exec_text_start = (uintptr_t)((int64_t)seg->vmaddr + (int64_t)g_image_slide);
                        g_exec_text_end = g_exec_text_start + (uintptr_t)seg->vmsize;
                        break;
                    }
                }
                lc_ptr += lc->cmdsize;
            }
            break;
        }
    }
#elif defined(__linux__)
    dl_iterate_phdr(zeus_linux_phdr_cb, NULL);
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
            if (strcmp(at + 1, "stealth") == 0) { h->mode_stealth = 1; h->mode_stalk = 0; }
            else if (strcmp(at + 1, "inline") == 0) { h->mode_stealth = 0; h->mode_stalk = 0; }
            else if (strcmp(at + 1, "inline_ret") == 0) { h->mode_stealth = 0; h->mode_stalk = 0; h->capture_ret = 1; }
            else if (strcmp(at + 1, "stalk") == 0) { h->mode_stealth = 0; h->mode_stalk = 1; }
            else if (strcmp(at + 1, "stalk_ttd") == 0) { h->mode_stealth = 0; h->mode_stalk = 2; }
        }
        if (strncmp(tok, "objc_filter:", 12) == 0) {
            const char *rest = tok + 12;
            const char *sep = strchr(rest, ':');
            if (sep && sep > rest && sep[1] != '\0') {
                size_t cl = (size_t)(sep - rest);
                if (cl >= sizeof(h->filter_cls)) cl = sizeof(h->filter_cls) - 1;
                memcpy(h->filter_cls, rest, cl);
                h->filter_cls[cl] = '\0';
                strncpy(h->filter_sel, sep + 1, sizeof(h->filter_sel) - 1);
                h->tpl_kind = 1U;
                h->capture_ret = 1U;
                h->deref_arg0_str = 0;
#ifdef __APPLE__
                typedef void *(*fn_getClass)(const char *);
                typedef void *(*fn_selReg)(const char *);
                typedef void *(*fn_getM)(void *, void *);
                typedef void *(*fn_getImp)(void *);
                typedef void *(*fn_copyM)(void *, unsigned int *);
                typedef void *(*fn_mName)(void *);
                typedef const char *(*fn_sName)(void *);
                typedef const char **(*fn_copyNamesImg)(const char *, unsigned int *);
                fn_getClass p_getCls = (fn_getClass)dlsym(RTLD_DEFAULT, "objc_getClass");
                fn_selReg p_selReg = (fn_selReg)dlsym(RTLD_DEFAULT, "sel_registerName");
                fn_getM p_instM = (fn_getM)dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
                fn_getM p_clsM = (fn_getM)dlsym(RTLD_DEFAULT, "class_getClassMethod");
                fn_getImp p_getImp = (fn_getImp)dlsym(RTLD_DEFAULT, "method_getImplementation");
                fn_copyM p_copyM = (fn_copyM)dlsym(RTLD_DEFAULT, "class_copyMethodList");
                fn_mName p_mName = (fn_mName)dlsym(RTLD_DEFAULT, "method_getName");
                fn_sName p_sName = (fn_sName)dlsym(RTLD_DEFAULT, "sel_getName");
                fn_copyNamesImg p_imgCls = (fn_copyNamesImg)dlsym(RTLD_DEFAULT, "objc_copyClassNamesForImage");
                if (p_getCls && p_getImp && p_copyM && p_mName && p_sName) {
                    const char *img_name = _dyld_get_image_name(0);
                    unsigned int n_img_cls = 0;
                    const char **img_classes = (p_imgCls && img_name) ? p_imgCls(img_name, &n_img_cls) : NULL;
                    void *single_cls = (strchr(h->filter_cls, '*') == NULL) ? p_getCls(h->filter_cls) : NULL;
                    unsigned int total_cls = single_cls ? 1U : n_img_cls;
                    for (unsigned int ci = 0; ci < total_cls && g_num_hooks < ZEUS_MAX_HOOKS; ci++) {
                        const char *cname = single_cls ? h->filter_cls : img_classes[ci];
                        if (!cname) continue;
                        if (!single_cls && strcmp(h->filter_cls, "*") != 0 && strstr(cname, h->filter_cls) == NULL) continue;
                        void *cls = single_cls ? single_cls : p_getCls(cname);
                        if (!cls) continue;
                        unsigned int mcnt = 0;
                        void **mlist = (void **)p_copyM(cls, &mcnt);
                        if (mlist) {
                            for (unsigned int mi = 0; mi < mcnt && g_num_hooks < ZEUS_MAX_HOOKS; mi++) {
                                void *m = mlist[mi];
                                const char *sn = p_sName(p_mName(m));
                                if (!sn) continue;
                                if (strcmp(h->filter_sel, "*") != 0 && strstr(sn, h->filter_sel) == NULL) continue;
                                uintptr_t imp = (uintptr_t)p_getImp(m);
                                if (!imp) continue;
                                int dup = 0;
                                for (size_t k = 0; k < g_num_hooks; k++) {
                                    if (g_hooks[k].target_va == imp) { dup = 1; break; }
                                }
                                if (dup) continue;
                                zeus_hook_t *oh = &g_hooks[g_num_hooks];
                                memset(oh, 0, sizeof(*oh));
                                oh->id = (uint32_t)g_num_hooks;
                                oh->hw_slot = -1;
                                oh->args_capture = 4;
                                oh->tpl_kind = 1U;
                                oh->capture_ret = 1U;
                                snprintf(oh->name, sizeof(oh->name), "-[%s %s]", cname, sn);
                                strncpy(oh->filter_cls, h->filter_cls, sizeof(oh->filter_cls) - 1);
                                strncpy(oh->filter_sel, h->filter_sel, sizeof(oh->filter_sel) - 1);
                                oh->target_va = imp;
                                if (install_inline_hook(oh) == 0) {
                                    oh->active = 1;
                                    g_num_hooks++;
                                }
                            }
                            free(mlist);
                        }
                    }
                    if (img_classes) free((void *)img_classes);
                    (void)p_selReg; (void)p_instM; (void)p_clsM;
                }
#endif
                tok = strtok_r(NULL, ",", &saveptr);
                continue;
            }
        } else if (strncmp(tok, "swift_trace:", 12) == 0) {
            h->tpl_kind = 2U;
            h->capture_ret = 1U;
            h->deref_arg0_str = 0;
            h->args_capture = 6;
            strncpy(h->name, tok + 12, sizeof(h->name) - 1);
            char spec_buf[80];
            snprintf(spec_buf, sizeof(spec_buf), "swift:%s", h->name);
            h->target_va = zeus_resolve_target(spec_buf);
        } else if (strncmp(tok, "cbuf:", 5) == 0) {
            /* cbuf:<sym>:<buf_arg>:<len_arg_or_cstr> */
            char tmp_cb[128];
            strncpy(tmp_cb, tok + 5, sizeof(tmp_cb) - 1);
            tmp_cb[sizeof(tmp_cb) - 1] = '\0';
            char *c1 = strchr(tmp_cb, ':');
            if (c1) {
                *c1 = '\0';
                char *c2 = strchr(c1 + 1, ':');
                if (c2) {
                    *c2 = '\0';
                    h->buf_arg_idx = (uint8_t)atoi(c1 + 1);
                    h->len_arg_idx = (strcmp(c2 + 1, "cstr") == 0) ? -1 : (int8_t)atoi(c2 + 1);
                } else {
                    h->buf_arg_idx = (uint8_t)atoi(c1 + 1);
                    h->len_arg_idx = -1;
                }
            }
            h->tpl_kind = 3U;
            h->capture_ret = 1U;
            h->deref_arg0_str = 0;
            strncpy(h->name, tmp_cb, sizeof(h->name) - 1);
            char sym_spec[80];
            snprintf(sym_spec, sizeof(sym_spec), "sym:%s", h->name);
            h->target_va = zeus_resolve_target(sym_spec);
            if (h->target_va == 0) h->target_va = zeus_resolve_target(h->name);
        } else {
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
        }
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
            } else if (h->mode_stalk) {
#if defined(__aarch64__) || defined(__x86_64__)
                if (install_stalk_hook(h) == 0) h->active = 1;
#endif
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
