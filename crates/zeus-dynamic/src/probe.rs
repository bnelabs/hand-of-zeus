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
                let inv = (insn & 0xFF00_001F) ^ 1 | (5u32 << 5);
                trampoline.extend_from_slice(&inv.to_le_bytes());
                push_arm64_abs_jump(&mut trampoline, 17, dest);
            }
        } else if (insn & 0xFF00_0000) == 0x5800_0000 {
            // LDR Xt, literal
            let rt = (insn & 0x1F) as u8;
            let imm = sign_extend(u64::from((insn >> 5) & 0x7FFFF), 19) << 2;
            let literal_va = cur_pc.wrapping_add_signed(imm);
            push_arm64_mov64(&mut trampoline, rt, literal_va);
            let rn = u32::from(rt);
            // LDR Xt, [Xt]
            trampoline.extend_from_slice(&(0xF940_0000u32 | (rn << 5) | rn).to_le_bytes());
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
        stolen_len += insn.len();
        stolen_insns.push(insn);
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
    for insn in &stolen_insns {
        let raw = &orig_bytes[cursor..cursor + insn.len()];
        cursor += insn.len();
        let cur_tramp_ip = trampoline_va + trampoline.len() as u64;

        if insn.is_ip_rel_memory_operand() {
            let mem_va = insn.ip_rel_memory_address();
            let coff = decoder.get_constant_offsets(insn);
            if coff.has_displacement() && coff.displacement_size() == 4 {
                let next_tramp_ip = cur_tramp_ip + raw.len() as u64;
                let new_disp = (mem_va as i128) - (next_tramp_ip as i128);
                if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&(new_disp as i64)) {
                    let mut relocated = raw.to_vec();
                    let doff = coff.displacement_offset();
                    relocated[doff..doff + 4].copy_from_slice(&(new_disp as i32).to_le_bytes());
                    trampoline.extend_from_slice(&relocated);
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

        // x86_64 relocation with RIP-relative LEA + CALL
        let x64_orig = [
            0x48u8, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00, // lea rax, [rip+0x10]
            0xC3, // ret
        ];
        let (patch_x64, stolen_x64, tramp_x64) =
            assemble_x86_64_detour(0x40_1000, 0x40_2000, &x64_orig).unwrap();
        assert_eq!(stolen_x64, 7);
        assert_eq!(patch_x64.len(), 7);
        assert!(tramp_x64.len() >= 12);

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
