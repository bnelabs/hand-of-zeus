#![forbid(unsafe_code)]
//! Self-Modifying Code (SMC) & Multi-Stage Packer Unpacker via W^X Emulation Timelines.

use crate::emu::{DEFAULT_STACK_BASE, EmuStopReason, ZirEmulator, emulate_analysis_with_hooks};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeus_analysis::analysis::{Analysis, Graph};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_formats::rebuild::RecoveredImport;
use zeus_ir::lift_blocks;

fn default_true_unpack() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WxTransition {
    pub stage: usize,
    pub step: u64,
    pub from_pc: u64,
    pub to_pc: u64,
    pub written_region_start: u64,
    pub written_region_size: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryTimelineSnapshot {
    pub stage: usize,
    pub step: u64,
    pub pc: u64,
    pub overlay_bytes: usize,
    pub written_ranges: Vec<(u64, usize)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AntiTamperDetection {
    pub pc: u64,
    pub range_start: u64,
    pub range_end: u64,
    pub bytes_read: usize,
    pub shadow_bytes_served: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnpackConfig {
    pub start_address: Option<u64>,
    pub stop_address: Option<u64>,
    pub max_steps: u64,
    pub registers: BTreeMap<String, u64>,
    /// Optional synthetic API stubs: `(stub_va -> (library, symbol))`.
    pub api_stubs: BTreeMap<u64, (String, String)>,
    /// Optional import slot resolver address (when stub writes or resolves imports).
    pub resolver_va: Option<u64>,
    /// Enable shadow-clean-read memory overlay to defeat `.text` integrity anti-tamper checks.
    #[serde(default)]
    pub shadow_clean_read: bool,
    /// Optional code patches `(va, bytes)` executed via instruction fetch while hidden from `.text` data reads when `shadow_clean_read` is enabled.
    #[serde(default)]
    pub code_patches: Vec<(u64, Vec<u8>)>,
    /// Trace obfuscated IAT redirection stubs via bounded micro-emulation until reaching an export.
    #[serde(default = "default_true_unpack")]
    pub trace_iat_thunks: bool,
    /// Optional stolen OEP prologue bytes to prepend right before `oep` when rebuilding.
    #[serde(default)]
    pub stolen_oep_prefix: Vec<u8>,
}

impl Default for UnpackConfig {
    fn default() -> Self {
        Self {
            start_address: None,
            stop_address: None,
            max_steps: 0,
            registers: BTreeMap::new(),
            api_stubs: BTreeMap::new(),
            resolver_va: None,
            shadow_clean_read: false,
            code_patches: Vec::new(),
            trace_iat_thunks: true,
            stolen_oep_prefix: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpackStatus {
    Complete,
    Partial,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnpackResult {
    pub status: UnpackStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    pub oep: Option<u64>,
    pub wx_transitions: Vec<WxTransition>,
    pub snapshots: Vec<MemoryTimelineSnapshot>,
    pub recovered_imports: Vec<RecoveredImport>,
    pub written_ranges: Vec<(u64, usize)>,
    pub pre_unpack_entropy: f64,
    pub post_unpack_entropy: f64,
    pub recovered_strings: Vec<(u64, String)>,
    #[serde(default)]
    pub filtered_noise_count: usize,
    pub steps_executed: u64,
    pub unlifted_steps: u64,
    pub stop_reason: EmuStopReason,
    pub return_value: u64,
    #[serde(default)]
    pub anti_tamper_detections: Vec<AntiTamperDetection>,
    #[serde(default)]
    pub shadow_clean_reads_served: u64,
    #[serde(default)]
    pub iat_thunks_traced: usize,
    #[serde(default)]
    pub anti_debug_virtualized_reads: u64,
    #[serde(default)]
    pub recovered_functions: Vec<(u64, u64)>,
    #[serde(skip)]
    pub memory_overlay: BTreeMap<u64, u8>,
}

fn read_code_byte_for_thunk(
    analysis: &Analysis,
    overlay: &BTreeMap<u64, u8>,
    va: u64,
) -> Option<u8> {
    overlay
        .get(&va)
        .copied()
        .or_else(|| analysis.bytes_at(va, 1).first().copied())
}

/// Bounded micro-emulation of an obfuscated IAT redirection thunk (e.g. `mov rax, enc; xor rax, key; jmp rax`)
/// until reaching a known synthetic or external export in `all_exports`.
fn trace_obfuscated_iat_thunk(
    analysis: &Analysis,
    overlay: &BTreeMap<u64, u8>,
    written_ranges: &[(u64, Vec<u8>)],
    all_exports: &BTreeMap<u64, (String, String)>,
    thunk_va: u64,
) -> Option<(String, String, u64)> {
    let stack_lo = DEFAULT_STACK_BASE.saturating_sub(0x10_0000);
    let stack_hi = DEFAULT_STACK_BASE.saturating_add(0x1000);
    if thunk_va == 0
        || all_exports.contains_key(&thunk_va)
        || (thunk_va >= stack_lo && thunk_va < stack_hi)
    {
        return None;
    }
    let in_written = written_ranges
        .iter()
        .any(|(s, b)| thunk_va >= *s && thunk_va < s.saturating_add(b.len() as u64));
    let in_exec = analysis
        .layout
        .section(thunk_va)
        .is_some_and(|s| s.executable);
    if !in_written && !in_exec {
        return None;
    }

    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let mut decoder = Decoder::new(arch, endian).ok()?;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(arch, endian)
        .with_address_space(space)
        .with_max_steps(128);
    for &exp_va in all_exports.keys() {
        emu.add_breakpoint(exp_va);
    }

    let mut cur_pc = thunk_va;
    for _hop in 0..4 {
        if let Some((lib, sym)) = all_exports.get(&cur_pc) {
            return Some((lib.clone(), sym.clone(), cur_pc));
        }
        let mut chunk = Vec::with_capacity(64);
        for off in 0..64u64 {
            let Some(b) = read_code_byte_for_thunk(analysis, overlay, cur_pc.wrapping_add(off))
            else {
                break;
            };
            chunk.push(b);
        }
        if chunk.is_empty() {
            return None;
        }
        emu.seed_memory(cur_pc, &chunk);
        if arch == Architecture::X86_64 {
            let mut i = 0usize;
            while i < chunk.len() {
                let slot_opt = if i + 6 <= chunk.len() && chunk[i] == 0xFF && chunk[i + 1] == 0x25 {
                    chunk[i + 2..i + 6].try_into().ok().map(|b: [u8; 4]| {
                        cur_pc
                            .wrapping_add((i + 6) as u64)
                            .wrapping_add(i32::from_le_bytes(b) as i64 as u64)
                    })
                } else if i + 7 <= chunk.len()
                    && chunk[i] == 0x48
                    && chunk[i + 1] == 0x8B
                    && (chunk[i + 2] & 0xC7) == 0x05
                {
                    chunk[i + 3..i + 7].try_into().ok().map(|b: [u8; 4]| {
                        cur_pc
                            .wrapping_add((i + 7) as u64)
                            .wrapping_add(i32::from_le_bytes(b) as i64 as u64)
                    })
                } else {
                    None
                };
                if let Some(slot_va) = slot_opt {
                    let mut buf = [0u8; 8];
                    let mut any = false;
                    for (j, byte_slot) in buf.iter_mut().enumerate() {
                        if let Some(&v) = overlay.get(&slot_va.wrapping_add(j as u64)) {
                            *byte_slot = v;
                            any = true;
                        }
                    }
                    if any {
                        emu.seed_memory(slot_va, &buf);
                    }
                }
                i += 1;
            }
        }
        let mut insns = Vec::new();
        let mut pos = 0usize;
        while pos < chunk.len() && insns.len() < 16 {
            let va = cur_pc.wrapping_add(pos as u64);
            let Some(insn) = decoder.decode_one(&chunk[pos..], va) else {
                break;
            };
            if insn.size == 0 {
                break;
            }
            let stop = matches!(insn.flow, Flow::Jump | Flow::Return | Flow::Call);
            pos += usize::from(insn.size);
            insns.push(insn);
            if stop {
                break;
            }
        }
        if insns.is_empty() {
            return None;
        }
        let graph = Graph::from_rows(&insns, &[], 0, 128).ok()?;
        let blocks = graph.native_blocks(&insns);
        let zir = lift_blocks("iat_thunk", arch, &blocks);
        let res = emu.run_function(&zir);
        match res.stop_reason {
            EmuStopReason::UnresolvedBranch(next_va) | EmuStopReason::BreakpointHit(next_va) => {
                cur_pc = next_va;
            }
            _ => return None,
        }
    }
    all_exports
        .get(&cur_pc)
        .map(|(lib, sym)| (lib.clone(), sym.clone(), cur_pc))
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Emulate a packed/self-modifying binary from `start_address` (or entry point),
/// tracking W^X transitions, memory timeline snapshots, OEP, and runtime-resolved imports.
pub fn unpack_binary_via_emu(
    analysis: &Analysis,
    cfg: &UnpackConfig,
) -> Result<UnpackResult, String> {
    let entry = cfg
        .start_address
        .or(analysis.layout.entry)
        .or_else(|| analysis.functions.first().map(|f| f.start))
        .ok_or("No entry point or start_address available for unpacking.")?;

    let max_steps = if cfg.max_steps == 0 {
        100_000_000
    } else {
        cfg.max_steps.clamp(1, 200_000_000)
    };
    let stop_addr_opt = cfg.stop_address;
    let api_stubs = cfg.api_stubs.clone();
    let shadow_clean_read = cfg.shadow_clean_read;
    let code_patches = cfg.code_patches.clone();
    let (
        emu_res,
        (
            wx_transitions,
            snapshots,
            mut recorded_imports,
            mut overlay,
            synth_exports,
            anti_tamper_detections,
            shadow_clean_reads_served,
            anti_debug_virtualized_reads,
        ),
    ) = emulate_analysis_with_hooks(
        analysis,
        entry,
        &cfg.registers,
        &[],
        max_steps,
        true,
        |emu| {
            emu.track_wx_unpack = true;
            emu.include_stack_strings = true;
            emu.shadow_clean_read_enabled = shadow_clean_read;
            // Seed authentic PE headers at ImageBase when the section table does not map them.
            if analysis.layout.format == "PE"
                && let Some(base) = analysis.layout.image_base
                && analysis.layout.section(base).is_none()
            {
                let slice = if analysis.layout.slice.is_empty() {
                    &analysis.bytes[..]
                } else {
                    analysis
                        .bytes
                        .get(analysis.layout.slice.clone())
                        .unwrap_or(&[])
                };
                let first_sec_rva = analysis
                    .layout
                    .sections
                    .iter()
                    .filter_map(|s| s.address.checked_sub(base))
                    .filter(|&rva| rva > 0)
                    .min()
                    .unwrap_or(0x1000);
                let hdr_len = usize::try_from(first_sec_rva)
                    .unwrap_or(0x1000)
                    .min(0x1000)
                    .min(slice.len());
                if hdr_len > 0 {
                    emu.seed_synthetic_ro(base, &slice[..hdr_len]);
                }
            }
            for (patch_va, patch_bytes) in &code_patches {
                emu.apply_code_patch(*patch_va, patch_bytes);
            }
            if let Some(stop_addr) = stop_addr_opt {
                emu.add_breakpoint(stop_addr);
            }
            for (&stub_va, (lib, sym)) in &api_stubs {
                let lib_c = lib.clone();
                let sym_c = sym.clone();
                emu.register_call_stub(
                    stub_va,
                    Arc::new(move |e: &mut ZirEmulator| {
                        e.recorded_unpack_imports.push(RecoveredImport {
                            slot_va: stub_va,
                            thunk_va: Some(e.cpu.pc),
                            library: lib_c.clone(),
                            symbol: sym_c.clone(),
                            resolved_va: stub_va,
                        });
                        0
                    }),
                );
            }
        },
        |e| {
            let wx = std::mem::take(&mut e.wx_transitions);
            let snaps = std::mem::take(&mut e.memory_snapshots);
            let imps = std::mem::take(&mut e.recorded_unpack_imports);
            let ram = e.ram_overlay_snapshot();
            let exports = e.synthetic_win_exports_snapshot();
            let at = std::mem::take(&mut e.anti_tamper_detections);
            let shadow_served = e.shadow_clean_reads_served;
            let anti_dbg_reads = e.anti_debug_virtualized_reads;
            (
                wx,
                snaps,
                imps,
                ram,
                exports,
                at,
                shadow_served,
                anti_dbg_reads,
            )
        },
    )?;

    // Scylla-style automatic IAT pointer scan across written memory overlay:
    // recover dynamically resolved imports (`GetProcAddress` / PEB-walk / api_stubs pointers stored into IAT slots),
    // plus x86-64 `call/jmp [rip+disp32]` (`FF 15` / `FF 25`) slot discovery inside written ranges.
    let mut all_exports = synth_exports;
    for (va, (lib, sym)) in &cfg.api_stubs {
        all_exports
            .entry(*va)
            .or_insert_with(|| (lib.clone(), sym.clone()));
    }
    let mut memory_backed_imports: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    let mut iat_thunks_traced = 0usize;

    if !all_exports.is_empty() {
        let read_ptr_overlay_or_img = |addr: u64, ptr_sz: usize| -> Option<u64> {
            let mut buf = [0u8; 8];
            let mut from_overlay = 0usize;
            for (i, b) in buf.iter_mut().take(ptr_sz).enumerate() {
                let va = addr.wrapping_add(i as u64);
                if let Some(&v) = overlay.get(&va) {
                    *b = v;
                    from_overlay += 1;
                } else if let Some(&v) = analysis.bytes_at(va, 1).first() {
                    *b = v;
                } else {
                    return None;
                }
            }
            if from_overlay == 0 && analysis.bytes_at(addr, ptr_sz).is_empty() {
                return None;
            }
            Some(if ptr_sz == 4 {
                u64::from(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
            } else {
                u64::from_le_bytes(buf)
            })
        };

        const MAX_RAW_THUNK_PROBES: usize = 256;
        let mut probed_thunks = std::collections::BTreeSet::<u64>::new();
        let mut raw_thunk_probes = 0usize;
        let is_plausible_x64_thunk = |addr: u64| -> bool {
            let Some(first) = read_code_byte_for_thunk(analysis, &overlay, addr) else {
                return false;
            };
            matches!(
                first,
                0x48 | 0x49 | 0x4C | 0x50..=0x57 | 0x68 | 0xB8..=0xBF | 0xE9 | 0xEB | 0xFF
            )
        };
        let ptr_sz = if analysis.layout.bits == 32 {
            4usize
        } else {
            8usize
        };

        for &va in overlay.keys() {
            if va % (ptr_sz as u64) != 0 {
                continue;
            }
            let mut buf = [0u8; 8];
            let mut complete = true;
            for (i, b) in buf.iter_mut().take(ptr_sz).enumerate() {
                if let Some(&v) = overlay.get(&va.wrapping_add(i as u64)) {
                    *b = v;
                } else {
                    complete = false;
                    break;
                }
            }
            if complete {
                let ptr = if ptr_sz == 4 {
                    u64::from(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
                } else {
                    u64::from_le_bytes(buf)
                };
                if let Some((lib, sym)) = all_exports.get(&ptr) {
                    memory_backed_imports.insert((lib.clone(), sym.clone()));
                    recorded_imports.push(RecoveredImport {
                        slot_va: va,
                        thunk_va: None,
                        library: lib.clone(),
                        symbol: sym.clone(),
                        resolved_va: ptr,
                    });
                } else if cfg.trace_iat_thunks
                    && raw_thunk_probes < MAX_RAW_THUNK_PROBES
                    && (analysis.layout.architecture != Architecture::X86_64
                        || is_plausible_x64_thunk(ptr))
                    && probed_thunks.insert(ptr)
                {
                    raw_thunk_probes += 1;
                    if let Some((lib, sym, resolved_va)) = trace_obfuscated_iat_thunk(
                        analysis,
                        &overlay,
                        &emu_res.written_ranges,
                        &all_exports,
                        ptr,
                    ) {
                        iat_thunks_traced += 1;
                        memory_backed_imports.insert((lib.clone(), sym.clone()));
                        recorded_imports.push(RecoveredImport {
                            slot_va: va,
                            thunk_va: Some(ptr),
                            library: lib,
                            symbol: sym,
                            resolved_va,
                        });
                    }
                }
            }
        }

        if matches!(
            analysis.layout.architecture,
            Architecture::X86_64 | Architecture::X86
        ) {
            let is_x64 = analysis.layout.architecture == Architecture::X86_64;
            for (start, bytes) in &emu_res.written_ranges {
                let mut i = 0usize;
                while i + 6 <= bytes.len() {
                    if bytes[i] == 0xFF && matches!(bytes[i + 1], 0x15 | 0x25) {
                        if let Ok(db) = bytes[i + 2..i + 6].try_into() {
                            let slot_va = if is_x64 {
                                let disp = i32::from_le_bytes(db);
                                let insn_va = start.wrapping_add(i as u64);
                                insn_va.wrapping_add(6).wrapping_add(disp as i64 as u64)
                            } else {
                                u64::from(u32::from_le_bytes(db))
                            };
                            if let Some(ptr) = read_ptr_overlay_or_img(slot_va, ptr_sz) {
                                if let Some((lib, sym)) = all_exports.get(&ptr) {
                                    memory_backed_imports.insert((lib.clone(), sym.clone()));
                                    recorded_imports.push(RecoveredImport {
                                        slot_va,
                                        thunk_va: None,
                                        library: lib.clone(),
                                        symbol: sym.clone(),
                                        resolved_va: ptr,
                                    });
                                } else if cfg.trace_iat_thunks
                                    && probed_thunks.insert(ptr)
                                    && let Some((lib, sym, resolved_va)) =
                                        trace_obfuscated_iat_thunk(
                                            analysis,
                                            &overlay,
                                            &emu_res.written_ranges,
                                            &all_exports,
                                            ptr,
                                        )
                                {
                                    iat_thunks_traced += 1;
                                    memory_backed_imports.insert((lib.clone(), sym.clone()));
                                    recorded_imports.push(RecoveredImport {
                                        slot_va,
                                        thunk_va: Some(ptr),
                                        library: lib,
                                        symbol: sym,
                                        resolved_va,
                                    });
                                }
                            }
                        }
                        i += 6;
                    } else {
                        i += 1;
                    }
                }
            }
        }
    }

    // Drop synthetic call-stub fallback entries (`slot_va == resolved_va`) when a real memory IAT slot was recovered
    if !memory_backed_imports.is_empty() {
        recorded_imports.retain(|imp| {
            !(imp.slot_va == imp.resolved_va
                && memory_backed_imports.contains(&(imp.library.clone(), imp.symbol.clone())))
        });
    }

    // Deduplicate recovered imports by (library, symbol, slot_va)
    let mut seen_imps = std::collections::BTreeSet::new();
    recorded_imports
        .retain(|imp| seen_imps.insert((imp.library.clone(), imp.symbol.clone(), imp.slot_va)));

    // Determine OEP and honest unpack status: never fall back to the packed entry point.
    let is_valid_oep = |addr: u64| -> bool {
        overlay.contains_key(&addr)
            || wx_transitions.iter().any(|t| {
                addr >= t.written_region_start
                    && addr
                        < t.written_region_start
                            .saturating_add(t.written_region_size as u64)
            })
            || analysis.layout.section(addr).is_some_and(|s| s.executable)
    };
    let (status, mut oep, status_detail) = match emu_res.stop_reason {
        EmuStopReason::BreakpointHit(addr)
            if cfg.stop_address == Some(addr) && is_valid_oep(addr) =>
        {
            (UnpackStatus::Complete, Some(addr), None)
        }
        _ => {
            if let Some(last_wx) = wx_transitions.last()
                && is_valid_oep(last_wx.to_pc)
            {
                (UnpackStatus::Complete, Some(last_wx.to_pc), None)
            } else {
                (
                    UnpackStatus::Partial,
                    None,
                    Some(format!(
                        "Emulation stopped with {:?} after {} steps ({} modified bytes) before reaching a verified W^X OEP transition.",
                        emu_res.stop_reason,
                        emu_res.steps_executed,
                        overlay.len(),
                    )),
                )
            }
        }
    };
    if !cfg.stolen_oep_prefix.is_empty()
        && let Some(oep_va) = oep
        && oep_va > cfg.stolen_oep_prefix.len() as u64
    {
        let new_oep = oep_va - cfg.stolen_oep_prefix.len() as u64;
        for (i, &b) in cfg.stolen_oep_prefix.iter().enumerate() {
            overlay.insert(new_oep.wrapping_add(i as u64), b);
        }
        oep = Some(new_oep);
    }

    let written_ranges: Vec<(u64, usize)> = emu_res
        .written_ranges
        .iter()
        .map(|(start, buf)| (*start, buf.len()))
        .collect();

    // Measure Shannon entropy before vs after unpacking on the final OEP written region
    // (or across all written overlay addresses if no W^X transition fired).
    let (sample_start, sample_len) = wx_transitions
        .last()
        .filter(|t| t.written_region_size > 0)
        .map(|t| (t.written_region_start, t.written_region_size.min(4096)))
        .or_else(|| written_ranges.last().map(|&(s, l)| (s, l.min(4096))))
        .unwrap_or((0, 0));

    // Measure pre-unpack entropy over actual file-backed mapped sections (highest-entropy
    // non-empty mapped section, including entry/payload sections) so virtual zero-raw-size
    // destination sections never report a bogus 0.0 entropy.
    let mut pre_unpack_entropy = 0.0f64;
    let mut saw_file_backed_section = false;
    for sec in &analysis.layout.sections {
        if sec.size == 0 {
            continue;
        }
        let sec_len = usize::try_from(sec.size).unwrap_or(65_536).min(65_536);
        let raw = analysis.bytes_at(sec.address, sec_len);
        if raw.len() >= 16 {
            saw_file_backed_section = true;
            let ent = shannon_entropy(raw);
            if ent > pre_unpack_entropy {
                pre_unpack_entropy = ent;
            }
        }
    }
    if !saw_file_backed_section && sample_len > 0 {
        let orig = analysis.bytes_at(sample_start, sample_len);
        pre_unpack_entropy = shannon_entropy(orig);
    }

    let post_unpack_entropy = if sample_len > 0 {
        let post_start = oep.unwrap_or(sample_start);
        let post_len = wx_transitions
            .last()
            .filter(|t| t.written_region_size > 0)
            .map(|t| {
                let off_in_region = post_start.saturating_sub(t.written_region_start) as usize;
                t.written_region_size
                    .saturating_sub(off_in_region)
                    .max(sample_len)
            })
            .unwrap_or(sample_len)
            .min(16_384);
        let orig = analysis.bytes_at(post_start, post_len);
        let mut post = Vec::with_capacity(post_len);
        for off in 0..post_len {
            let va = post_start.wrapping_add(off as u64);
            let b_pre = orig.get(off).copied().unwrap_or(0);
            let b_post = overlay.get(&va).copied().unwrap_or(b_pre);
            post.push(b_post);
        }
        shannon_entropy(&post)
    } else {
        0.0
    };

    // Recover unpacked function bounds (for Win64 `.pdata` reconstruction) only when OEP was verified.
    let mut recovered_functions = Vec::new();
    if sample_len > 0
        && let Some(oep_va) = oep
    {
        let region_end = sample_start.saturating_add(sample_len as u64);
        let end_guess = oep_va.saturating_add(sample_len as u64).min(region_end);
        recovered_functions.push((oep_va, end_guess.max(oep_va.saturating_add(1))));
        let mut region_bytes = Vec::with_capacity(sample_len);
        let orig_region = analysis.bytes_at(sample_start, sample_len);
        for off in 0..sample_len {
            let va = sample_start.wrapping_add(off as u64);
            let b = overlay
                .get(&va)
                .copied()
                .or_else(|| orig_region.get(off).copied())
                .unwrap_or(0);
            region_bytes.push(b);
        }
        let mut discovered = std::collections::BTreeSet::new();
        discovered.insert(oep_va);
        match analysis.layout.architecture {
            zeus_core::arch::Architecture::X86_64 => {
                let mut i = 0usize;
                while i + 5 <= region_bytes.len() {
                    if region_bytes[i] == 0xE8 {
                        if let Ok(db) = region_bytes[i + 1..i + 5].try_into() {
                            let disp = i32::from_le_bytes(db);
                            let target = sample_start
                                .wrapping_add((i + 5) as u64)
                                .wrapping_add(disp as i64 as u64);
                            if target >= sample_start && target < region_end {
                                discovered.insert(target);
                            }
                        }
                        i += 5;
                    } else {
                        i += 1;
                    }
                }
            }
            zeus_core::arch::Architecture::Arm64 => {
                for off in (0..region_bytes.len().saturating_sub(3)).step_by(4) {
                    if let Ok(wb) = region_bytes[off..off + 4].try_into() {
                        let w = u32::from_le_bytes(wb);
                        if (w & 0xFC00_0000) == 0x9400_0000 {
                            let imm26 = i64::from(w & 0x03FF_FFFF);
                            let sext = ((imm26 << 38) >> 38) * 4;
                            let target = sample_start
                                .wrapping_add(off as u64)
                                .wrapping_add(sext as u64);
                            if target >= sample_start && target < region_end {
                                discovered.insert(target);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for target in discovered {
            if target != oep_va {
                recovered_functions.push((target, region_end.min(target.saturating_add(64))));
            }
        }
    }

    Ok(UnpackResult {
        status,
        status_detail,
        oep,
        wx_transitions,
        snapshots,
        recovered_imports: recorded_imports,
        written_ranges,
        pre_unpack_entropy,
        post_unpack_entropy,
        recovered_strings: emu_res.recovered_strings,
        filtered_noise_count: emu_res.filtered_noise_count,
        steps_executed: emu_res.steps_executed,
        unlifted_steps: emu_res.unlifted_steps,
        stop_reason: emu_res.stop_reason,
        return_value: emu_res.return_value,
        anti_tamper_detections,
        shadow_clean_reads_served,
        iat_thunks_traced,
        anti_debug_virtualized_reads,
        recovered_functions,
        memory_overlay: overlay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian};

    fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn unpack_types_and_config_defaults() {
        let cfg = UnpackConfig::default();
        assert_eq!(cfg.max_steps, 0);
        assert!(cfg.start_address.is_none());
        let tr = WxTransition {
            stage: 1,
            step: 42,
            from_pc: 0x1000,
            to_pc: 0x2000,
            written_region_start: 0x2000,
            written_region_size: 64,
        };
        assert_eq!(tr.stage, 1);
        assert_eq!(tr.to_pc, 0x2000);
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 16]), 0.0);
        assert!(shannon_entropy(&(0u8..=255).collect::<Vec<_>>()) > 7.99);
    }

    #[test]
    fn win64_peb_walk_and_scylla_recovers_imports_without_api_stubs() {
        // Minimal PE32+ image with zero static imports:
        // .text at RVA 0x1000 (file 0x200..0x400), .data at RVA 0x2000 (file 0x400..0x600).
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32_le(&mut pe, 0x3c, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16_le(&mut pe, 0x84, 0x8664); // AMD64
        write_u16_le(&mut pe, 0x86, 2); // 2 sections
        write_u16_le(&mut pe, 0x94, 0xf0);
        write_u16_le(&mut pe, 0x96, 0x22);

        let opt = 0x98;
        write_u16_le(&mut pe, opt, 0x20b); // PE32+
        write_u32_le(&mut pe, opt + 16, 0x1000); // AddressOfEntryPoint
        write_u64_le(&mut pe, opt + 24, 0x1_4000_0000); // ImageBase
        write_u32_le(&mut pe, opt + 32, 0x1000); // SectionAlignment
        write_u32_le(&mut pe, opt + 36, 0x200); // FileAlignment
        write_u32_le(&mut pe, opt + 56, 0x3000); // SizeOfImage
        write_u32_le(&mut pe, opt + 60, 0x400); // SizeOfHeaders (headroom for .unpack + .idata2)
        write_u32_le(&mut pe, opt + 108, 16);

        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        write_u32_le(&mut pe, sh + 8, 0x200);
        write_u32_le(&mut pe, sh + 12, 0x1000);
        write_u32_le(&mut pe, sh + 16, 0x200);
        write_u32_le(&mut pe, sh + 20, 0x400);
        write_u32_le(&mut pe, sh + 36, 0x6000_0020); // RX code

        let sh2 = sh + 40;
        pe[sh2..sh2 + 8].copy_from_slice(b".data\0\0\0");
        write_u32_le(&mut pe, sh2 + 8, 0x200);
        write_u32_le(&mut pe, sh2 + 12, 0x2000);
        write_u32_le(&mut pe, sh2 + 16, 0x200);
        write_u32_le(&mut pe, sh2 + 20, 0x600);
        write_u32_le(&mut pe, sh2 + 36, 0xC000_0040); // RW data

        // Strings in .data (VA 0x1_4000_2000, 0x1_4000_2020)
        pe[0x600..0x60b].copy_from_slice(b"user32.dll\0");
        pe[0x620..0x62c].copy_from_slice(b"MessageBoxA\0");

        // .text stub:
        //  1) Check PEB.BeingDebugged == 0 (gs:[0x60])
        //  2) Walk Ldr->InMemoryOrderModuleList -> KERNEL32.DLL base & export dir:
        //     index 3 = GetProcAddress, index 5 = LoadLibraryA, index 7 = VirtualAlloc
        //  3) Call VirtualAlloc(0, 0x1000, 0x3000, 0x40), copy `mov eax, 42; ret`
        //  4) Call LoadLibraryA("user32.dll"), GetProcAddress(hmod, "MessageBoxA"), write to [0x1_4000_2100]
        //  5) Jump to unpacked OEP in VirtualAlloc buffer.
        #[rustfmt::skip]
        let stub: Vec<u8> = vec![
            0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 0x28
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // mov rax, gs:[0x60]
            0x0F, 0xB6, 0x48, 0x02,                         // movzx ecx, byte ptr [rax+2]
            0x85, 0xC9,                                     // test ecx, ecx
            0x74, 0x03,                                     // jz +3
            0x31, 0xC0, 0xC3,                               // xor eax, eax; ret
            0x48, 0x8B, 0x48, 0x18,                         // mov rcx, [rax+0x18] (Ldr)
            0x48, 0x8B, 0x49, 0x20,                         // mov rcx, [rcx+0x20] (InMemoryOrderModuleList)
            0x48, 0x8B, 0x09,                               // mov rcx, [rcx] (KERNEL32 entry)
            0x48, 0x8B, 0x59, 0x20,                         // mov rbx, [rcx+0x20] (DllBase)
            0x8B, 0x43, 0x3C,                               // mov eax, [rbx+0x3C] (e_lfanew)
            0x8B, 0x84, 0x03, 0x88, 0x00, 0x00, 0x00,       // mov eax, [rbx+rax+0x88] (ExportRva)
            0x8B, 0x54, 0x03, 0x1C,                         // mov edx, [rbx+rax+0x1C] (AddrOfFuncs)
            0x48, 0x01, 0xDA,                               // add rdx, rbx
            0x44, 0x8B, 0x62, 0x0C,                         // mov r12d, [rdx+12] (GetProcAddress)
            0x49, 0x01, 0xDC,                               // add r12, rbx
            0x44, 0x8B, 0x6A, 0x14,                         // mov r13d, [rdx+20] (LoadLibraryA)
            0x49, 0x01, 0xDD,                               // add r13, rbx
            0x44, 0x8B, 0x72, 0x1C,                         // mov r14d, [rdx+28] (VirtualAlloc)
            0x49, 0x01, 0xDE,                               // add r14, rbx
            // VirtualAlloc(0, 0x1000, 0x3000, 0x40)
            0x31, 0xC9,                                     // xor ecx, ecx
            0xBA, 0x00, 0x10, 0x00, 0x00,                   // mov edx, 0x1000
            0x41, 0xB8, 0x00, 0x30, 0x00, 0x00,             // mov r8d, 0x3000
            0x41, 0xB9, 0x40, 0x00, 0x00, 0x00,             // mov r9d, 0x40
            0x41, 0xFF, 0xD6,                               // call r14
            0x49, 0x89, 0xC7,                               // mov r15, rax (oep_buf)
            // write `mov eax, 42; ret` (B8 2A 00 00 00 C3) into [r15]
            0x49, 0xC7, 0x07, 0xB8, 0x2A, 0x00, 0x00,       // mov dword ptr [r15], 0x00002AB8
            0x41, 0xC6, 0x47, 0x04, 0x00,                   // mov byte ptr [r15+4], 0x00
            0x41, 0xC6, 0x47, 0x05, 0xC3,                   // mov byte ptr [r15+5], 0xC3
            // LoadLibraryA(0x1_4000_2000 "user32.dll")
            0x48, 0xB9, 0x00, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // mov rcx, 0x140002000
            0x41, 0xFF, 0xD5,                               // call r13
            // GetProcAddress(rax, 0x1_4000_2020 "MessageBoxA")
            0x48, 0x89, 0xC1,                               // mov rcx, rax
            0x48, 0xBA, 0x20, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // mov rdx, 0x140002020
            0x41, 0xFF, 0xD4,                               // call r12
            // Store resolved IAT pointer at [0x1_4000_2100]
            0x48, 0xB9, 0x00, 0x21, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // mov rcx, 0x140002100
            0x48, 0x89, 0x01,                               // mov [rcx], rax
            0x48, 0x83, 0xC4, 0x28,                         // add rsp, 0x28
            0x41, 0xFF, 0xE7,                               // jmp r15
        ];
        pe[0x400..0x400 + stub.len()].copy_from_slice(&stub);

        let src = zeus_core::ByteSource::from(Arc::<[u8]>::from(pe.as_slice()));
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse minimal Win64 PE");
        assert_eq!(layout.architecture, Architecture::X86_64);
        assert_eq!(layout.endian, Endian::Little);

        let analysis = Analysis::with_layout(
            Arc::<[u8]>::from(pe.as_slice()),
            layout.clone(),
            &mut |_| {},
        );
        let cfg = UnpackConfig {
            max_steps: 20_000,
            ..Default::default()
        };
        let unpacked = unpack_binary_via_emu(&analysis, &cfg).expect("unpack PEB-walk PE64");
        assert_eq!(unpacked.status, UnpackStatus::Complete);
        assert!(unpacked.status_detail.is_none());
        assert_eq!(
            unpacked.unlifted_steps, 0,
            "stop={:?}",
            unpacked.stop_reason
        );
        assert_eq!(unpacked.return_value, 42);
        assert_eq!(unpacked.wx_transitions.len(), 1);
        let oep = unpacked.oep.expect("verified OEP");
        assert!(oep >= 0x1_4000_3000, "oep in VirtualAlloc buf: {oep:#x}",);
        assert!(
            unpacked
                .recovered_imports
                .iter()
                .any(|imp| imp.library == "user32.dll"
                    && imp.symbol == "MessageBoxA"
                    && imp.slot_va == 0x1_4000_2100),
            "expected Scylla-recovered MessageBoxA import, got: {:?}",
            unpacked.recovered_imports
        );

        let (rebuilt, report) = zeus_formats::rebuild::rebuild_unpacked_binary(
            &pe,
            &layout,
            &unpacked.memory_overlay,
            oep,
            &unpacked.recovered_imports,
        )
        .expect("rebuild PE64 after VirtualAlloc + Scylla unpack");
        assert!(report.section_appended);
        assert_eq!(report.imports_rebuilt, 1);
        assert!(report.checksum_updated);
        let src2 = zeus_core::ByteSource::from(Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 =
            zeus_formats::binary::parse(&src2, None, None).expect("re-parse rebuilt PE64");
        assert_eq!(layout2.entry, Some(oep));
        assert!(layout2.libraries.iter().any(|l| l == "user32.dll"));
    }

    #[test]
    fn partial_unpack_reports_null_oep_when_step_limit_reached() {
        // Simple self-loop (`jmp $`) with no W^X transition.
        let code: [u8; 2] = [0xEB, 0xFE];
        let src = zeus_core::ByteSource::from(Arc::<[u8]>::from(code.as_slice()));
        let layout = zeus_formats::binary::parse(
            &src,
            None,
            Some(zeus_core::arch::RawOptions {
                architecture: Architecture::X86_64,
                base: 0x401000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("parse raw x86_64");
        let analysis =
            Analysis::with_layout(Arc::<[u8]>::from(code.as_slice()), layout, &mut |_| {});
        let cfg = UnpackConfig {
            start_address: Some(0x401000),
            max_steps: 25,
            ..Default::default()
        };
        let unpacked = unpack_binary_via_emu(&analysis, &cfg).expect("partial unpack result");
        assert_eq!(unpacked.status, UnpackStatus::Partial);
        assert!(unpacked.oep.is_none());
        assert!(unpacked.recovered_functions.is_empty());
        assert_eq!(unpacked.wx_transitions.len(), 0);
        assert_eq!(unpacked.stop_reason, EmuStopReason::StepLimitReached);
        assert!(
            unpacked
                .status_detail
                .as_deref()
                .is_some_and(|d| d.contains("StepLimitReached"))
        );
    }

    #[test]
    fn win64_tls_heap_crt_stubs_support_multistage_unpack() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32_le(&mut pe, 0x3C, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16_le(&mut pe, 0x84, 0x8664);
        write_u16_le(&mut pe, 0x86, 2);
        write_u16_le(&mut pe, 0x94, 0xF0);
        write_u16_le(&mut pe, 0x96, 0x22);
        let opt = 0x98;
        write_u16_le(&mut pe, opt, 0x20B);
        write_u32_le(&mut pe, opt + 16, 0x1000);
        write_u64_le(&mut pe, opt + 24, 0x1_4000_0000);
        write_u32_le(&mut pe, opt + 32, 0x1000);
        write_u32_le(&mut pe, opt + 36, 0x200);
        write_u32_le(&mut pe, opt + 56, 0x3000);
        write_u32_le(&mut pe, opt + 60, 0x400);
        write_u32_le(&mut pe, opt + 108, 16);
        let sh0 = opt + 0xF0;
        pe[sh0..sh0 + 5].copy_from_slice(b".text");
        write_u32_le(&mut pe, sh0 + 8, 0x1000);
        write_u32_le(&mut pe, sh0 + 12, 0x1000);
        write_u32_le(&mut pe, sh0 + 16, 0x200);
        write_u32_le(&mut pe, sh0 + 20, 0x400);
        write_u32_le(&mut pe, sh0 + 36, 0x6000_0020);
        let sh1 = sh0 + 40;
        pe[sh1..sh1 + 5].copy_from_slice(b".data");
        write_u32_le(&mut pe, sh1 + 8, 0x1000);
        write_u32_le(&mut pe, sh1 + 12, 0x2000);
        write_u32_le(&mut pe, sh1 + 16, 0x200);
        write_u32_le(&mut pe, sh1 + 20, 0x600);
        write_u32_le(&mut pe, sh1 + 36, 0xC000_0040);

        // Place synthetic API name strings in .data (0x1_4000_2000..).
        let put_cstr = |buf: &mut [u8], off: usize, s: &str| {
            buf[off..off + s.len()].copy_from_slice(s.as_bytes());
            buf[off + s.len()] = 0;
        };
        put_cstr(&mut pe, 0x600, "kernel32.dll");
        put_cstr(&mut pe, 0x620, "TlsAlloc");
        put_cstr(&mut pe, 0x640, "TlsSetValue");
        put_cstr(&mut pe, 0x660, "TlsGetValue");
        put_cstr(&mut pe, 0x680, "HeapAlloc");
        put_cstr(&mut pe, 0x6A0, "GetProcessHeap");
        put_cstr(&mut pe, 0x6C0, "VirtualAlloc");
        put_cstr(&mut pe, 0x6E0, "EncodePointer");

        // Stub resolves APIs via PEB-walked GetModuleHandleA/GetProcAddress (seeded in kernel32.dll
        // exports), stores a value via TlsSetValue/TlsGetValue, allocates heap memory, allocates RWX
        // code buffer via VirtualAlloc, writes `mov eax, 0x1337; ret` (or `mov eax, [tls_val]; ret`),
        // and jumps into it.
        let mut code: Vec<u8> = Vec::new();
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        // r12 = GetModuleHandleA (0x7FF800100810), r13 = GetProcAddress (0x7FF800100830)
        code.extend_from_slice(&[0x49, 0xBC]);
        code.extend_from_slice(&0x7FF8_0010_0810u64.to_le_bytes());
        code.extend_from_slice(&[0x49, 0xBD]);
        code.extend_from_slice(&0x7FF8_0010_0830u64.to_le_bytes());
        // r14 = GetModuleHandleA("kernel32.dll")
        code.extend_from_slice(&[0x48, 0xB9]);
        code.extend_from_slice(&0x1_4000_2000u64.to_le_bytes());
        code.extend_from_slice(&[0x41, 0xFF, 0xD4]); // call r12
        code.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // Helper macro: rbx = GetProcAddress(r14, str_va)
        let emit_call_sym = |c: &mut Vec<u8>, str_va: u64| {
            c.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
            c.extend_from_slice(&[0x48, 0xBA]);
            c.extend_from_slice(&str_va.to_le_bytes()); // mov rdx, str_va
            c.extend_from_slice(&[0x41, 0xFF, 0xD5]); // call r13
        };
        // TlsAlloc -> r15 = idx
        emit_call_sym(&mut code, 0x1_4000_2020);
        code.extend_from_slice(&[0xFF, 0xD0]); // call rax
        code.extend_from_slice(&[0x49, 0x89, 0xC7]); // mov r15, rax
        // TlsSetValue(r15, 0x1337)
        emit_call_sym(&mut code, 0x1_4000_2040);
        code.extend_from_slice(&[0x4C, 0x89, 0xF9]); // mov rcx, r15
        code.extend_from_slice(&[0xBA]);
        code.extend_from_slice(&0x1337u32.to_le_bytes()); // mov edx, 0x1337
        code.extend_from_slice(&[0xFF, 0xD0]); // call rax
        // TlsGetValue(r15) -> rbp
        emit_call_sym(&mut code, 0x1_4000_2060);
        code.extend_from_slice(&[0x4C, 0x89, 0xF9]);
        code.extend_from_slice(&[0xFF, 0xD0]);
        code.extend_from_slice(&[0x48, 0x89, 0xC5]); // mov rbp, rax
        // GetProcessHeap -> rbx, HeapAlloc(rbx, 8, 64) -> rax, write byte
        emit_call_sym(&mut code, 0x1_4000_20A0);
        code.extend_from_slice(&[0xFF, 0xD0]);
        code.extend_from_slice(&[0x48, 0x89, 0xC3]); // mov rbx, rax
        emit_call_sym(&mut code, 0x1_4000_2080);
        code.extend_from_slice(&[0x48, 0x89, 0xD9]); // mov rcx, rbx
        code.extend_from_slice(&[0xBA, 0x08, 0x00, 0x00, 0x00]); // mov edx, 8
        code.extend_from_slice(&[0x41, 0xB8, 0x40, 0x00, 0x00, 0x00]); // mov r8d, 64
        code.extend_from_slice(&[0xFF, 0xD0]);
        code.extend_from_slice(&[0x48, 0x89, 0x28]); // mov [rax], rbp
        // VirtualAlloc(0, 0x1000, 0x3000, 0x40)
        emit_call_sym(&mut code, 0x1_4000_20C0);
        code.extend_from_slice(&[0x31, 0xC9]); // xor ecx, ecx
        code.extend_from_slice(&[0xBA, 0x00, 0x10, 0x00, 0x00]);
        code.extend_from_slice(&[0x41, 0xB8, 0x00, 0x30, 0x00, 0x00]);
        code.extend_from_slice(&[0x41, 0xB9, 0x40, 0x00, 0x00, 0x00]);
        code.extend_from_slice(&[0xFF, 0xD0]);
        // Write `mov eax, ebp; ret` (0x89 0xE8 0xC3) into RWX buffer and jump!
        code.extend_from_slice(&[0xC7, 0x00, 0x89, 0xE8, 0xC3, 0x90]);
        code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28
        code.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
        pe[0x400..0x400 + code.len()].copy_from_slice(&code);

        let src = zeus_core::ByteSource::from(Arc::<[u8]>::from(pe.as_slice()));
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse PE64");
        let analysis = Analysis::with_layout(Arc::<[u8]>::from(pe.as_slice()), layout, &mut |_| {});
        let cfg = UnpackConfig {
            max_steps: 50_000,
            ..Default::default()
        };
        let unpacked = unpack_binary_via_emu(&analysis, &cfg).expect("unpack TLS+Heap PE64");
        assert_eq!(unpacked.status, UnpackStatus::Complete);
        assert_eq!(unpacked.return_value, 0x1337);
        assert!(unpacked.oep.is_some());
    }

    #[test]
    fn pe32_wx_unpack_records_transition_and_oep() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32_le(&mut pe, 0x3C, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16_le(&mut pe, 0x84, 0x014C); // i386
        write_u16_le(&mut pe, 0x86, 2); // NumberOfSections
        write_u16_le(&mut pe, 0x94, 0xE0); // SizeOfOptionalHeader (PE32)
        write_u16_le(&mut pe, 0x96, 0x0102); // EXECUTABLE_IMAGE | 32BIT_MACHINE
        let opt = 0x98;
        write_u16_le(&mut pe, opt, 0x010B); // PE32 magic
        write_u32_le(&mut pe, opt + 0x10, 0x1000); // AddressOfEntryPoint
        write_u32_le(&mut pe, opt + 0x14, 0x1000); // BaseOfCode
        write_u32_le(&mut pe, opt + 0x18, 0x2000); // BaseOfData
        write_u32_le(&mut pe, opt + 0x1C, 0x0040_0000); // ImageBase
        write_u32_le(&mut pe, opt + 0x20, 0x1000); // SectionAlignment
        write_u32_le(&mut pe, opt + 0x24, 0x200); // FileAlignment
        write_u32_le(&mut pe, opt + 0x38, 0x3000); // SizeOfImage
        write_u32_le(&mut pe, opt + 0x3C, 0x400); // SizeOfHeaders
        write_u16_le(&mut pe, opt + 0x44, 3); // CONSOLE
        write_u32_le(&mut pe, opt + 0x5C, 16); // NumberOfRvaAndSizes

        let sec1 = opt + 0xE0;
        pe[sec1..sec1 + 5].copy_from_slice(b".text");
        write_u32_le(&mut pe, sec1 + 8, 0x200);
        write_u32_le(&mut pe, sec1 + 12, 0x1000);
        write_u32_le(&mut pe, sec1 + 16, 0x200);
        write_u32_le(&mut pe, sec1 + 20, 0x400);
        write_u32_le(&mut pe, sec1 + 36, 0x6000_0020);

        let sec2 = sec1 + 40;
        pe[sec2..sec2 + 4].copy_from_slice(b".bss");
        write_u32_le(&mut pe, sec2 + 8, 0x1000);
        write_u32_le(&mut pe, sec2 + 12, 0x2000);
        write_u32_le(&mut pe, sec2 + 16, 0);
        write_u32_le(&mut pe, sec2 + 20, 0);
        write_u32_le(&mut pe, sec2 + 36, 0xC000_0080);

        // mov edi, 0x00402000; mov dword [edi], 0x000042B8; mov word [edi+4], 0xC300; jmp edi
        let code: [u8; 22] = [
            0xBF, 0x00, 0x20, 0x40, 0x00, // mov edi, 0x00402000
            0xC7, 0x07, 0xB8, 0x42, 0x00, 0x00, // mov dword ptr [edi], 0x000042B8
            0x66, 0xC7, 0x47, 0x04, 0x00, 0xC3, // mov word ptr [edi+4], 0xC300
            0xFF, 0xE7, // jmp edi
            0x90, 0x90, 0x90,
        ];
        pe[0x400..0x400 + code.len()].copy_from_slice(&code);

        let src = zeus_core::ByteSource::from(Arc::<[u8]>::from(pe.as_slice()));
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse PE32");
        assert_eq!(layout.bits, 32);
        assert_eq!(layout.architecture, Architecture::X86);
        let analysis = Analysis::with_layout(Arc::<[u8]>::from(pe.as_slice()), layout, &mut |_| {});
        let cfg = UnpackConfig {
            max_steps: 20_000,
            ..Default::default()
        };
        let unpacked = unpack_binary_via_emu(&analysis, &cfg).expect("unpack PE32");
        assert_eq!(unpacked.status, UnpackStatus::Complete);
        assert_eq!(unpacked.wx_transitions.len(), 1);
        assert_eq!(unpacked.oep, Some(0x0040_2000));
        assert_eq!(unpacked.return_value, 0x42);
    }

    #[test]
    fn string_noise_filter_rejects_opcode_garbage_and_keeps_real_strings() {
        use crate::emu::is_plausible_recovered_string;
        for junk in [
            b"8MZu".as_slice(),
            b"HcP<H".as_slice(),
            b"D$ H".as_slice(),
            b"AUATUWVSH".as_slice(),
            b"[^_]A\\A]".as_slice(),
            b"L$0A".as_slice(),
            b"%CE'".as_slice(),
            b"P`.data".as_slice(),
            b"`@.pdata".as_slice(),
            b"AAAAAAAA".as_slice(),
        ] {
            assert!(
                !is_plausible_recovered_string(junk, true, true),
                "expected junk rejected in exec code: {:?}",
                String::from_utf8_lossy(junk)
            );
        }
        for real in [
            b"KERNEL32.dll".as_slice(),
            b"GetProcAddress".as_slice(),
            b"Ultimate Packer for eXecutables".as_slice(),
            b"already packed by UPX".as_slice(),
            b"https://example.invalid/api/v1".as_slice(),
            b"checksum error".as_slice(),
            b".rdata".as_slice(),
            b"HandOfZeus!".as_slice(),
        ] {
            let in_exec = real.len() >= 6 && real != b"HandOfZeus!";
            assert!(
                is_plausible_recovered_string(real, true, in_exec),
                "expected real string preserved: {:?}",
                String::from_utf8_lossy(real)
            );
        }
    }

    #[test]
    fn elf64_two_stage_mmap_self_unpacker_recovers_oep_and_payload() {
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "hoz_elf_unpack_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )));
        std::fs::create_dir_all(&dir.0).expect("mkdir temp");
        let src_path = dir.0.join("unpack.c");
        let bin_path = dir.0.join("unpack_elf");

        // 2-stage XOR + RLE encoded x86_64 payload: `mov eax, 0x51A7; ret` (B8 A7 51 00 00 C3)
        // Stage 1: RLE (count, byte) -> Stage 2: XOR with rolling key (0x5A + i*7)
        let c_src = r#"
#include <stdint.h>
#include <sys/mman.h>

static const uint8_t enc_payload[] = {
    // RLE pairs representing: B8 A7 51 00 00 C3 -> (1,0xB8), (1,0xA7), (1,0x51), (2,0x00), (1,0xC3)
    // XOR-encoded with (uint8_t)(0x5A + idx * 7)
    0x5B, 0xD9, 0x69, 0xC8, 0x77, 0x2C, 0x86, 0x8B, 0x93, 0x5A
};

int run_unpacker(void) {
    uint8_t *buf = (uint8_t *)mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0x22, -1, 0);
    if (buf == MAP_FAILED) return -1;
    uint8_t tmp[16];
    for (int i = 0; i < (int)sizeof(enc_payload); i++) {
        tmp[i] = (uint8_t)(enc_payload[i] ^ (uint8_t)(0x5A + i * 7));
    }
    int out = 0;
    for (int i = 0; i < (int)sizeof(enc_payload); i += 2) {
        uint8_t cnt = tmp[i];
        uint8_t val = tmp[i + 1];
        for (uint8_t j = 0; j < cnt; j++) {
            buf[out++] = val;
        }
    }
    int (*oep)(void) = (int (*)(void))buf;
    return oep();
}

int main(void) {
    return run_unpacker() == 0x51A7 ? 0 : 1;
}
"#;
        std::fs::write(&src_path, c_src).expect("write C source");
        let status = Command::new("gcc")
            .args(["-O2", "-s", "-o"])
            .arg(&bin_path)
            .arg(&src_path)
            .status();
        let Ok(st) = status else {
            return; // gcc unavailable
        };
        assert!(st.success(), "gcc failed compiling ELF64 unpack holdout");

        // Verify native binary actually works first!
        let native_rc = Command::new(&bin_path).status().expect("run native");
        assert!(native_rc.success(), "native ELF64 unpacker failed");

        let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
        let src = zeus_core::ByteSource::from(bytes.clone());
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse ELF64");
        let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});

        // Locate run_unpacker or main by finding the function containing the encoded payload/mmap call.
        // Because the binary is stripped, main is passed to __libc_start_main or is the largest small user function.
        let mut target_va = None;
        for f in &analysis.functions {
            if f.name == "run_unpacker" || f.name == "main" {
                target_va = Some(f.start);
                break;
            }
        }
        if target_va.is_none() {
            // Find the function referencing mmap@plt (or containing the `syscall`/mmap call).
            for f in &analysis.functions {
                if let Some(entry_va) = analysis.layout.entry
                    && f.start != entry_va
                    && (f.end.saturating_sub(f.start)) >= 0x40
                    && (f.end.saturating_sub(f.start)) <= 0x400
                {
                    let cfg = UnpackConfig {
                        start_address: Some(f.start),
                        max_steps: 20_000,
                        ..Default::default()
                    };
                    if let Ok(r) = unpack_binary_via_emu(&analysis, &cfg)
                        && !r.wx_transitions.is_empty()
                    {
                        target_va = Some(f.start);
                        break;
                    }
                }
            }
        }
        let start = target_va.expect("found stripped ELF64 unpacker function");
        let cfg = UnpackConfig {
            start_address: Some(start),
            max_steps: 20_000,
            ..Default::default()
        };
        let unpacked = unpack_binary_via_emu(&analysis, &cfg).expect("unpack ELF64");
        assert_eq!(unpacked.status, UnpackStatus::Complete);
        assert_eq!(unpacked.unlifted_steps, 0);
        assert!(
            !unpacked.wx_transitions.is_empty(),
            "expected W^X transition on mmap RWX buffer"
        );
        let oep = unpacked.oep.expect("recovered OEP");
        let payload: Vec<u8> = (0..6u64)
            .map(|i| *unpacked.memory_overlay.get(&(oep + i)).unwrap_or(&0))
            .collect();
        assert_eq!(payload, vec![0xB8, 0xA7, 0x51, 0x00, 0x00, 0xC3]);
        assert_eq!(unpacked.return_value, 0x51A7);
        assert!(unpacked.anti_tamper_detections.is_empty());
    }
}
