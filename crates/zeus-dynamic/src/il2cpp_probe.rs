#![forbid(unsafe_code)]
//! Bounded `ZirEmulator` probe for `.init_array` / `__mod_init_func` / `.CRT$XCU`
//! runtime-decrypted `il2cpp_codegen_register` recovery.

use crate::{ZirEmulator, emulate_workspace_function_with_setup};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveredIl2CppRegistration {
    pub init_func_va: u64,
    pub code_registration_va: u64,
    pub metadata_registration_va: u64,
    pub ram_overlay: BTreeMap<u64, u8>,
    pub steps_executed: u64,
}

fn abi_two_arg_regs(arch: Architecture, format: &str) -> [&'static str; 2] {
    match (arch, format) {
        (Architecture::Arm64, _) => ["x0", "x1"],
        (Architecture::X86_64, "PE") => ["rcx", "rdx"],
        (Architecture::X86_64, _) => ["rdi", "rsi"],
        (Architecture::Arm, _) => ["r0", "r1"],
        (Architecture::RiscV64 | Architecture::RiscV32, _) => ["a0", "a1"],
        _ => ["x0", "x1"],
    }
}

fn read_word(bytes: &[u8], off: usize, width: usize, endian: Endian) -> Option<u64> {
    if width == 4 {
        let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(u64::from(match endian {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        }))
    } else {
        let raw: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(match endian {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        })
    }
}

fn collect_elf_rela_ptrs(analysis: &Analysis, ptr_bytes: usize) -> BTreeMap<u64, u64> {
    let mut out = BTreeMap::new();
    if analysis.layout.format != "ELF" || ptr_bytes != 8 {
        return out;
    }
    let payload = if analysis.layout.slice.is_empty() {
        &analysis.bytes[..]
    } else {
        analysis
            .bytes
            .get(analysis.layout.slice.clone())
            .unwrap_or(&analysis.bytes)
    };
    let base = analysis.layout.image_base.unwrap_or(0);
    for rel_sec in analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.name == ".rela.dyn")
    {
        for chunk in rel_sec
            .bytes(payload)
            .as_chunks::<24>()
            .0
            .iter()
            .take(100_000)
        {
            let r_off = u64::from_le_bytes(chunk[0..8].try_into().unwrap_or([0; 8]));
            let r_info = u64::from_le_bytes(chunk[8..16].try_into().unwrap_or([0; 8]));
            let r_type = r_info & 0xFFFF_FFFF;
            let r_addend = u64::from_le_bytes(chunk[16..24].try_into().unwrap_or([0; 8])) as i64;
            if matches!(r_type, 8 | 1027 | 37 | 1032) {
                let slot_va = base.saturating_add(r_off);
                let target_va = base.wrapping_add_signed(r_addend);
                out.insert(slot_va, target_va);
            }
        }
    }
    out
}

fn collect_init_constructors(analysis: &Analysis) -> Vec<u64> {
    let mut ctors = Vec::new();
    let ptr_bytes = usize::from(analysis.layout.bits / 8).clamp(4, 8);
    let endian = analysis.layout.endian;
    let payload = if analysis.layout.slice.is_empty() {
        &analysis.bytes[..]
    } else {
        analysis
            .bytes
            .get(analysis.layout.slice.clone())
            .unwrap_or(&analysis.bytes)
    };
    let rela_ptrs = collect_elf_rela_ptrs(analysis, ptr_bytes);
    let is_exec = |va: u64| va != 0 && analysis.layout.section(va).is_some_and(|s| s.executable);

    for sec in &analysis.layout.sections {
        if matches!(
            sec.name.as_str(),
            ".init_array" | ".ctors" | "__mod_init_func" | ".CRT$XCU"
        ) {
            let sbytes = sec.bytes(payload);
            let count = (sbytes.len() / ptr_bytes).min(64);
            for i in 0..count {
                let off = i * ptr_bytes;
                let slot_va = sec.address.saturating_add(off as u64);
                let mut raw = read_word(sbytes, off, ptr_bytes, endian).unwrap_or(0);
                if raw == 0
                    && let Some(&rel_va) = rela_ptrs.get(&slot_va)
                {
                    raw = rel_va;
                } else if analysis.layout.format == "Mach-O"
                    && analysis.layout.macho_chained_fixups.is_some()
                    && !is_exec(raw)
                    && let Some(base) = analysis.layout.image_base
                {
                    let cand = base.saturating_add(raw & ((1u64 << 36) - 1));
                    if is_exec(cand) {
                        raw = cand;
                    }
                } else if analysis.layout.format == "ELF"
                    && !is_exec(raw)
                    && let Some(base) = analysis.layout.image_base
                    && is_exec(base.saturating_add(raw))
                {
                    raw = base.saturating_add(raw);
                }
                if is_exec(raw) && !ctors.contains(&raw) {
                    ctors.push(raw);
                }
            }
        } else if sec.name == "__init_offsets" {
            let sbytes = sec.bytes(payload);
            let base = analysis.layout.image_base.unwrap_or(0);
            for chunk in sbytes.as_chunks::<4>().0.iter().take(64) {
                let rel = u32::from_le_bytes(*chunk);
                let cand = base.saturating_add(u64::from(rel));
                if is_exec(cand) && !ctors.contains(&cand) {
                    ctors.push(cand);
                }
            }
        }
    }

    // Fallback: named init/decrypt constructor symbols when section metadata was merged.
    for sym in &analysis.layout.symbols {
        if let Some(va) = sym.address
            && is_exec(va)
            && (sym.name.contains("il2cpp_init_decrypt")
                || sym.name.contains("il2cpp_codegen_init")
                || sym.name.contains("__GLOBAL__sub_I_"))
            && !ctors.contains(&va)
        {
            ctors.push(va);
        }
    }
    ctors
}

fn collect_register_stub_targets(
    primary: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
) -> Vec<u64> {
    let mut targets = Vec::new();
    let matches_reg = |name: &str| {
        let low = name.to_ascii_lowercase();
        low.contains("il2cpp_codegen_register")
            || low.contains("il2cppcodegenregistration")
            || low.contains("il2cpp_register_codegen")
    };
    for img in std::iter::once(primary).chain(extra.iter().copied()) {
        for sym in &img.layout.symbols {
            if matches_reg(&sym.name)
                && let Some(va) = sym.address
                && va != 0
                && !targets.contains(&va)
            {
                targets.push(va);
            }
        }
        for fn_item in &img.functions {
            if matches_reg(&fn_item.name) && !targets.contains(&fn_item.start) {
                targets.push(fn_item.start);
            }
        }
        for (&slot_va, name) in img
            .layout
            .elf_got_imports
            .iter()
            .chain(img.layout.macho_got_imports.iter())
        {
            if matches_reg(name) {
                if !targets.contains(&slot_va) {
                    targets.push(slot_va);
                }
                if let Some(&bound) = slot_bindings.get(&slot_va)
                    && !targets.contains(&bound)
                {
                    targets.push(bound);
                }
            }
        }
    }
    for (&stub, &redir) in stub_redirects {
        if targets.contains(&redir) && !targets.contains(&stub) {
            targets.push(stub);
        }
    }
    targets
}

/// Emulate `.init_array` / `__mod_init_func` / `.CRT$XCU` constructors via bounded `ZirEmulator`
/// execution to recover `Il2CppCodeRegistration`, `Il2CppMetadataRegistration`, and any
/// runtime-decrypted `.data` RAM overlay bytes.
pub fn recover_il2cpp_init_registration(
    primary: &Analysis,
    extra: &[&Analysis],
    slot_bindings: &BTreeMap<u64, u64>,
    stub_redirects: &BTreeMap<u64, u64>,
    max_steps: u64,
) -> Option<RecoveredIl2CppRegistration> {
    let ctors = collect_init_constructors(primary);
    if ctors.is_empty() {
        return None;
    }

    let stub_targets = collect_register_stub_targets(primary, extra, slot_bindings, stub_redirects);
    let ptr_bytes = usize::from(primary.layout.bits / 8).clamp(4, 8);
    let rela_ptrs = collect_elf_rela_ptrs(primary, ptr_bytes);
    let writable_relocs: Vec<(u64, [u8; 8])> = rela_ptrs
        .into_iter()
        .filter(|&(slot_va, _)| primary.layout.section(slot_va).is_some_and(|s| s.writable))
        .map(|(slot_va, target_va)| (slot_va, target_va.to_le_bytes()))
        .collect();
    let arg_regs = abi_two_arg_regs(primary.layout.architecture, primary.layout.format);
    let steps_cap = max_steps.clamp(1_000, 200_000);

    let mut best_overlay_only: Option<RecoveredIl2CppRegistration> = None;

    for init_va in ctors {
        #[derive(Default)]
        struct CaptureState {
            called: bool,
            code_reg: u64,
            meta_reg: u64,
            overlay: BTreeMap<u64, u8>,
        }
        let state = Arc::new(Mutex::new(CaptureState::default()));
        let reg0 = arg_regs[0];
        let reg1 = arg_regs[1];

        let res = emulate_workspace_function_with_setup(
            primary,
            extra,
            slot_bindings,
            stub_redirects,
            init_va,
            &BTreeMap::new(),
            &[],
            steps_cap,
            |emu: &mut ZirEmulator| {
                for &(slot_va, ref bytes) in &writable_relocs {
                    emu.write_memory(slot_va, bytes);
                }
                for &tgt in &stub_targets {
                    let st = Arc::clone(&state);
                    emu.register_call_stub(
                        tgt,
                        Arc::new(move |e| {
                            let c_va = e.get_reg(reg0);
                            let m_va = e.get_reg(reg1);
                            let snap = e.ram_overlay_snapshot();
                            if let Ok(mut guard) = st.lock() {
                                guard.called = true;
                                guard.code_reg = c_va;
                                guard.meta_reg = m_va;
                                guard.overlay = snap;
                            }
                            0
                        }),
                    );
                }
            },
        );

        let steps_executed = res.as_ref().map(|r| r.steps_executed).unwrap_or(0);
        let mut combined_overlay = BTreeMap::new();
        if let Ok(ref emu_res) = res {
            for (base, data) in &emu_res.written_ranges {
                for (i, &b) in data.iter().enumerate() {
                    combined_overlay.insert(base.saturating_add(i as u64), b);
                }
            }
        }

        if let Ok(guard) = state.lock()
            && guard.called
        {
            let mut merged = guard.overlay.clone();
            merged.extend(combined_overlay);
            return Some(RecoveredIl2CppRegistration {
                init_func_va: init_va,
                code_registration_va: guard.code_reg,
                metadata_registration_va: guard.meta_reg,
                ram_overlay: merged,
                steps_executed,
            });
        }

        if !combined_overlay.is_empty() && best_overlay_only.is_none() {
            best_overlay_only = Some(RecoveredIl2CppRegistration {
                init_func_va: init_va,
                code_registration_va: 0,
                metadata_registration_va: 0,
                ram_overlay: combined_overlay,
                steps_executed,
            });
        }
    }

    best_overlay_only
}
