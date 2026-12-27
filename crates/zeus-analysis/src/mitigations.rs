//! Evidence-backed hardening mitigation detection (issue #26).
//!
//! The previous fingerprint lumped every indirect signal into a single
//! `CFI / PAC / CET` label driven by two byte patterns (`endbr64`, `paciasp`).
//! That produced false positives and misleading labels: PAC is an AArch64-only
//! concept, `endbr64` bytes can appear in data, and the label claimed CFI
//! without any CFI evidence.
//!
//! This module derives each mitigation from *format-declared evidence*:
//!
//! * ELF `NT_GNU_PROPERTY_TYPE_0` notes (`GNU_PROPERTY_X86_FEATURE_1_AND` →
//!   IBT / SHSTK; `GNU_PROPERTY_AARCH64_FEATURE_1_AND` → BTI / PAC) — what
//!   the linker actually recorded, per architecture.
//! * PE `DllCharacteristics` (DYNAMIC_BASE → ASLR, NX_COMPAT → DEP,
//!   GUARD_CF → CFG).
//! * `__cfi_*` / `__rust_cfi_*` symbols as direct CFI evidence.
//!
//! The raw byte patterns survive only as a clearly-labelled last-resort scan
//! for binaries whose note sections were lost (e.g. stripped overlays).

use zeus_core::arch::{Architecture, ElfNote, Layout};

/// `NT_GNU_PROPERTY_TYPE_0`.
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
/// `GNU_PROPERTY_X86_FEATURE_1_AND`.
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const X86_FEATURE_1_IBT: u32 = 1;
const X86_FEATURE_1_SHSTK: u32 = 2;
/// `GNU_PROPERTY_AARCH64_FEATURE_1_AND`.
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const AARCH64_FEATURE_1_BTI: u32 = 1;
const AARCH64_FEATURE_1_PAC: u32 = 2;

/// PE `DllCharacteristics` bits (winnt.h).
pub const PE_DLL_CHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub const PE_DLL_CHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
pub const PE_DLL_CHARACTERISTICS_GUARD_CF: u16 = 0x4000;

/// Mitigations declared by ELF `NT_GNU_PROPERTY` notes, per architecture.
///
/// The property note descriptor is a sequence of
/// `{ u32 pr_type; u32 pr_data_sz; u8 pr_data[pr_data_sz] }` entries padded to
/// 8-byte boundaries.
pub fn mitigations_from_elf_notes(notes: &[ElfNote], arch: Architecture) -> Vec<String> {
    let mut out = Vec::new();
    for note in notes {
        if note.note_type != NT_GNU_PROPERTY_TYPE_0 {
            continue;
        }
        let mut pos = 0usize;
        while pos + 8 <= note.desc.len() {
            let pr_type = u32::from_le_bytes(note.desc[pos..pos + 4].try_into().unwrap());
            let data_sz =
                u32::from_le_bytes(note.desc[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let data_start = pos + 8;
            let data_end = data_start.saturating_add(data_sz).min(note.desc.len());
            let data = &note.desc[data_start..data_end];
            let feature_word = || -> Option<u32> {
                if data.len() < 4 {
                    return None;
                }
                Some(u32::from_le_bytes(data[..4].try_into().unwrap()))
            };
            let is_x86 = matches!(arch, Architecture::X86 | Architecture::X86_64);
            let is_aarch64 = matches!(arch, Architecture::Arm64);
            if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND
                && is_x86
                && let Some(word) = feature_word()
            {
                if word & X86_FEATURE_1_IBT != 0 {
                    out.push("CET (IBT)".into());
                }
                if word & X86_FEATURE_1_SHSTK != 0 {
                    out.push("CET (SHSTK)".into());
                }
            } else if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND
                && is_aarch64
                && let Some(word) = feature_word()
            {
                if word & AARCH64_FEATURE_1_BTI != 0 {
                    out.push("BTI".into());
                }
                if word & AARCH64_FEATURE_1_PAC != 0 {
                    out.push("PAC".into());
                }
            }
            // Skip this property entry (data padded to 8 bytes).
            pos = data_start + data_sz.div_ceil(8) * 8;
            if pos <= data_start {
                break;
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// PIE / RELRO hardening declared by the ELF itself (`e_type`, PT_GNU_RELRO,
/// PT_INTERP, DT_BIND_NOW/DT_FLAGS/DT_FLAGS_1). Uses the same rules as
/// `iot rootfs-index` so the two engines never disagree (issue #15).
pub fn mitigations_from_elf_hardening(layout: &Layout) -> Vec<String> {
    let mut out = Vec::new();
    let et_dyn = layout.elf_e_type == Some(3);
    if et_dyn && (layout.elf_df1_pie || layout.elf_pt_interp) {
        out.push("PIE".into());
    }
    if layout.elf_has_relro {
        out.push(if layout.elf_bind_now {
            "Full RELRO".into()
        } else {
            "Partial RELRO".into()
        });
    }
    out
}

/// Mitigations declared by PE `DllCharacteristics`.
pub fn mitigations_from_pe_dll_characteristics(chars: u16) -> Vec<String> {
    let mut out = Vec::new();
    if chars & PE_DLL_CHARACTERISTICS_DYNAMIC_BASE != 0 {
        out.push("ASLR (Dynamic Base)".into());
    }
    if chars & PE_DLL_CHARACTERISTICS_NX_COMPAT != 0 {
        out.push("DEP (NX Compatible)".into());
    }
    if chars & PE_DLL_CHARACTERISTICS_GUARD_CF != 0 {
        out.push("CFG (Guard CF)".into());
    }
    out
}

/// Direct CFI evidence: Clang/Rust emit `__cfi_*` / `__rust_cfi_*` helper
/// symbols into the symbol table when control-flow integrity is enabled.
pub fn has_cfi_symbols(layout: &Layout) -> bool {
    layout
        .symbols
        .iter()
        .any(|s| s.name.starts_with("__cfi_") || s.name.contains("__rust_cfi"))
}

/// Last-resort code-pattern scan for binaries whose note sections were lost.
/// The label says it is a heuristic so consumers never mistake it for
/// linker-declared evidence.
pub fn mitigations_from_code_patterns(x86_endbr64: bool, arm64_paciasp: bool) -> Vec<String> {
    let mut out = Vec::new();
    if x86_endbr64 {
        out.push("CET (IBT, code scan)".into());
    }
    if arm64_paciasp {
        out.push("PAC (code scan)".into());
    }
    out
}

/// Full evidence-backed mitigation set for a parsed layout. `endbr64` /
/// `paciasp` byte patterns are only consulted when the format declares no
/// CET/PAC evidence of its own.
pub fn detect_mitigations(
    layout: &Layout,
    has_stack_chk: bool,
    x86_endbr64: bool,
    arm64_paciasp: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if has_stack_chk {
        out.push("Stack Canary".into());
    }
    let mut declared = if layout.format == "PE" {
        if let Some(chars) = layout.pe_dll_characteristics {
            mitigations_from_pe_dll_characteristics(chars)
        } else {
            Vec::new()
        }
    } else {
        let mut elf = mitigations_from_elf_notes(&layout.elf_notes, layout.architecture);
        elf.extend(mitigations_from_elf_hardening(layout));
        elf
    };
    if has_cfi_symbols(layout) {
        declared.push("CFI (__cfi_* symbols)".into());
    }
    declared.sort();
    declared.dedup();
    out.extend(declared);
    if out.is_empty() {
        out.extend(mitigations_from_code_patterns(x86_endbr64, arm64_paciasp));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Endian;

    fn note(pr_entries: &[(u32, &[u8])]) -> ElfNote {
        let mut desc = Vec::new();
        for (pr_type, data) in pr_entries {
            desc.extend_from_slice(&pr_type.to_le_bytes());
            desc.extend_from_slice(&(data.len() as u32).to_le_bytes());
            desc.extend_from_slice(data);
            while desc.len() % 8 != 0 {
                desc.push(0);
            }
        }
        ElfNote {
            name: "GNU".into(),
            note_type: NT_GNU_PROPERTY_TYPE_0,
            desc,
        }
    }

    fn word(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    #[test]
    fn x86_ibt_shstk_are_reported_separately() {
        let n = note(&[(GNU_PROPERTY_X86_FEATURE_1_AND, &word(3))]);
        let m = mitigations_from_elf_notes(&[n], Architecture::X86_64);
        assert_eq!(m, vec!["CET (IBT)", "CET (SHSTK)"]);
    }

    #[test]
    fn aarch64_pac_is_not_claimed_on_x86_and_vice_versa() {
        let n = note(&[(GNU_PROPERTY_AARCH64_FEATURE_1_AND, &word(2))]);
        let m = mitigations_from_elf_notes(std::slice::from_ref(&n), Architecture::X86_64);
        assert!(m.is_empty(), "{m:?}");
        let m = mitigations_from_elf_notes(std::slice::from_ref(&n), Architecture::Arm64);
        assert_eq!(m, vec!["PAC"]);
    }

    #[test]
    fn pe_dll_characteristics_map_to_named_mitigations() {
        let m = mitigations_from_pe_dll_characteristics(
            PE_DLL_CHARACTERISTICS_DYNAMIC_BASE
                | PE_DLL_CHARACTERISTICS_NX_COMPAT
                | PE_DLL_CHARACTERISTICS_GUARD_CF,
        );
        assert_eq!(m.len(), 3);
        assert!(m.contains(&"ASLR (Dynamic Base)".to_string()));
        assert!(m.contains(&"CFG (Guard CF)".to_string()));
        assert!(mitigations_from_pe_dll_characteristics(0).is_empty());
    }

    #[test]
    fn code_scan_label_is_marked_as_heuristic() {
        let m = mitigations_from_code_patterns(true, false);
        assert_eq!(m, vec!["CET (IBT, code scan)"]);
    }

    #[test]
    fn declared_evidence_suppresses_the_code_scan_fallback() {
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout
            .elf_notes
            .push(note(&[(GNU_PROPERTY_X86_FEATURE_1_AND, &word(1))]));
        let m = detect_mitigations(&layout, false, true, false);
        assert_eq!(m, vec!["CET (IBT)"]);
    }

    #[test]
    fn elf_hardening_reports_pie_and_relro_like_rootfs_index() {
        // ET_DYN + DF_1_PIE -> PIE (issue #15 rule: e_type==3 && (df1_pie || interp))
        let mut l = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        l.elf_e_type = Some(3);
        l.elf_df1_pie = true;
        assert_eq!(mitigations_from_elf_hardening(&l), vec!["PIE"]);
        // ET_DYN + PT_INTERP (toolchains without DF_1_PIE) -> PIE
        let mut l2 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        l2.elf_e_type = Some(3);
        l2.elf_pt_interp = true;
        assert_eq!(mitigations_from_elf_hardening(&l2), vec!["PIE"]);
        // ET_EXEC is never PIE even with an interpreter
        let mut l3 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        l3.elf_e_type = Some(2);
        l3.elf_pt_interp = true;
        assert!(mitigations_from_elf_hardening(&l3).is_empty());
        // RELRO full vs partial
        let mut l4 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        l4.elf_has_relro = true;
        assert_eq!(mitigations_from_elf_hardening(&l4), vec!["Partial RELRO"]);
        l4.elf_bind_now = true;
        assert_eq!(mitigations_from_elf_hardening(&l4), vec!["Full RELRO"]);
        // no evidence -> empty
        let l5 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        assert!(mitigations_from_elf_hardening(&l5).is_empty());
    }

    #[test]
    fn truncated_property_entries_do_not_panic() {
        let mut n = note(&[(GNU_PROPERTY_X86_FEATURE_1_AND, &word(1))]);
        n.desc.truncate(n.desc.len() - 2);
        let m = mitigations_from_elf_notes(&[n], Architecture::X86_64);
        let _ = m; // must not panic; partial evidence is acceptable
    }
}
