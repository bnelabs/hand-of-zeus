#![forbid(unsafe_code)]
//! Offline-first symbol & debug-info resolver (`.dSYM`, ELF Build-ID `.debug`, PE `.pdb`).
//!
//! Strictly verifies binary `DebugIdentity` (Mach-O `LC_UUID`, ELF `NT_GNU_BUILD_ID`,
//! and PE RSDS CodeView GUID+Age) before importing symbols, function prototypes, or types.

use crate::analysis::Analysis;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeus_core::arch::{Layout, SymbolKind};
use zeus_core::read_bounded_file;
use zeus_formats::binary;
use zeus_formats::debuginfo::{parse_dwarf_from_layout, parse_pdb, pdb_identity};
use zeus_formats::demangle;
use zeus_types::importer::{dwarf_prototypes, embedded_dwarf_types, import_debug_info};
use zeus_types::{FunctionSignature, TypeLibrary, default_convention, normalize_symbol_name};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SymbolResolverConfig {
    pub search_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub allow_network: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedSymbol {
    pub address: u64,
    pub name: String,
    pub demangled: Option<String>,
    pub has_prototype: bool,
    pub source_kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymbolResolveReport {
    pub artifact_kind: Option<String>,
    pub artifact_path: Option<String>,
    pub matched_identity: Option<String>,
    pub network_used: bool,
    pub checked_candidates: usize,
    pub mismatched_artifacts: usize,
    pub resolved_count: usize,
    pub prototype_count: usize,
    pub type_count: usize,
    pub symbols: Vec<ResolvedSymbol>,
    #[serde(skip)]
    pub recovered_types: TypeLibrary,
    #[serde(skip)]
    pub address_prototypes: BTreeMap<u64, FunctionSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymbolApplyReport {
    pub renamed_count: usize,
    pub prototypes_imported: usize,
    pub types_imported: usize,
    pub applied: Vec<(u64, String)>,
}

fn clean_name(name: &str) -> &str {
    let bare = name.strip_prefix('_').unwrap_or(name);
    bare.split('@').next().unwrap_or(bare)
}

fn shift_address(addr: u64, slide: i64) -> Option<u64> {
    if slide >= 0 {
        addr.checked_add(slide as u64)
    } else {
        addr.checked_sub(slide.unsigned_abs())
    }
}

fn compute_slide(target: &Layout, artifact: &Layout) -> i64 {
    match (target.image_base, artifact.image_base) {
        (Some(t), Some(a)) => {
            (t as i128 - a as i128).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        }
        _ => 0,
    }
}

fn collect_candidate_files(
    dirs: &[PathBuf],
    max_depth: usize,
    predicate: &dyn Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<(PathBuf, usize)> = dirs
        .iter()
        .filter(|d| d.exists())
        .map(|d| (d.clone(), 0))
        .collect();

    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= 1024 {
            break;
        }
        if dir.is_file() {
            if seen.insert(dir.clone()) && predicate(&dir) {
                out.push(dir);
            }
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if p.is_file() && seen.insert(p.clone()) && predicate(&p) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn collect_macho_dsym_candidates(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        if dir.extension().and_then(|e| e.to_str()) == Some("dSYM") {
            let dwarf_dir = dir.join("Contents/Resources/DWARF");
            if let Ok(rd) = std::fs::read_dir(&dwarf_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file() && seen.insert(p.clone()) {
                        out.push(p);
                    }
                }
            }
        }
    }
    let scanned = collect_candidate_files(dirs, 5, &|p| {
        let s = p.to_string_lossy();
        s.contains(".dSYM/Contents/Resources/DWARF/")
            || s.contains(".dSYM\\Contents\\Resources\\DWARF\\")
            || p.extension().is_none()
            || matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("dwarf" | "macho" | "dylib")
            )
    });
    for p in scanned {
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

/// Search configured local directories (`allow_network: false` by default) for matching debug artifacts.
pub fn resolve_offline_symbols(
    analysis: &Analysis,
    cfg: &SymbolResolverConfig,
) -> Result<SymbolResolveReport, String> {
    let mut report = SymbolResolveReport {
        artifact_kind: None,
        artifact_path: None,
        matched_identity: None,
        network_used: false,
        checked_candidates: 0,
        mismatched_artifacts: 0,
        resolved_count: 0,
        prototype_count: 0,
        type_count: 0,
        symbols: Vec::new(),
        recovered_types: TypeLibrary::default(),
        address_prototypes: BTreeMap::new(),
    };

    if cfg.search_dirs.is_empty() {
        return Ok(report);
    }
    let id = &analysis.layout.debug_identity;
    let convention = default_convention(analysis.layout.architecture, analysis.layout.format);

    // 1. Mach-O `.dSYM` (matched strictly via `LC_UUID`)
    if let Some(target_uuid) = id.macho_uuid.as_deref() {
        let candidates = collect_macho_dsym_candidates(&cfg.search_dirs);
        for cand_path in candidates {
            let Ok(bytes) = read_bounded_file(&cand_path) else {
                continue;
            };
            let Ok(first_layout) = binary::parse(&bytes, None, None) else {
                continue;
            };
            if first_layout.format != "Mach-O" {
                continue;
            }
            let slice_count = first_layout.slices.len().max(1);
            let mut matched_layout = None;
            for slice_idx in 0..slice_count {
                let Ok(cand_layout) = binary::parse(&bytes, Some(slice_idx), None) else {
                    continue;
                };
                if cand_layout.debug_identity.macho_uuid.as_deref() == Some(target_uuid) {
                    matched_layout = Some(cand_layout);
                    break;
                }
            }
            report.checked_candidates += 1;
            let Some(cand_layout) = matched_layout else {
                if first_layout.debug_identity.macho_uuid.is_some() {
                    report.mismatched_artifacts += 1;
                }
                continue;
            };

            let slide = compute_slide(&analysis.layout, &cand_layout);
            let mut by_addr: BTreeMap<u64, ResolvedSymbol> = BTreeMap::new();

            if let Some(dwarf) = parse_dwarf_from_layout(&bytes, &cand_layout) {
                let types = embedded_dwarf_types(&dwarf);
                let protos = dwarf_prototypes(&dwarf, &types, convention);
                let _ = zeus_types::pack::merge(&mut report.recovered_types, types);

                for (addr, sig) in protos {
                    if let Some(shifted) = shift_address(addr, slide) {
                        report.address_prototypes.insert(shifted, sig);
                    }
                }
                for func in &dwarf.functions {
                    if let Some(shifted) = shift_address(func.low_pc, slide)
                        && !func.name.trim().is_empty()
                    {
                        if let Some(sig) = report.address_prototypes.get(&shifted) {
                            report
                                .recovered_types
                                .functions
                                .insert(clean_name(&func.name).to_owned(), sig.clone());
                        }
                        by_addr.insert(
                            shifted,
                            ResolvedSymbol {
                                address: shifted,
                                name: func.name.clone(),
                                demangled: func
                                    .demangled
                                    .clone()
                                    .or_else(|| demangle::demangle(&func.name)),
                                has_prototype: report.address_prototypes.contains_key(&shifted),
                                source_kind: "dSYM+DWARF".into(),
                            },
                        );
                    }
                }
            }
            for sym in &cand_layout.symbols {
                if sym.kind == SymbolKind::Function
                    && let Some(raw_addr) = sym.address
                    && let Some(shifted) = shift_address(raw_addr, slide)
                {
                    by_addr.entry(shifted).or_insert_with(|| ResolvedSymbol {
                        address: shifted,
                        name: sym.name.clone(),
                        demangled: demangle::demangle(&sym.name),
                        has_prototype: report.address_prototypes.contains_key(&shifted),
                        source_kind: "dSYM+Symtab".into(),
                    });
                }
            }

            report.artifact_kind = Some("Mach-O dSYM".into());
            report.artifact_path = Some(cand_path.display().to_string());
            report.matched_identity = Some(target_uuid.to_owned());
            report.symbols = by_addr.into_values().collect();
            report.resolved_count = report.symbols.len();
            report.prototype_count = report
                .address_prototypes
                .len()
                .max(report.recovered_types.functions.len());
            report.type_count = report.recovered_types.definitions.len();
            return Ok(report);
        }
    }

    // 2. ELF `.debug` (matched strictly via GNU Build-ID)
    if let Some(build_id) = id.elf_build_id.as_deref() {
        let mut candidates = Vec::new();
        if build_id.len() >= 4 {
            let (prefix, rest) = build_id.split_at(2);
            for dir in &cfg.search_dirs {
                let p1 = dir
                    .join(".build-id")
                    .join(prefix)
                    .join(format!("{rest}.debug"));
                let p2 = dir.join(prefix).join(format!("{rest}.debug"));
                if p1.is_file() {
                    candidates.push(p1);
                }
                if p2.is_file() {
                    candidates.push(p2);
                }
            }
        }
        candidates.extend(collect_candidate_files(&cfg.search_dirs, 4, &|p| {
            p.extension().and_then(|e| e.to_str()) == Some("debug")
        }));
        let mut seen = BTreeSet::new();
        for cand_path in candidates {
            if !seen.insert(cand_path.clone()) {
                continue;
            }
            let Ok(bytes) = read_bounded_file(&cand_path) else {
                continue;
            };
            let Ok(cand_layout) = binary::parse(&bytes, None, None) else {
                continue;
            };
            if cand_layout.format != "ELF" {
                continue;
            }
            report.checked_candidates += 1;
            if cand_layout.debug_identity.elf_build_id.as_deref() != Some(build_id) {
                if cand_layout.debug_identity.elf_build_id.is_some() {
                    report.mismatched_artifacts += 1;
                }
                continue;
            }

            let mut by_addr: BTreeMap<u64, ResolvedSymbol> = BTreeMap::new();
            if let Some(dwarf) = parse_dwarf_from_layout(&bytes, &cand_layout) {
                let types = embedded_dwarf_types(&dwarf);
                let protos = dwarf_prototypes(&dwarf, &types, convention);
                let _ = zeus_types::pack::merge(&mut report.recovered_types, types);
                for (addr, sig) in protos {
                    report.address_prototypes.insert(addr, sig);
                }
                for func in &dwarf.functions {
                    if !func.name.trim().is_empty() {
                        if let Some(sig) = report.address_prototypes.get(&func.low_pc) {
                            report
                                .recovered_types
                                .functions
                                .insert(clean_name(&func.name).to_owned(), sig.clone());
                        }
                        by_addr.insert(
                            func.low_pc,
                            ResolvedSymbol {
                                address: func.low_pc,
                                name: func.name.clone(),
                                demangled: func
                                    .demangled
                                    .clone()
                                    .or_else(|| demangle::demangle(&func.name)),
                                has_prototype: report.address_prototypes.contains_key(&func.low_pc),
                                source_kind: "ELF+DWARF".into(),
                            },
                        );
                    }
                }
            }
            for sym in &cand_layout.symbols {
                if sym.kind == SymbolKind::Function
                    && let Some(addr) = sym.address
                {
                    by_addr.entry(addr).or_insert_with(|| ResolvedSymbol {
                        address: addr,
                        name: sym.name.clone(),
                        demangled: demangle::demangle(&sym.name),
                        has_prototype: report.address_prototypes.contains_key(&addr),
                        source_kind: "ELF+Symtab".into(),
                    });
                }
            }

            report.artifact_kind = Some("ELF Build-ID debug".into());
            report.artifact_path = Some(cand_path.display().to_string());
            report.matched_identity = Some(build_id.to_owned());
            report.symbols = by_addr.into_values().collect();
            report.resolved_count = report.symbols.len();
            report.prototype_count = report
                .address_prototypes
                .len()
                .max(report.recovered_types.functions.len());
            report.type_count = report.recovered_types.definitions.len();
            return Ok(report);
        }
    }

    // 3. PE `.pdb` (matched strictly via RSDS GUID + Age)
    if let (Some(guid), Some(age)) = (id.pe_pdb_guid.as_deref(), id.pe_pdb_age) {
        let mut candidates = Vec::new();
        if let Some(pdb_raw) = id.pe_pdb_path.as_deref()
            && let Some(base_name) = Path::new(pdb_raw).file_name()
        {
            for dir in &cfg.search_dirs {
                let p1 = dir.join(base_name);
                let p2 = dir
                    .join(base_name)
                    .join(format!("{guid}{age:X}"))
                    .join(base_name);
                if p1.is_file() {
                    candidates.push(p1);
                }
                if p2.is_file() {
                    candidates.push(p2);
                }
            }
        }
        candidates.extend(collect_candidate_files(&cfg.search_dirs, 4, &|p| {
            p.extension().and_then(|e| e.to_str()) == Some("pdb")
        }));
        let mut seen = BTreeSet::new();
        let image_base = analysis.layout.image_base.unwrap_or(0);
        for cand_path in candidates {
            if !seen.insert(cand_path.clone()) {
                continue;
            }
            let Ok(bytes) = read_bounded_file(&cand_path) else {
                continue;
            };
            let Some((pdb_guid, pdb_age)) = pdb_identity(&bytes) else {
                continue;
            };
            report.checked_candidates += 1;
            if pdb_guid != guid || pdb_age != age {
                report.mismatched_artifacts += 1;
                continue;
            }
            let pdb_info = parse_pdb(&bytes)?;
            let mut imported = TypeLibrary::default();
            let _ = import_debug_info(&pdb_info, &mut imported);
            let _ = zeus_types::pack::merge(&mut report.recovered_types, imported);

            let mut by_addr: BTreeMap<u64, ResolvedSymbol> = BTreeMap::new();
            for func in &pdb_info.functions {
                if let Some(va) = image_base.checked_add(func.low_pc)
                    && !func.name.trim().is_empty()
                {
                    let has_proto = report.recovered_types.get_function(&func.name).is_some();
                    by_addr.insert(
                        va,
                        ResolvedSymbol {
                            address: va,
                            name: func.name.clone(),
                            demangled: func
                                .demangled
                                .clone()
                                .or_else(|| demangle::demangle(&func.name)),
                            has_prototype: has_proto,
                            source_kind: "PE+PDB".into(),
                        },
                    );
                }
            }
            report.artifact_kind = Some("PE PDB".into());
            report.artifact_path = Some(cand_path.display().to_string());
            report.matched_identity = Some(format!("{guid}:{age}"));
            report.symbols = by_addr.into_values().collect();
            report.resolved_count = report.symbols.len();
            report.prototype_count = report.recovered_types.functions.len();
            report.type_count = report.recovered_types.definitions.len();
            return Ok(report);
        }
    }

    Ok(report)
}

/// Apply resolved offline symbols onto `analysis` and merge recovered types/prototypes into `types`.
pub fn apply_resolved_symbols(
    analysis: &mut Analysis,
    types: &mut TypeLibrary,
    report: &SymbolResolveReport,
) -> SymbolApplyReport {
    let mut renamed = 0usize;
    let mut protos_imported = 0usize;
    let mut applied = Vec::new();
    let types_before = types.definitions.len();

    for (name, ty) in &report.recovered_types.definitions {
        types
            .definitions
            .entry(name.clone())
            .or_insert_with(|| ty.clone());
    }
    for (name, sig) in &report.recovered_types.functions {
        if !types.functions.contains_key(name) {
            protos_imported += 1;
        }
        types.functions.insert(name.clone(), sig.clone());
    }

    for sym in &report.symbols {
        let should_apply = analysis.function(sym.address).is_some_and(|f| {
            f.name != sym.name
                && (f.name.starts_with("sub_")
                    || f.name.starts_with("fn_")
                    || f.name.starts_with("func_")
                    || f.name.starts_with("__unnamed"))
        }) || analysis.symbol(sym.address).is_none();

        if should_apply {
            analysis.rename_symbol(sym.address, sym.name.clone());
            renamed += 1;
            applied.push((sym.address, sym.name.clone()));
        }
        if let Some(sig) = report.address_prototypes.get(&sym.address) {
            let norm = clean_name(normalize_symbol_name(&sym.name));
            if !types.functions.contains_key(norm) {
                protos_imported += 1;
            }
            types.functions.insert(norm.to_owned(), sig.clone());
            if norm != sym.name && !types.functions.contains_key(&sym.name) {
                types.functions.insert(sym.name.clone(), sig.clone());
            }
        }
    }

    SymbolApplyReport {
        renamed_count: renamed,
        prototypes_imported: protos_imported,
        types_imported: types.definitions.len().saturating_sub(types_before),
        applied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_macho_with_uuid(uuid: [u8; 16], include_symtab_fn: Option<(&str, u64)>) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        buf[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[8..12].copy_from_slice(&0_u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2_u32.to_le_bytes()); // MH_EXECUTE

        let has_sym = include_symtab_fn.is_some();
        let ncmds = if has_sym { 3u32 } else { 2u32 };
        let sizeofcmds: u32 = if has_sym { 24 + 152 + 24 } else { 24 + 152 };
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // LC_UUID at 32 (24B)
        buf[32..36].copy_from_slice(&0x1b_u32.to_le_bytes());
        buf[36..40].copy_from_slice(&24_u32.to_le_bytes());
        buf[40..56].copy_from_slice(&uuid);

        // LC_SEGMENT_64 __TEXT at 56 (72 + 80 = 152B)
        let seg = 56usize;
        buf[seg..seg + 4].copy_from_slice(&0x19_u32.to_le_bytes());
        buf[seg + 4..seg + 8].copy_from_slice(&152_u32.to_le_bytes());
        buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
        buf[seg + 24..seg + 32].copy_from_slice(&0x1_0000_0000_u64.to_le_bytes()); // vmaddr
        buf[seg + 32..seg + 40].copy_from_slice(&0x1000_u64.to_le_bytes()); // vmsize
        buf[seg + 48..seg + 56].copy_from_slice(&0x400_u64.to_le_bytes()); // filesize
        buf[seg + 60..seg + 64].copy_from_slice(&5_u32.to_le_bytes()); // initprot
        buf[seg + 64..seg + 68].copy_from_slice(&1_u32.to_le_bytes()); // nsects = 1
        // section __text at seg + 72
        let sec = seg + 72;
        buf[sec..sec + 6].copy_from_slice(b"__text");
        buf[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
        buf[sec + 32..sec + 40].copy_from_slice(&0x1_0000_0200_u64.to_le_bytes()); // addr
        buf[sec + 40..sec + 48].copy_from_slice(&16_u64.to_le_bytes()); // size
        buf[sec + 48..sec + 52].copy_from_slice(&0x200_u32.to_le_bytes()); // offset
        buf[sec + 64..sec + 68].copy_from_slice(&0x8000_0400_u32.to_le_bytes()); // PURE_INSTRUCTIONS
        // ARM64 ret at 0x200
        buf[0x200..0x204].copy_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]);

        if let Some((name, addr)) = include_symtab_fn {
            let symcmd = seg + 152;
            buf[symcmd..symcmd + 4].copy_from_slice(&2_u32.to_le_bytes()); // LC_SYMTAB
            buf[symcmd + 4..symcmd + 8].copy_from_slice(&24_u32.to_le_bytes());
            buf[symcmd + 8..symcmd + 12].copy_from_slice(&0x300_u32.to_le_bytes()); // symoff
            buf[symcmd + 12..symcmd + 16].copy_from_slice(&1_u32.to_le_bytes()); // nsyms
            buf[symcmd + 16..symcmd + 20].copy_from_slice(&0x340_u32.to_le_bytes()); // stroff
            buf[symcmd + 20..symcmd + 24].copy_from_slice(&64_u32.to_le_bytes()); // strsize

            // nlist_64 at 0x300
            buf[0x300..0x304].copy_from_slice(&1_u32.to_le_bytes()); // n_strx = 1
            buf[0x304] = 0x0f; // N_SECT | N_EXT
            buf[0x305] = 1; // section 1 (__text)
            buf[0x308..0x310].copy_from_slice(&addr.to_le_bytes());

            // strtab at 0x340
            buf[0x340] = 0;
            let nb = name.as_bytes();
            buf[0x341..0x341 + nb.len()].copy_from_slice(nb);
            buf[0x341 + nb.len()] = 0;
        }
        buf
    }

    #[test]
    fn offline_resolver_matches_macho_uuid_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let target_uuid = [0xAA; 16];
        let wrong_uuid = [0xBB; 16];

        let target_bytes = minimal_macho_with_uuid(target_uuid, None);
        let mut analysis = Analysis::analyze(target_bytes.into(), None, None).unwrap();
        analysis.define_code(0x1_0000_0200, 16, Some("sub_100000200".into()));

        // Put wrong-UUID dSYM and right-UUID dSYM
        let bad_dir = dir.path().join("bad.dSYM/Contents/Resources/DWARF");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(
            bad_dir.join("app"),
            minimal_macho_with_uuid(wrong_uuid, Some(("_wrong_fn", 0x1_0000_0200))),
        )
        .unwrap();

        let cfg_only_bad = SymbolResolverConfig {
            search_dirs: vec![dir.path().to_path_buf()],
            allow_network: false,
        };
        let miss = resolve_offline_symbols(&analysis, &cfg_only_bad).unwrap();
        assert_eq!(miss.resolved_count, 0);
        assert_eq!(miss.mismatched_artifacts, 1);
        assert!(!miss.network_used);

        let good_dir = dir.path().join("app.dSYM/Contents/Resources/DWARF");
        std::fs::create_dir_all(&good_dir).unwrap();
        std::fs::write(
            good_dir.join("app"),
            minimal_macho_with_uuid(target_uuid, Some(("_recovered_secret", 0x1_0000_0200))),
        )
        .unwrap();

        let hit = resolve_offline_symbols(&analysis, &cfg_only_bad).unwrap();
        assert!(!hit.network_used);
        assert_eq!(hit.resolved_count, 1, "{hit:?}");
        assert_eq!(hit.symbols[0].name, "_recovered_secret");

        let mut types = TypeLibrary::default();
        let applied = apply_resolved_symbols(&mut analysis, &mut types, &hit);
        assert_eq!(applied.renamed_count, 1);
        assert_eq!(
            analysis.function(0x1_0000_0200).unwrap().name,
            "_recovered_secret"
        );
    }

    #[test]
    fn offline_resolver_matches_elf_build_id_debug_file() {
        let dir = tempfile::tempdir().unwrap();
        let build_id = [0x12u8, 0x34, 0xab, 0xcd, 0xef, 0x01];
        let make_elf = |bid: [u8; 6], with_sym: Option<&str>| -> Vec<u8> {
            let mut elf = vec![0u8; 0x500];
            let shoff = 0x380usize;
            let shstr = b"\0.shstrtab\0.note.gnu.build-id\0.symtab\0.strtab\0.text\0";
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2; // ELF64
            elf[5] = 1; // LE
            elf[6] = 1;
            elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
            elf[18..20].copy_from_slice(&183_u16.to_le_bytes()); // EM_AARCH64
            elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
            elf[58..60].copy_from_slice(&64_u16.to_le_bytes());
            elf[60..62]
                .copy_from_slice(&(if with_sym.is_some() { 6u16 } else { 4u16 }).to_le_bytes());
            elf[62..64].copy_from_slice(&1_u16.to_le_bytes());

            // shstrtab at 0x100
            elf[0x100..0x100 + shstr.len()].copy_from_slice(shstr);
            // note at 0x160
            elf[0x160..0x164].copy_from_slice(&4_u32.to_le_bytes());
            elf[0x164..0x168].copy_from_slice(&6_u32.to_le_bytes());
            elf[0x168..0x16c].copy_from_slice(&3_u32.to_le_bytes());
            elf[0x16c..0x170].copy_from_slice(b"GNU\0");
            elf[0x170..0x176].copy_from_slice(&bid);

            let wr_sh = |buf: &mut [u8],
                         idx: usize,
                         name: u32,
                         ty: u32,
                         flg: u64,
                         addr: u64,
                         off: u64,
                         sz: u64,
                         link: u32,
                         ent: u64| {
                let b = shoff + idx * 64;
                buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
                buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
                buf[b + 8..b + 16].copy_from_slice(&flg.to_le_bytes());
                buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
                buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
                buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
                buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
                buf[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
            };
            wr_sh(&mut elf, 1, 1, 3, 0, 0, 0x100, shstr.len() as u64, 0, 0);
            wr_sh(&mut elf, 2, 11, 7, 2, 0x400200, 0x160, 24, 0, 0);
            wr_sh(&mut elf, 3, 46, 8, 6, 0x401000, 0, 0x20, 0, 0); // .text SHT_NOBITS (separate debug pattern)
            if let Some(sname) = with_sym {
                elf[0x200..0x200 + 24].fill(0);
                // entry 1: name_off=1, info=0x12 (GLOBAL FUNC), shndx=3, value=0x401000
                elf[0x218..0x21c].copy_from_slice(&1_u32.to_le_bytes());
                elf[0x21c] = 0x12;
                elf[0x21e..0x220].copy_from_slice(&3_u16.to_le_bytes());
                elf[0x220..0x228].copy_from_slice(&0x401000_u64.to_le_bytes());
                elf[0x260] = 0;
                elf[0x261..0x261 + sname.len()].copy_from_slice(sname.as_bytes());
                elf[0x261 + sname.len()] = 0;
                wr_sh(&mut elf, 4, 30, 2, 0, 0, 0x200, 48, 5, 24);
                wr_sh(&mut elf, 5, 38, 3, 0, 0, 0x260, 32, 0, 0);
            }
            elf
        };

        let target = make_elf(build_id, None);
        let analysis = Analysis::analyze(target.into(), None, None).unwrap();
        assert_eq!(
            analysis.layout.debug_identity.elf_build_id.as_deref(),
            Some("1234abcdef01")
        );

        let dbg_dir = dir.path().join(".build-id/12");
        std::fs::create_dir_all(&dbg_dir).unwrap();
        std::fs::write(
            dbg_dir.join("34abcdef01.debug"),
            make_elf(build_id, Some("elf_buildid_fn")),
        )
        .unwrap();

        let cfg = SymbolResolverConfig {
            search_dirs: vec![dir.path().to_path_buf()],
            allow_network: false,
        };
        let rep = resolve_offline_symbols(&analysis, &cfg).unwrap();
        assert_eq!(rep.resolved_count, 1, "{rep:?}");
        assert_eq!(rep.symbols[0].name, "elf_buildid_fn");
    }
}
