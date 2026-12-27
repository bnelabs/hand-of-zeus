#![forbid(unsafe_code)]

use super::*;

#[derive(Clone, Debug)]
pub(super) struct DataArena {
    pub(super) id: usize,
    pub(super) base_va: u64,
    pub(super) span_bytes: usize,
    pub(super) sections: Vec<ArenaSection>,
}

#[derive(Clone, Debug)]
pub(super) struct ArenaSection {
    pub(super) va: u64,
    pub(super) size: u64,
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(super) enum RelocTarget {
    Func(u64),
    Data { va: u64, addend: i64 },
    ImportFunc(String),
    ImportData(String),
}

pub(super) fn build_data_arenas(analysis: &Analysis) -> Vec<DataArena> {
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or_else(|| &analysis.bytes[..]);
    let allow_exec_literals = matches!(
        analysis.layout.architecture,
        Architecture::Arm | Architecture::Thumb
    );
    let mut secs: Vec<&Section> = analysis
        .layout
        .sections
        .iter()
        .filter(|s| {
            s.group != "__PAGEZERO"
                && s.size > 0
                && (!s.executable || allow_exec_literals)
                && !matches!(
                    s.name.as_str(),
                    "__eh_frame"
                        | ".eh_frame"
                        | "__unwind_info"
                        | ".eh_frame_hdr"
                        | ".gnu.hash"
                        | ".hash"
                        | ".dynsym"
                        | ".dynstr"
                        | ".gnu.version"
                        | ".gnu.version_d"
                        | ".gnu.version_r"
                        | ".rela.dyn"
                        | ".rela.plt"
                        | ".rel.dyn"
                        | ".rel.plt"
                        | ".note.gnu.build-id"
                        | ".note.gnu.property"
                        | ".note.ABI-tag"
                        | ".note.package"
                        | ".interp"
                        | ".shstrtab"
                        | ".strtab"
                        | ".symtab"
                        | ".gnu_debuglink"
                )
        })
        .collect();
    secs.sort_by_key(|s| s.address);

    let mut arenas: Vec<DataArena> = Vec::new();
    for sec in secs {
        let sec_end = sec.address.saturating_add(sec.size);
        let raw = sec.bytes(payload);
        let mut owned = Vec::new();
        if !raw.is_empty() && raw.iter().any(|&b| b != 0) {
            owned = raw.to_vec();
        }
        let sec_entry = ArenaSection {
            va: sec.address,
            size: sec.size,
            bytes: owned,
        };
        let aligned_start = sec.address & !0xFFF;
        if let Some(last) = arenas.last_mut() {
            let last_end = last.base_va.saturating_add(last.span_bytes as u64);
            let gap = sec.address.saturating_sub(last_end);
            let new_span = sec_end.saturating_sub(last.base_va).saturating_add(64);
            if gap <= MAX_ARENA_GAP && new_span <= MAX_ARENA_SPAN {
                last.span_bytes = usize::try_from(new_span).unwrap_or(last.span_bytes);
                last.sections.push(sec_entry);
                continue;
            }
        }
        let span = sec_end.saturating_sub(aligned_start).saturating_add(64);
        let span_bytes = usize::try_from(span)
            .unwrap_or(65536)
            .min(MAX_ARENA_SPAN as usize);
        arenas.push(DataArena {
            id: arenas.len(),
            base_va: aligned_start,
            span_bytes,
            sections: vec![sec_entry],
        });
    }
    arenas
}

pub(super) fn find_arena(arenas: &[DataArena], va: u64) -> Option<(usize, u64)> {
    for arena in arenas {
        let end = arena.base_va.saturating_add(arena.span_bytes as u64);
        if va >= arena.base_va
            && va <= end
            && arena
                .sections
                .iter()
                .any(|s| va >= s.va && va <= s.va.saturating_add(s.size))
        {
            return Some((arena.id, va - arena.base_va));
        }
    }
    None
}

pub(super) fn normalize_import_name(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    if let Some(stripped) = s.strip_prefix('_') {
        s = stripped;
    }
    s = s.split('$').next().unwrap_or(s);
    s.to_owned()
}

pub(super) fn is_known_data_import(norm: &str) -> bool {
    matches!(
        norm,
        "__stdinp"
            | "__stdoutp"
            | "__stderrp"
            | "stdin"
            | "stdout"
            | "stderr"
            | "__stack_chk_guard"
            | "_DefaultRuneLocale"
            | "optarg"
            | "optind"
            | "opterr"
            | "optopt"
    )
}

pub(super) fn collect_relocations(
    analysis: &Analysis,
    arenas: &[DataArena],
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    used_imports: &mut BTreeSet<String>,
    used_got_data: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
) -> BTreeMap<u64, RelocTarget> {
    let mut relocs = BTreeMap::new();
    let bytes = &analysis.bytes[..];
    let layout = &analysis.layout;

    // 1. Mach-O chained fixups
    if layout.format == "Mach-O" {
        for entry in macho_chained_fixup_entries(bytes, layout) {
            match entry.target {
                MachoFixupTarget::Rebase(target_va) => {
                    if func_metas.contains_key(&target_va) {
                        relocs.insert(entry.slot_va, RelocTarget::Func(target_va));
                    } else if find_arena(arenas, target_va).is_some() {
                        relocs.insert(
                            entry.slot_va,
                            RelocTarget::Data {
                                va: target_va,
                                addend: 0,
                            },
                        );
                    }
                }
                MachoFixupTarget::Bind { symbol, addend } => {
                    let norm = normalize_import_name(&symbol);
                    if is_known_data_import(&norm) {
                        used_got_data.insert(norm.clone());
                        relocs.insert(entry.slot_va, RelocTarget::ImportData(norm));
                    } else {
                        let _ = addend;
                        used_imports.insert(norm.clone());
                        relocs.insert(entry.slot_va, RelocTarget::ImportFunc(norm));
                    }
                }
            }
        }
        for (&slot_va, sym) in &layout.macho_got_imports {
            if relocs.contains_key(&slot_va) {
                continue;
            }
            let norm = normalize_import_name(sym);
            if is_known_data_import(&norm) {
                used_got_data.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportData(norm));
            } else {
                used_imports.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportFunc(norm));
            }
        }
        // Fallback for non-chained Mach-O binaries: scan pointer-aligned data slots
        if layout.macho_chained_fixups.is_none() && layout.bits == 64 {
            let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
            for sec in &layout.sections {
                if sec.executable || sec.group == "__PAGEZERO" || sec.name.contains("got") {
                    continue;
                }
                let raw = sec.bytes(payload);
                for (i, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
                    let slot_va = sec.address + (i as u64) * 8;
                    if relocs.contains_key(&slot_va) {
                        continue;
                    }
                    let word = match layout.endian {
                        Endian::Little => u64::from_le_bytes(*chunk),
                        Endian::Big => u64::from_be_bytes(*chunk),
                    };
                    if func_metas.contains_key(&word) {
                        relocs.insert(slot_va, RelocTarget::Func(word));
                    } else if word >= 0x1_0000_0000 && find_arena(arenas, word).is_some() {
                        relocs.insert(
                            slot_va,
                            RelocTarget::Data {
                                va: word,
                                addend: 0,
                            },
                        );
                    }
                }
            }
        }
    }

    // 2. ELF GOT imports & relative relocations
    if layout.format == "ELF" {
        for (&slot_va, sym) in &layout.elf_got_imports {
            let norm = normalize_import_name(sym);
            if is_known_data_import(&norm) {
                used_got_data.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportData(norm));
            } else {
                used_imports.insert(norm.clone());
                relocs.insert(slot_va, RelocTarget::ImportFunc(norm));
            }
        }
        let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
        let wide = layout.bits == 64;
        for rel_sec in layout
            .sections
            .iter()
            .filter(|s| matches!(s.name.as_str(), ".rela.dyn" | ".rel.dyn"))
        {
            let is_rela = rel_sec.name == ".rela.dyn";
            let stride = if wide {
                if is_rela { 24 } else { 16 }
            } else if is_rela {
                12
            } else {
                8
            };
            for chunk in rel_sec.bytes(payload).chunks_exact(stride).take(100_000) {
                let r_offset = read_word_endian(chunk, 0, layout.bits, layout.endian).unwrap_or(0);
                let r_info =
                    read_word_endian(chunk, if wide { 8 } else { 4 }, layout.bits, layout.endian)
                        .unwrap_or(0);
                let r_type = if wide {
                    r_info & 0xFFFF_FFFF
                } else {
                    r_info & 0xFF
                };
                let is_rel = match layout.architecture {
                    Architecture::X86_64 => matches!(r_type, 8 | 37),
                    Architecture::Arm64 => matches!(r_type, 1027 | 1032),
                    Architecture::Arm => r_type == 23,
                    Architecture::X86 => matches!(r_type, 8 | 42),
                    _ => matches!(r_type, 8 | 1027),
                };
                if !is_rel {
                    continue;
                }
                let target_va = if is_rela {
                    let addend = read_word_endian(
                        chunk,
                        if wide { 16 } else { 8 },
                        layout.bits,
                        layout.endian,
                    )
                    .unwrap_or(0);
                    layout.image_base.unwrap_or(0).wrapping_add(addend)
                } else {
                    0
                };
                if func_metas.contains_key(&target_va) {
                    relocs.insert(r_offset, RelocTarget::Func(target_va));
                } else if target_va != 0 && find_arena(arenas, target_va).is_some() {
                    relocs.insert(
                        r_offset,
                        RelocTarget::Data {
                            va: target_va,
                            addend: 0,
                        },
                    );
                }
            }
        }
    }

    let _ = unresolved_imports;
    relocs
}

pub(super) fn read_word_endian(buf: &[u8], off: usize, bits: u8, endian: Endian) -> Option<u64> {
    if bits == 64 {
        let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
        Some(match endian {
            Endian::Big => u64::from_be_bytes(bytes),
            Endian::Little => u64::from_le_bytes(bytes),
        })
    } else {
        let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
        Some(u64::from(match endian {
            Endian::Big => u32::from_be_bytes(bytes),
            Endian::Little => u32::from_le_bytes(bytes),
        }))
    }
}

pub(super) fn write_native_globals_to<W: IoWrite>(
    arenas: &[DataArena],
    relocs: &BTreeMap<u64, RelocTarget>,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    w: &mut W,
) -> std::io::Result<String> {
    let mut h = String::new();
    writeln!(h, "#ifndef HOZ_GLOBALS_H").ok();
    writeln!(h, "#define HOZ_GLOBALS_H").ok();
    writeln!(h, "#include \"hoz_runtime.h\"\n").ok();
    for a in arenas {
        writeln!(h, "extern uint8_t hoz_arena_{}[{}];", a.id, a.span_bytes).ok();
    }
    writeln!(h, "void hoz_init_globals(void);").ok();
    writeln!(h, "#endif /* HOZ_GLOBALS_H */").ok();

    writeln!(w, "#include \"hoz_globals.h\"")?;
    writeln!(w, "#include \"hoz_imports.h\"\n")?;
    for meta in func_metas.values() {
        writeln!(w, "extern {};", format_c_prototype(meta))?;
    }
    writeln!(w)?;
    for a in arenas {
        writeln!(
            w,
            "_Alignas(16) uint8_t hoz_arena_{}[{}];",
            a.id, a.span_bytes
        )?;
    }

    // Emit compact non-zero byte arrays per section directly to writer.
    let mut init_stmts = Vec::new();
    for a in arenas {
        for (sidx, sec) in a.sections.iter().enumerate() {
            if sec.bytes.is_empty() {
                continue;
            }
            let base_off = sec.va - a.base_va;
            let mut pos = 0usize;
            let mut chunk_idx = 0usize;
            while pos < sec.bytes.len() {
                while pos < sec.bytes.len() && sec.bytes[pos] == 0 {
                    pos += 1;
                }
                if pos >= sec.bytes.len() {
                    break;
                }
                let start = pos;
                while pos < sec.bytes.len() {
                    if sec.bytes[pos] == 0 {
                        let zstart = pos;
                        while pos < sec.bytes.len() && sec.bytes[pos] == 0 && pos - zstart < 64 {
                            pos += 1;
                        }
                        if pos - zstart >= 64 {
                            pos = zstart;
                            break;
                        }
                    } else {
                        pos += 1;
                    }
                }
                let end = pos;
                let arr_name = format!("hoz_init_a{}_s{}_{}", a.id, sidx, chunk_idx);
                chunk_idx += 1;
                write!(w, "static const uint8_t {arr_name}[{}] = {{", end - start)?;
                for (i, b) in sec.bytes[start..end].iter().enumerate() {
                    if i.is_multiple_of(16) {
                        w.write_all(b"\n    ")?;
                    }
                    write!(w, "0x{b:02X},")?;
                }
                w.write_all(b"\n};\n")?;
                let dst_off = base_off + start as u64;
                init_stmts.push(format!(
                    "    memcpy(hoz_arena_{} + 0x{dst_off:X}ULL, {arr_name}, sizeof({arr_name}));",
                    a.id
                ));
            }
        }
    }

    writeln!(w, "\nvoid hoz_init_globals(void) {{")?;
    writeln!(w, "    hoz_init_got_data();")?;
    for stmt in init_stmts {
        writeln!(w, "{stmt}")?;
    }
    for (&slot_va, target) in relocs {
        let Some((slot_aid, slot_off)) = find_arena(arenas, slot_va) else {
            continue;
        };
        let dst_expr = format!("(uintptr_t)(hoz_arena_{slot_aid} + 0x{slot_off:X}ULL)");
        let val_expr = match target {
            RelocTarget::Func(fva) => {
                if let Some(meta) = func_metas.get(fva) {
                    format!("(uint64_t)(uintptr_t)(&{})", meta.c_name)
                } else {
                    continue;
                }
            }
            RelocTarget::Data { va, addend } => {
                let eff = va.wrapping_add_signed(*addend);
                if let Some((taid, toff)) = find_arena(arenas, eff) {
                    format!("(uint64_t)(uintptr_t)(hoz_arena_{taid} + 0x{toff:X}ULL)")
                } else {
                    continue;
                }
            }
            RelocTarget::ImportData(norm) => {
                format!("(uint64_t)(uintptr_t)(&hoz_got_{})", sanitize_c_ident(norm))
            }
            RelocTarget::ImportFunc(norm) => {
                format!("(uint64_t)(uintptr_t)(&hoz_imp_{})", sanitize_c_ident(norm))
            }
        };
        writeln!(w, "    hoz_store_u64({dst_expr}, {val_expr});")?;
    }
    writeln!(w, "}}")?;
    Ok(h)
}

pub(super) fn generate_wasm_globals(
    analysis: &Analysis,
    wasm: &WasmModuleInfo,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
) -> (String, String) {
    let mem_count = wasm.memories.len().max(1);
    let global_count = wasm.globals.len().max(1);

    let mut h = String::new();
    writeln!(h, "#ifndef HOZ_GLOBALS_H").ok();
    writeln!(h, "#define HOZ_GLOBALS_H").ok();
    writeln!(h, "#include \"hoz_runtime.h\"\n").ok();
    for m in 0..mem_count {
        let pages = wasm.memories.get(m).map_or(1, |mem| mem.min_pages.max(1)) as usize;
        let bytes = pages * 65536;
        writeln!(h, "extern uint8_t hoz_wasm_mem{m}[{bytes}];").ok();
        writeln!(h, "extern uint32_t hoz_wasm_mem{m}_pages;").ok();
    }
    writeln!(h, "extern uint64_t hoz_wasm_globals[{global_count}];").ok();
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        let len = tbl.entries.len().max(1);
        writeln!(h, "extern uint64_t hoz_wasm_table_{tidx}[{len}];").ok();
    }
    writeln!(
        h,
        "uint64_t hoz_wasm_mem_load(uint32_t ea, uint32_t bytes, uint32_t mem_idx);"
    )
    .ok();
    writeln!(
        h,
        "void hoz_wasm_mem_store(uint32_t ea, uint64_t val, uint32_t bytes, uint32_t mem_idx);"
    )
    .ok();
    writeln!(h, "uint64_t hoz_wasm_memory_size(uint32_t mem_idx);").ok();
    writeln!(
        h,
        "uint64_t hoz_wasm_memory_grow(uint32_t delta, uint32_t mem_idx);"
    )
    .ok();
    writeln!(h, "void hoz_wasm_memory_copy(uint32_t dst, uint32_t src, uint32_t len, uint32_t dm, uint32_t sm);").ok();
    writeln!(
        h,
        "void hoz_wasm_memory_fill(uint32_t dst, uint32_t val, uint32_t len, uint32_t m);"
    )
    .ok();
    writeln!(h, "void hoz_init_globals(void);").ok();
    writeln!(h, "#endif /* HOZ_GLOBALS_H */").ok();

    let mut c = String::new();
    writeln!(c, "#include \"hoz_globals.h\"\n").ok();
    for meta in func_metas.values() {
        writeln!(c, "extern {};", format_c_prototype(meta)).ok();
    }
    c.push('\n');
    for m in 0..mem_count {
        let pages = wasm.memories.get(m).map_or(1, |mem| mem.min_pages.max(1)) as usize;
        writeln!(
            c,
            "_Alignas(16) uint8_t hoz_wasm_mem{m}[{}];",
            pages * 65536
        )
        .ok();
        writeln!(c, "uint32_t hoz_wasm_mem{m}_pages = {pages}u;").ok();
    }
    writeln!(c, "uint64_t hoz_wasm_globals[{global_count}];").ok();
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        let len = tbl.entries.len().max(1);
        writeln!(c, "uint64_t hoz_wasm_table_{tidx}[{len}];").ok();
    }

    writeln!(
        c,
        "\nstatic uint8_t *hoz_wasm_mem_ptr(uint32_t mem_idx) {{\n    switch (mem_idx) {{"
    )
    .ok();
    for m in 0..mem_count {
        writeln!(c, "        case {m}u: return hoz_wasm_mem{m};").ok();
    }
    writeln!(c, "        default: return hoz_wasm_mem0;\n    }}\n}}").ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_mem_load(uint32_t ea, uint32_t bytes, uint32_t mem_idx) {{\n    uint8_t *base = hoz_wasm_mem_ptr(mem_idx);\n    switch (bytes) {{\n        case 1u: return hoz_load_u8((uintptr_t)(base + ea));\n        case 2u: return hoz_load_u16((uintptr_t)(base + ea));\n        case 4u: return hoz_load_u32((uintptr_t)(base + ea));\n        default: return hoz_load_u64((uintptr_t)(base + ea));\n    }}\n}}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_mem_store(uint32_t ea, uint64_t val, uint32_t bytes, uint32_t mem_idx) {{\n    uint8_t *base = hoz_wasm_mem_ptr(mem_idx);\n    switch (bytes) {{\n        case 1u: hoz_store_u8((uintptr_t)(base + ea), val); break;\n        case 2u: hoz_store_u16((uintptr_t)(base + ea), val); break;\n        case 4u: hoz_store_u32((uintptr_t)(base + ea), val); break;\n        default: hoz_store_u64((uintptr_t)(base + ea), val); break;\n    }}\n}}"
    )
    .ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_memory_size(uint32_t mem_idx) {{ return (mem_idx == 0u) ? (uint64_t)hoz_wasm_mem0_pages : 1ULL; }}"
    )
    .ok();
    writeln!(
        c,
        "uint64_t hoz_wasm_memory_grow(uint32_t delta, uint32_t mem_idx) {{ (void)delta; (void)mem_idx; return (uint64_t)(int64_t)-1; }}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_memory_copy(uint32_t dst, uint32_t src, uint32_t len, uint32_t dm, uint32_t sm) {{ memmove(hoz_wasm_mem_ptr(dm) + dst, hoz_wasm_mem_ptr(sm) + src, len); }}"
    )
    .ok();
    writeln!(
        c,
        "void hoz_wasm_memory_fill(uint32_t dst, uint32_t val, uint32_t len, uint32_t m) {{ memset(hoz_wasm_mem_ptr(m) + dst, (int)(val & 0xFFu), len); }}"
    )
    .ok();

    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or_else(|| &analysis.bytes[..]);
    let mut data_inits = Vec::new();
    for (sidx, sec) in analysis.layout.sections.iter().enumerate() {
        if !sec.name.starts_with(".data") || sec.executable {
            continue;
        }
        let raw = sec.bytes(payload);
        if raw.is_empty() {
            continue;
        }
        let arr = format!("hoz_wasm_data_{sidx}");
        write!(c, "static const uint8_t {arr}[{}] = {{", raw.len()).ok();
        for (i, b) in raw.iter().enumerate() {
            if i % 16 == 0 {
                c.push_str("\n    ");
            }
            let _ = write!(c, "0x{b:02X},");
        }
        c.push_str("\n};\n");
        data_inits.push(format!(
            "    memcpy(hoz_wasm_mem0 + 0x{:X}ULL, {arr}, sizeof({arr}));",
            sec.address
        ));
    }

    writeln!(c, "\nvoid hoz_init_globals(void) {{").ok();
    for stmt in data_inits {
        writeln!(c, "{stmt}").ok();
    }
    for (gidx, g) in wasm.globals.iter().enumerate() {
        writeln!(c, "    hoz_wasm_globals[{gidx}] = 0x{:X}ULL;", g.init_value).ok();
    }
    for (tidx, tbl) in wasm.tables.iter().enumerate() {
        for (slot, entry) in tbl.entries.iter().enumerate() {
            if let Some(fidx) = *entry
                && let Some(va) = wasm.func_va(fidx)
                && let Some(meta) = func_metas.get(&va)
            {
                writeln!(
                    c,
                    "    hoz_wasm_table_{tidx}[{slot}] = (uint64_t)(uintptr_t)(&{});",
                    meta.c_name
                )
                .ok();
            }
        }
    }
    writeln!(c, "}}").ok();
    (h, c)
}

pub(super) fn generate_imports_h(
    used_imports: &BTreeSet<String>,
    used_got_data: &BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
) -> String {
    let mut s = String::new();
    writeln!(s, "#ifndef HOZ_IMPORTS_H").ok();
    writeln!(s, "#define HOZ_IMPORTS_H").ok();
    writeln!(s, "#include \"hoz_runtime.h\"").ok();
    writeln!(s, "#include <stdio.h>").ok();
    writeln!(s, "#include <ctype.h>").ok();
    writeln!(s, "#include <errno.h>\n").ok();

    let all_got_data = [
        "__stdinp",
        "__stdoutp",
        "__stderrp",
        "stdin",
        "stdout",
        "stderr",
        "__stack_chk_guard",
    ];
    for name in used_got_data {
        let ident = sanitize_c_ident(name);
        writeln!(s, "static uint64_t hoz_got_{ident} = 0ULL;").ok();
        if !all_got_data.contains(&name.as_str()) {
            unresolved_imports.insert(name.clone());
        }
    }
    writeln!(s, "static inline void hoz_init_got_data(void) {{").ok();
    for name in used_got_data {
        let ident = sanitize_c_ident(name);
        match name.as_str() {
            "__stdinp" | "stdin" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stdin;").ok();
            }
            "__stdoutp" | "stdout" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stdout;").ok();
            }
            "__stderrp" | "stderr" => {
                writeln!(s, "    hoz_got_{ident} = (uint64_t)(uintptr_t)stderr;").ok();
            }
            "__stack_chk_guard" => {
                writeln!(s, "    hoz_got_{ident} = 0x5A5A5A5A5A5A5A5AULL;").ok();
            }
            _ => {}
        }
    }
    writeln!(s, "}}\n").ok();
    s.push_str(
        r#"static inline int hoz_darwin_vfmt(char *dst, size_t cap, FILE *fp, const char *fmt, uintptr_t sp0) {
    if (!fmt) return 0;
    size_t slot = 0;
    size_t pos = 0;
    size_t total = 0;
    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            char ch = *p++;
            if (fp) { fputc((unsigned char)ch, fp); }
            else if (dst && pos + 1 < cap) { dst[pos++] = ch; }
            total++;
            continue;
        }
        const char *start = p++;
        if (*p == '%') {
            p++;
            if (fp) { fputc('%', fp); }
            else if (dst && pos + 1 < cap) { dst[pos++] = '%'; }
            total++;
            continue;
        }
        int has_star_w = 0, w_val = 0, has_star_p = 0, p_val = 0;
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') p++;
        if (*p == '*') {
            p++;
            has_star_w = 1;
            w_val = (int)(int32_t)(uint32_t)hoz_load_u64(sp0 + slot * 8);
            slot++;
        } else {
            while (*p >= '0' && *p <= '9') p++;
        }
        if (*p == '.') {
            p++;
            if (*p == '*') {
                p++;
                has_star_p = 1;
                p_val = (int)(int32_t)(uint32_t)hoz_load_u64(sp0 + slot * 8);
                slot++;
            } else {
                while (*p >= '0' && *p <= '9') p++;
            }
        }
        int len_kind = 0; /* 1=ll/l/z/j/t */
        if (*p == 'l') {
            p++; len_kind = 1;
            if (*p == 'l') p++;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        } else if (*p == 'z' || *p == 'j' || *p == 't') {
            p++; len_kind = 1;
        }
        char conv = *p;
        if (!conv) break;
        p++;
        char spec[64];
        size_t slen = (size_t)(p - start);
        if (slen >= sizeof(spec)) slen = sizeof(spec) - 1;
        memcpy(spec, start, slen);
        spec[slen] = '\0';
        uint64_t val = hoz_load_u64(sp0 + slot * 8);
        slot++;
        if (conv == 's' && !has_star_w && !has_star_p && slen == 2) {
            const char *sv = (const char *)(uintptr_t)val;
            if (!sv) sv = "(null)";
            size_t n = strlen(sv);
            if (fp) { fputs(sv, fp); }
            else if (dst && pos + 1 < cap) {
                size_t copy_n = n < (cap - 1 - pos) ? n : (cap - 1 - pos);
                memcpy(dst + pos, sv, copy_n);
                pos += copy_n;
            }
            total += n;
            continue;
        }
        char buf[1024];
        int written = 0;
        if (conv == 's') {
            const char *sv = (const char *)(uintptr_t)val;
            if (!sv) sv = "(null)";
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, sv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, sv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, sv);
            else written = snprintf(buf, sizeof(buf), spec, sv);
        } else if (conv == 'p') {
            void *pv = (void *)(uintptr_t)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, pv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, pv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, pv);
            else written = snprintf(buf, sizeof(buf), spec, pv);
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            double dv = hoz_f64_from_bits(val);
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, dv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, dv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, dv);
            else written = snprintf(buf, sizeof(buf), spec, dv);
        } else if (conv == 'd' || conv == 'i') {
            if (len_kind) {
                long long iv = (long long)(int64_t)val;
                if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, iv);
                else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, iv);
                else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, iv);
                else written = snprintf(buf, sizeof(buf), spec, iv);
            } else {
                int iv = (int)(int32_t)(uint32_t)val;
                if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, iv);
                else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, iv);
                else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, iv);
                else written = snprintf(buf, sizeof(buf), spec, iv);
            }
        } else if (len_kind) {
            unsigned long long uv = (unsigned long long)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, uv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, uv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, uv);
            else written = snprintf(buf, sizeof(buf), spec, uv);
        } else {
            unsigned int uv = (unsigned int)(uint32_t)val;
            if (has_star_w && has_star_p) written = snprintf(buf, sizeof(buf), spec, w_val, p_val, uv);
            else if (has_star_w) written = snprintf(buf, sizeof(buf), spec, w_val, uv);
            else if (has_star_p) written = snprintf(buf, sizeof(buf), spec, p_val, uv);
            else written = snprintf(buf, sizeof(buf), spec, uv);
        }
        if (written > 0) {
            size_t n = (size_t)written < sizeof(buf) ? (size_t)written : sizeof(buf) - 1;
            if (fp) { fwrite(buf, 1, n, fp); }
            else if (dst && pos + 1 < cap) {
                size_t copy_n = n < (cap - 1 - pos) ? n : (cap - 1 - pos);
                memcpy(dst + pos, buf, copy_n);
                pos += copy_n;
            }
            total += n;
        }
    }
    if (dst && cap > 0) dst[pos] = '\0';
    return (int)total;
}
static inline int hoz_darwin_printf(const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(NULL, 0, stdout, fmt, sp0); }
static inline int hoz_darwin_fprintf(FILE *fp, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(NULL, 0, fp, fmt, sp0); }
static inline int hoz_darwin_sprintf(char *dst, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(dst, (size_t)1048576, NULL, fmt, sp0); }
static inline int hoz_darwin_snprintf(char *dst, size_t cap, const char *fmt, uintptr_t sp0) { return hoz_darwin_vfmt(dst, cap, NULL, fmt, sp0); }

"#,
    );

    for name in used_imports {
        let ident = sanitize_c_ident(name);
        if let Some(body) = standard_import_wrapper(&ident, name) {
            writeln!(s, "{body}").ok();
        } else {
            unresolved_imports.insert(name.clone());
            writeln!(
                s,
                "static inline uint64_t hoz_imp_{ident}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {{\n    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;\n    return 0ULL;\n}}"
            )
            .ok();
        }
    }
    writeln!(s, "#endif /* HOZ_IMPORTS_H */").ok();
    s
}

pub(super) fn standard_import_arity(norm: &str) -> Option<usize> {
    Some(match norm {
        "getchar"
        | "abort"
        | "__stack_chk_fail"
        | "__stack_chk_fail_local"
        | "__chk_fail"
        | "__error"
        | "__errno_location" => 0,
        "puts" | "putchar" | "fgetc" | "getc" | "fclose" | "fflush" | "feof" | "ferror"
        | "strlen" | "atoi" | "atol" | "atoll" | "malloc" | "free" | "exit" | "_exit" | "_Exit"
        | "tolower" | "__tolower" | "toupper" | "__toupper" | "isalpha" | "isdigit" | "isspace"
        | "sin" | "cos" | "sqrt" | "floor" | "ceil" | "fabs" => 1,
        "fputs" | "fputc" | "putc" | "ungetc" | "fopen" | "strnlen" | "strcmp" | "strcpy"
        | "strcat" | "strchr" | "strrchr" | "strstr" | "strtod" | "bzero" | "__bzero"
        | "calloc" | "realloc" | "__maskrune" | "pow" => 2,
        "fgets" | "strncmp" | "strncpy" | "strlcpy" | "strlcat" | "strncat" | "strtol"
        | "strtoul" | "strtoll" | "strtoull" | "memcpy" | "memmove" | "memset" | "memcmp"
        | "memchr" | "__strcpy_chk" => 3,
        "fread" | "fwrite" | "__memcpy_chk" | "__memmove_chk" | "__memset_chk"
        | "__strncpy_chk" | "__strlcpy_chk" | "__strlcat_chk" | "qsort" => 4,
        "printf" | "__printf_chk" | "scanf" => 1,
        "fprintf" | "__fprintf_chk" | "sprintf" | "__sprintf_chk" | "sscanf" => 2,
        "snprintf" | "__snprintf_chk" => 3,
        _ => return None,
    })
}

pub(super) fn standard_import_wrapper(ident: &str, norm: &str) -> Option<String> {
    let fn_name = format!("hoz_imp_{ident}");
    let code = match norm {
        "printf" | "__printf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)printf(\"%s\", (const char *)(uintptr_t)a0); }}"
        ),
        "fprintf" | "__fprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fprintf((FILE *)(uintptr_t)a0, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "sprintf" | "__sprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)sprintf((char *)(uintptr_t)a0, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "snprintf" | "__snprintf_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)snprintf((char *)(uintptr_t)a0, (size_t)a1, \"%s\", (const char *)(uintptr_t)a2); }}"
        ),
        "scanf" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)scanf((const char *)(uintptr_t)a0); }}"
        ),
        "sscanf" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)sscanf((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "puts" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)puts((const char *)(uintptr_t)a0); }}"
        ),
        "fputs" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fputs((const char *)(uintptr_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "fgets" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)fgets((char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (FILE *)(uintptr_t)a2); }}"
        ),
        "putchar" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)putchar((int)(int32_t)(uint32_t)a0); }}"
        ),
        "fputc" | "putc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)fputc((int)(int32_t)(uint32_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "getchar" => format!(
            "static inline uint64_t {fn_name}(void) {{ return (uint64_t)(int64_t)getchar(); }}"
        ),
        "fgetc" | "getc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fgetc((FILE *)(uintptr_t)a0); }}"
        ),
        "ungetc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)ungetc((int)(int32_t)(uint32_t)a0, (FILE *)(uintptr_t)a1); }}"
        ),
        "fread" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ return (uint64_t)fread((void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (FILE *)(uintptr_t)a3); }}"
        ),
        "fwrite" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ return (uint64_t)fwrite((const void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (FILE *)(uintptr_t)a3); }}"
        ),
        "fopen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)fopen((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "fclose" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fclose((FILE *)(uintptr_t)a0); }}"
        ),
        "fflush" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)fflush((FILE *)(uintptr_t)a0); }}"
        ),
        "feof" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)feof((FILE *)(uintptr_t)a0); }}"
        ),
        "ferror" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)ferror((FILE *)(uintptr_t)a0); }}"
        ),
        "strlen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)strlen((const char *)(uintptr_t)a0); }}"
        ),
        "strnlen" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)strnlen((const char *)(uintptr_t)a0, (size_t)a1); }}"
        ),
        "strcmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(int64_t)strcmp((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strncmp((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strcpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)strncpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strlcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)snprintf((char *)(uintptr_t)a0, (size_t)a2, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "strlcat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ char *d = (char *)(uintptr_t)a0; const char *s = (const char *)(uintptr_t)a1; size_t cap = (size_t)a2; size_t dl = strlen(d); if (dl >= cap) return dl + strlen(s); return dl + (size_t)snprintf(d + dl, cap - dl, \"%s\", s); }}"
        ),
        "strcat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strcat((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strncat" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)strncat((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "strchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strchr((const char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1); }}"
        ),
        "strrchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strrchr((const char *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1); }}"
        ),
        "strstr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)strstr((const char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "strtol" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strtol((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoul" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)strtoul((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoll" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)strtoll((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtoull" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)strtoull((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1, (int)(int32_t)(uint32_t)a2); }}"
        ),
        "strtod" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return hoz_f64_to_bits(strtod((const char *)(uintptr_t)a0, (char **)(uintptr_t)a1)); }}"
        ),
        "atoi" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atoi((const char *)(uintptr_t)a0); }}"
        ),
        "atol" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atol((const char *)(uintptr_t)a0); }}"
        ),
        "atoll" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)atoll((const char *)(uintptr_t)a0); }}"
        ),
        "memcpy" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memcpy((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memmove" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memmove((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memset" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memset((void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "memcmp" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(int64_t)memcmp((const void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "memchr" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ return (uint64_t)(uintptr_t)memchr((const void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "bzero" | "__bzero" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ memset((void *)(uintptr_t)a0, 0, (size_t)a1); return 0ULL; }}"
        ),
        "__memcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memcpy((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__memmove_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memmove((void *)(uintptr_t)a0, (const void *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__memset_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)memset((void *)(uintptr_t)a0, (int)(int32_t)(uint32_t)a1, (size_t)a2); }}"
        ),
        "__strcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2) {{ (void)a2; return (uint64_t)(uintptr_t)strcpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1); }}"
        ),
        "__strncpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)(uintptr_t)strncpy((char *)(uintptr_t)a0, (const char *)(uintptr_t)a1, (size_t)a2); }}"
        ),
        "__strlcpy_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; return (uint64_t)snprintf((char *)(uintptr_t)a0, (size_t)a2, \"%s\", (const char *)(uintptr_t)a1); }}"
        ),
        "__strlcat_chk" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{ (void)a3; char *d = (char *)(uintptr_t)a0; const char *s = (const char *)(uintptr_t)a1; size_t cap = (size_t)a2; size_t dl = strlen(d); if (dl >= cap) return dl + strlen(s); return dl + (size_t)snprintf(d + dl, cap - dl, \"%s\", s); }}"
        ),
        "malloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(uintptr_t)malloc((size_t)a0); }}"
        ),
        "calloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)calloc((size_t)a0, (size_t)a1); }}"
        ),
        "realloc" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)a0, (size_t)a1); }}"
        ),
        "free" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ free((void *)(uintptr_t)a0); return 0ULL; }}"
        ),
        "abort" => format!("static inline uint64_t {fn_name}(void) {{ abort(); return 0ULL; }}"),
        "exit" | "_exit" | "_Exit" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ exit((int)(int32_t)(uint32_t)a0); return 0ULL; }}"
        ),
        "__stack_chk_fail" | "__stack_chk_fail_local" | "__chk_fail" => {
            format!("static inline uint64_t {fn_name}(void) {{ abort(); return 0ULL; }}")
        }
        "__error" | "__errno_location" => format!(
            "static inline uint64_t {fn_name}(void) {{ return (uint64_t)(uintptr_t)&errno; }}"
        ),
        "tolower" | "__tolower" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)tolower((int)(int32_t)(uint32_t)a0); }}"
        ),
        "toupper" | "__toupper" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)toupper((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isalpha" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isalpha((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isdigit" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isdigit((int)(int32_t)(uint32_t)a0); }}"
        ),
        "isspace" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return (uint64_t)(int64_t)isspace((int)(int32_t)(uint32_t)a0); }}"
        ),
        "__maskrune" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{\n#ifdef __APPLE__\n    return (uint64_t)(int64_t)__maskrune((int)(int32_t)(uint32_t)a0, (unsigned long)a1);\n#else\n    (void)a1; return (uint64_t)(int64_t)isprint((int)(int32_t)(uint32_t)a0);\n#endif\n}}"
        ),
        "qsort" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {{\n    qsort((void *)(uintptr_t)a0, (size_t)a1, (size_t)a2, (int (*)(const void *, const void *))(uintptr_t)a3);\n    return 0ULL;\n}}"
        ),
        "sin" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(sin(hoz_f64_from_bits(a0))); }}"
        ),
        "cos" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(cos(hoz_f64_from_bits(a0))); }}"
        ),
        "sqrt" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(sqrt(hoz_f64_from_bits(a0))); }}"
        ),
        "floor" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(floor(hoz_f64_from_bits(a0))); }}"
        ),
        "ceil" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(ceil(hoz_f64_from_bits(a0))); }}"
        ),
        "fabs" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0) {{ return hoz_f64_to_bits(fabs(hoz_f64_from_bits(a0))); }}"
        ),
        "pow" => format!(
            "static inline uint64_t {fn_name}(uint64_t a0, uint64_t a1) {{ return hoz_f64_to_bits(pow(hoz_f64_from_bits(a0), hoz_f64_from_bits(a1))); }}"
        ),
        _ => return None,
    };
    Some(code)
}
