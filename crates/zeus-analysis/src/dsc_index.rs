#![forbid(unsafe_code)]
//! Bounded streaming cross-image `dyld_shared_cache` symbol, ObjC selector,
//! Swift protocol/witness, and call-graph index builder.

use crate::dsc_loader::DscSession;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use zeus_core::{
    arch::{Architecture, Endian, Layout, Section},
    db::{
        DSC_INDEX_SCHEMA_VERSION, DscCrossIndexWriter, DscEdgeKind, DscEdgeRow, DscIndexMeta,
        DscIndexedImage, DscSelectorRole, DscSelectorRow, DscSymbolRole, DscSymbolRow,
    },
};
use zeus_formats::{
    dsc::{self, DscImageEntry},
    metadata, swift_demangle,
};

struct MachoHeaders {
    layout: Layout,
    linkedit: Option<(u64, u64)>,
    exports_trie: Option<(u32, u32)>,
    func_starts: Option<(u32, u32)>,
    deps: Vec<String>,
    reexports: Vec<String>,
}

fn cstr_slice(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_macho_headers(dsc: &DscSession, entry: &DscImageEntry) -> Result<MachoHeaders, String> {
    let mh = dsc
        .read_va(entry.address, 32)
        .ok_or_else(|| format!("Cannot read Mach-O header for {}", entry.path))?;
    let magic = u32::from_le_bytes(mh[0..4].try_into().unwrap());
    let wide = match magic {
        0xFEED_FACF => true,
        0xFEED_FACE => false,
        _ => {
            return Err(format!(
                "Unsupported Mach-O magic 0x{magic:X} in {}",
                entry.path
            ));
        }
    };
    let hdr_sz = if wide { 32 } else { 28 };
    let cputype = u32::from_le_bytes(mh[4..8].try_into().unwrap());
    let ncmds = u32::from_le_bytes(mh[16..20].try_into().unwrap()) as usize;
    let szcmds = u32::from_le_bytes(mh[20..24].try_into().unwrap()) as usize;
    let cmds = dsc
        .read_va(entry.address + hdr_sz as u64, szcmds.min(512 * 1024))
        .ok_or_else(|| format!("Truncated load commands for {}", entry.path))?;

    let mut layout = Layout::new(
        "Mach-O",
        Architecture::macho(cputype),
        Endian::Little,
        if wide { 64 } else { 32 },
    );
    layout.image_base = Some(entry.address);

    let mut linkedit = None;
    let mut exports_trie = None;
    let mut func_starts = None;
    let mut deps = Vec::new();
    let mut reexports = Vec::new();

    let mut cur = 0usize;
    for _ in 0..ncmds.min(4_096) {
        if cur + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[cur..cur + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(cmds[cur + 4..cur + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || cur + cmdsize > cmds.len() {
            break;
        }
        let rec = &cmds[cur..cur + cmdsize];
        cur += cmdsize;
        match cmd {
            0x19 | 0x01 => {
                let seg_wide = cmd == 0x19;
                let (seg_hdr, stride) = if seg_wide { (72, 80) } else { (56, 68) };
                if rec.len() < seg_hdr {
                    continue;
                }
                let segname = cstr_slice(&rec[8..24]);
                let (vmaddr, fileoff, initprot, nsects) = if seg_wide {
                    (
                        u64::from_le_bytes(rec[24..32].try_into().unwrap()),
                        u64::from_le_bytes(rec[40..48].try_into().unwrap()),
                        u32::from_le_bytes(rec[60..64].try_into().unwrap()),
                        u32::from_le_bytes(rec[64..68].try_into().unwrap()) as usize,
                    )
                } else {
                    (
                        u64::from(u32::from_le_bytes(rec[24..28].try_into().unwrap())),
                        u64::from(u32::from_le_bytes(rec[32..36].try_into().unwrap())),
                        u32::from_le_bytes(rec[48..52].try_into().unwrap()),
                        u32::from_le_bytes(rec[52..56].try_into().unwrap()) as usize,
                    )
                };
                if segname == "__LINKEDIT" {
                    linkedit = Some((vmaddr, fileoff));
                    continue;
                }
                for s in 0..nsects {
                    let so = seg_hdr + s * stride;
                    if so + stride > rec.len() {
                        break;
                    }
                    let sec_rec = &rec[so..so + stride];
                    let sname = cstr_slice(&sec_rec[0..16]);
                    let (saddr, ssize, sflags) = if seg_wide {
                        (
                            u64::from_le_bytes(sec_rec[32..40].try_into().unwrap()),
                            u64::from_le_bytes(sec_rec[40..48].try_into().unwrap()),
                            u32::from_le_bytes(sec_rec[64..68].try_into().unwrap()),
                        )
                    } else {
                        (
                            u64::from(u32::from_le_bytes(sec_rec[32..36].try_into().unwrap())),
                            u64::from(u32::from_le_bytes(sec_rec[36..40].try_into().unwrap())),
                            u32::from_le_bytes(sec_rec[56..60].try_into().unwrap()),
                        )
                    };
                    if ssize == 0 {
                        continue;
                    }
                    let stype = sflags & 0xff;
                    let executable = (sflags & 0x8000_0400) != 0 || stype == 8;
                    let writable = (initprot & 2) != 0;
                    layout.sections.push(Section {
                        group: segname.clone(),
                        name: sname,
                        address: saddr,
                        size: ssize,
                        offset: 0,
                        file_size: usize::try_from(ssize).unwrap_or(0),
                        executable,
                        writable,
                        data: None,
                    });
                }
            }
            0x26 if rec.len() >= 16 => {
                func_starts = Some((
                    u32::from_le_bytes(rec[8..12].try_into().unwrap()),
                    u32::from_le_bytes(rec[12..16].try_into().unwrap()),
                ));
            }
            0x8000_0033 if rec.len() >= 16 => {
                exports_trie = Some((
                    u32::from_le_bytes(rec[8..12].try_into().unwrap()),
                    u32::from_le_bytes(rec[12..16].try_into().unwrap()),
                ));
            }
            0x8000_0022 | 0x22 if rec.len() >= 48 && exports_trie.is_none() => {
                let off = u32::from_le_bytes(rec[40..44].try_into().unwrap());
                let sz = u32::from_le_bytes(rec[44..48].try_into().unwrap());
                if sz > 0 {
                    exports_trie = Some((off, sz));
                }
            }
            0x0c | 0x18 | 0x8000_0018 | 0x1f | 0x8000_001f | 0x8000_0023 | 0x20
                if rec.len() >= 12 =>
            {
                let stroff = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as usize;
                if let Some(tail) = rec.get(stroff..) {
                    let lib = cstr_slice(tail);
                    if !lib.is_empty() {
                        deps.push(lib.clone());
                        if matches!(cmd, 0x1f | 0x8000_001f) {
                            reexports.push(lib);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    layout.sections.sort_by_key(|s| s.address);

    Ok(MachoHeaders {
        layout,
        linkedit,
        exports_trie,
        func_starts,
        deps,
        reexports,
    })
}

fn decode_function_starts(dsc: &DscSession, base: u64, va: u64, sz: u32) -> Vec<u64> {
    let mut starts = Vec::new();
    let Some(encoded) = dsc.read_va(va, (sz as usize).min(2 * 1024 * 1024)) else {
        return starts;
    };
    let mut address = base;
    let mut delta = 0u64;
    let mut shift = 0u32;
    for &byte in &encoded {
        let Some(part) = u64::from(byte & 0x7f).checked_shl(shift) else {
            break;
        };
        delta |= part;
        if byte & 0x80 != 0 {
            shift += 7;
            continue;
        }
        if delta == 0 || starts.len() >= 250_000 {
            break;
        }
        let Some(next) = address.checked_add(delta) else {
            break;
        };
        address = next;
        starts.push(address);
        delta = 0;
        shift = 0;
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn sign_extend_26(word: u32) -> i64 {
    let imm26 = i64::from(word & 0x03FF_FFFF);
    if (imm26 & 0x0200_0000) != 0 {
        imm26 - 0x0400_0000
    } else {
        imm26
    }
}

/// Build a bounded streaming cross-image DSC graph index inside `output_db` (`redb`).
/// Indexes each target framework one at a time, flushing batches to `redb` and evicting
/// transient caches & subcache mmaps so Peak RSS stays strictly `< 512 MiB`.
pub fn build_streaming_dsc_index(
    dsc: &DscSession,
    image_queries: &[String],
    output_db: &Path,
    max_images: usize,
) -> Result<DscIndexMeta, String> {
    let cap = max_images.clamp(1, 64);
    let mut targets: Vec<(u32, DscImageEntry)> = Vec::new();
    let mut seen_addrs = BTreeSet::new();
    for query in image_queries {
        if targets.len() >= cap {
            break;
        }
        let entry = dsc
            .find_image(query)
            .ok_or_else(|| format!("Dylib '{query}' not found in dyld_shared_cache."))?
            .clone();
        if seen_addrs.insert(entry.address) {
            let id = (targets.len() + 1) as u32;
            targets.push((id, entry));
        }
    }
    if targets.is_empty() {
        return Err("Supply at least one DSC image or mount frameworks before indexing.".into());
    }

    dsc.evict_caches(true);
    struct SubcacheCapGuard<'a>(&'a DscSession, usize);
    impl Drop for SubcacheCapGuard<'_> {
        fn drop(&mut self) {
            self.0.set_max_loaded_subcaches(self.1);
        }
    }
    let _cap_guard = SubcacheCapGuard(dsc, dsc.set_max_loaded_subcaches(2));

    let writer = DscCrossIndexWriter::open_or_create(output_db)?;
    let mut indexed_images = Vec::with_capacity(targets.len());
    let mut export_va_map: BTreeMap<u64, (u32, String)> = BTreeMap::new();
    let mut path_to_id: BTreeMap<String, u32> = targets
        .iter()
        .map(|(id, e)| (e.path.clone(), *id))
        .collect();
    let mut total_symbols = 0u64;
    let mut total_selectors = 0u64;
    let mut total_edges = 0u64;

    // Pass 1: Lightweight exports trie & re-exports scan across target images.
    for (img_id, entry) in &targets {
        let hdr = parse_macho_headers(dsc, entry)?;
        let mut sym_rows = Vec::new();
        let mut edge_rows = Vec::new();
        let mut exports_count = 0u64;

        if let (Some((le_vm, le_foff)), Some((exp_off, exp_sz))) = (hdr.linkedit, hdr.exports_trie)
            && exp_sz > 0
            && let Some(va) = u64::from(exp_off)
                .checked_sub(le_foff)
                .and_then(|d| le_vm.checked_add(d))
            && let Some(trie) = dsc.read_va(va, (exp_sz as usize).min(4 * 1024 * 1024))
        {
            for exp in dsc::parse_macho_exports_trie(&trie, entry.address) {
                if let Some(addr) = exp.address {
                    exports_count += 1;
                    export_va_map
                        .entry(addr)
                        .or_insert_with(|| (*img_id, exp.name.clone()));
                    sym_rows.push(DscSymbolRow {
                        name: exp.name,
                        role: DscSymbolRole::Export as u8,
                        image_id: *img_id,
                        address: addr,
                        detail: entry.basename.clone(),
                    });
                } else if let Some(ord) = exp.reexport_library_ordinal
                    && ord > 0
                    && let Some(dep_path) = hdr.deps.get((ord as usize) - 1)
                {
                    let target_id = path_to_id.get(dep_path).copied().unwrap_or(0);
                    let target_name = exp.reexport_name.unwrap_or_else(|| exp.name.clone());
                    sym_rows.push(DscSymbolRow {
                        name: exp.name.clone(),
                        role: DscSymbolRole::Reexport as u8,
                        image_id: *img_id,
                        address: entry.address,
                        detail: format!("{dep_path}!{target_name}"),
                    });
                    edge_rows.push(DscEdgeRow {
                        from_va: entry.address,
                        to_va: dsc.find_image(dep_path).map_or(0, |d| d.address),
                        from_image: *img_id,
                        to_image: target_id,
                        kind: DscEdgeKind::Reexport as u8,
                        label: format!("{} -> {}", exp.name, target_name),
                    });
                }
            }
        }
        let (sc, _, ec) = writer.write_batch(&sym_rows, &[], &edge_rows)?;
        total_symbols += sc;
        total_edges += ec;

        indexed_images.push(DscIndexedImage {
            id: *img_id,
            basename: entry.basename.clone(),
            path: entry.path.clone(),
            header_address: entry.address,
            exports_count,
            reexports: hdr.reexports,
        });
        dsc.evict_caches(true);
    }

    // Also include path -> id lookup by basename for re-exports/stubs
    for (id, e) in &targets {
        path_to_id.entry(e.basename.clone()).or_insert(*id);
    }
    let owner_id_for_va = |va: u64, fallback: u32| -> u32 {
        if let Some((id, _)) = export_va_map.get(&va) {
            return *id;
        }
        dsc.image_owning_va(va)
            .and_then(|o| path_to_id.get(&o.path).copied())
            .unwrap_or(fallback)
    };

    // Pass 2: Per-framework streaming metadata, stubs, GOT binds, and ARM64 call scanner.
    for (img_id, entry) in &targets {
        let hdr = parse_macho_headers(dsc, entry)?;
        let mut sym_rows = Vec::new();
        let mut sel_rows = Vec::new();
        let mut edge_rows = Vec::new();

        // 2a. Function starts
        let func_starts = if let (Some((le_vm, le_foff)), Some((fs_off, fs_sz))) =
            (hdr.linkedit, hdr.func_starts)
            && fs_sz > 0
            && let Some(va) = u64::from(fs_off)
                .checked_sub(le_foff)
                .and_then(|d| le_vm.checked_add(d))
        {
            decode_function_starts(dsc, entry.address, va, fs_sz)
        } else {
            Vec::new()
        };

        // 2b. ObjC + Swift metadata via zero-copy `MetadataMemory` directly on `dsc`
        let meta = metadata::extract_runtime_metadata_with_memory(dsc, &[], &hdr.layout);
        for cls in &meta.objc_classes {
            for (sel, imp) in cls.methods.iter().chain(cls.class_methods.iter()) {
                if let Some(imp_va) = *imp {
                    sel_rows.push(DscSelectorRow {
                        selector: sel.clone(),
                        role: DscSelectorRole::Imp as u8,
                        image_id: *img_id,
                        address: imp_va,
                        detail: format!("-[{} {sel}]", cls.name),
                    });
                }
            }
        }
        for cat in &meta.objc_categories {
            let cls = cat.class_name.as_deref().unwrap_or("?");
            for (sel, imp) in &cat.methods {
                if let Some(imp_va) = *imp {
                    sel_rows.push(DscSelectorRow {
                        selector: sel.clone(),
                        role: DscSelectorRole::Imp as u8,
                        image_id: *img_id,
                        address: imp_va,
                        detail: format!("-[{cls}({}) {sel}]", cat.name),
                    });
                }
            }
        }
        for &(slot_va, ref sel) in meta.objc_selector_refs.iter().take(65_536) {
            sel_rows.push(DscSelectorRow {
                selector: sel.clone(),
                role: DscSelectorRole::SelRef as u8,
                image_id: *img_id,
                address: slot_va,
                detail: entry.basename.clone(),
            });
        }
        for proto in &meta.swift_protocols {
            sym_rows.push(DscSymbolRow {
                name: proto.name.clone(),
                role: DscSymbolRole::SwiftProtocol as u8,
                image_id: *img_id,
                address: proto.address,
                detail: format!("reqs={}", proto.requirement_count),
            });
        }
        let mut witness_targets: BTreeMap<u64, String> = BTreeMap::new();
        for conf in &meta.swift_conformances {
            let pname = conf
                .protocol_name
                .clone()
                .unwrap_or_else(|| "SwiftProtocol".into());
            let tname = conf
                .type_name
                .clone()
                .unwrap_or_else(|| entry.basename.clone());
            sym_rows.push(DscSymbolRow {
                name: pname.clone(),
                role: DscSymbolRole::SwiftConformance as u8,
                image_id: *img_id,
                address: conf.descriptor_address,
                detail: tname.clone(),
            });
            if let Some(pva) = conf.protocol_address {
                edge_rows.push(DscEdgeRow {
                    from_va: conf.descriptor_address,
                    to_va: pva,
                    from_image: *img_id,
                    to_image: owner_id_for_va(pva, *img_id),
                    kind: DscEdgeKind::SwiftConformance as u8,
                    label: format!("{tname}: {pname}"),
                });
            }
            for &w_va in &conf.witnesses {
                witness_targets.insert(w_va, pname.clone());
                sym_rows.push(DscSymbolRow {
                    name: pname.clone(),
                    role: DscSymbolRole::SwiftWitness as u8,
                    image_id: *img_id,
                    address: w_va,
                    detail: tname.clone(),
                });
                edge_rows.push(DscEdgeRow {
                    from_va: conf.descriptor_address,
                    to_va: w_va,
                    from_image: *img_id,
                    to_image: owner_id_for_va(w_va, *img_id),
                    kind: DscEdgeKind::SwiftWitness as u8,
                    label: format!("{tname}: {pname}"),
                });
            }
        }
        drop(meta);
        dsc.evict_caches(true);

        // 2c. Resolve local stubs (`__stubs`, `__auth_stubs`, `__objc_stubs`)
        type StubResolved = (u64, String, Option<String>, u32);
        let mut local_stubs: BTreeMap<u64, StubResolved> = BTreeMap::new();
        for sec in hdr
            .layout
            .sections
            .iter()
            .filter(|s| matches!(s.name.as_str(), "__stubs" | "__auth_stubs" | "__objc_stubs"))
        {
            let step = if sec.name == "__objc_stubs" {
                32u64
            } else {
                12u64
            };
            let max = sec.size.min(step * 65_536);
            let mut off = 0u64;
            while off + step <= max {
                let stub_va = sec.address + off;
                if let Some(mut stub) = dsc.resolve_stub(stub_va) {
                    if stub.objc_selector.is_some()
                        && let Some(hop) = dsc.resolve_stub(stub.target_va)
                        && hop.target_va != 0
                    {
                        stub.target_va = hop.target_va;
                    }
                    let (to_img, label) = if let Some(ref sel) = stub.objc_selector {
                        (
                            owner_id_for_va(stub.target_va, *img_id),
                            format!("objc_msgSend${sel}"),
                        )
                    } else if let Some((tid, ename)) = export_va_map.get(&stub.target_va) {
                        (*tid, ename.clone())
                    } else if let Some(sym) = dsc.symbol_at_va(stub.target_va) {
                        (owner_id_for_va(stub.target_va, *img_id), sym)
                    } else if let Some(owner) = dsc.image_owning_va(stub.target_va) {
                        (
                            path_to_id.get(&owner.path).copied().unwrap_or(0),
                            format!("{}!0x{:X}", owner.basename, stub.target_va),
                        )
                    } else {
                        (0, format!("stub_0x{:X}", stub.target_va))
                    };
                    local_stubs
                        .insert(stub_va, (stub.target_va, label, stub.objc_selector, to_img));
                }
                off += step;
            }
        }

        // 2d. Resolve `__got` / `__auth_got` pointer bindings
        for sec in hdr
            .layout
            .sections
            .iter()
            .filter(|s| matches!(s.name.as_str(), "__got" | "__auth_got"))
        {
            let max_slots = (sec.size / 8).min(16_384);
            if let Some(bytes) = dsc.read_va(sec.address, (max_slots * 8) as usize) {
                for i in 0..max_slots as usize {
                    let slot_va = sec.address + (i * 8) as u64;
                    let raw = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
                    if let Some(decoded) = dsc.decode_pointer_at(slot_va, raw)
                        && decoded.target_va != 0
                        && let Some((to_img, sym)) = export_va_map.get(&decoded.target_va)
                    {
                        edge_rows.push(DscEdgeRow {
                            from_va: slot_va,
                            to_va: decoded.target_va,
                            from_image: *img_id,
                            to_image: *to_img,
                            kind: DscEdgeKind::GotBind as u8,
                            label: sym.clone(),
                        });
                    }
                }
            }
        }

        // 2e. Fast bounded ARM64 `__text` `bl` / `b` scanner (64 KiB chunks, zero Instruction allocation)
        if hdr.layout.architecture == Architecture::Arm64 {
            let mut island_cache: BTreeMap<u64, Option<StubResolved>> = BTreeMap::new();
            let exec_spans: Vec<(u64, u64)> = hdr
                .layout
                .sections
                .iter()
                .filter(|s| {
                    s.executable
                        && !matches!(s.name.as_str(), "__stubs" | "__auth_stubs" | "__objc_stubs")
                })
                .map(|s| (s.address, s.address.saturating_add(s.size)))
                .collect();

            for &(span_start, span_end) in &exec_spans {
                let mut cur = span_start;
                let max_end = span_end.min(span_start.saturating_add(16 * 1024 * 1024));
                while cur + 4 <= max_end {
                    let chunk_len = ((max_end - cur) as usize).min(64 * 1024);
                    let Some(chunk) = dsc.read_va(cur, chunk_len) else {
                        break;
                    };
                    let words_len = chunk.len() & !3;
                    for off in (0..words_len).step_by(4) {
                        let word = u32::from_le_bytes(chunk[off..off + 4].try_into().unwrap());
                        let op6 = word & 0xFC00_0000;
                        if op6 != 0x9400_0000 && op6 != 0x1400_0000 {
                            continue;
                        }
                        let pc = cur + off as u64;
                        let target_va = pc.wrapping_add_signed(sign_extend_26(word) * 4);
                        let resolved = if let Some(hit) = local_stubs.get(&target_va) {
                            Some(hit.clone())
                        } else if !exec_spans
                            .iter()
                            .any(|&(s, e)| target_va >= s && target_va < e)
                        {
                            island_cache
                                .entry(target_va)
                                .or_insert_with(|| {
                                    if let Some((tva, ename)) = export_va_map.get(&target_va) {
                                        return Some((target_va, ename.clone(), None, *tva));
                                    }
                                    if let Some((mut stub, mut label)) =
                                        dsc.resolve_stub_label(target_va)
                                    {
                                        if stub.objc_selector.is_some()
                                            && let Some(hop) = dsc.resolve_stub(stub.target_va)
                                            && hop.target_va != 0
                                        {
                                            stub.target_va = hop.target_va;
                                        }
                                        if let Some((tid, ename)) =
                                            export_va_map.get(&stub.target_va)
                                        {
                                            label = ename.clone();
                                            return Some((
                                                stub.target_va,
                                                label,
                                                stub.objc_selector,
                                                *tid,
                                            ));
                                        }
                                        let tid = owner_id_for_va(stub.target_va, 0);
                                        return Some((
                                            stub.target_va,
                                            label,
                                            stub.objc_selector,
                                            tid,
                                        ));
                                    }
                                    None
                                })
                                .clone()
                        } else {
                            None
                        };

                        if let Some((dest_va, label, objc_sel_opt, to_img)) = resolved {
                            let caller_va = func_starts
                                .partition_point(|&s| s <= pc)
                                .checked_sub(1)
                                .map(|i| func_starts[i])
                                .unwrap_or(pc);
                            let caller_label = export_va_map
                                .get(&caller_va)
                                .map(|(_, n)| n.clone())
                                .unwrap_or_else(|| format!("{}!0x{caller_va:X}", entry.basename));

                            if let Some(sel) = objc_sel_opt {
                                sel_rows.push(DscSelectorRow {
                                    selector: sel.clone(),
                                    role: DscSelectorRole::StubCallSite as u8,
                                    image_id: *img_id,
                                    address: caller_va,
                                    detail: caller_label,
                                });
                                edge_rows.push(DscEdgeRow {
                                    from_va: caller_va,
                                    to_va: dest_va,
                                    from_image: *img_id,
                                    to_image: to_img,
                                    kind: DscEdgeKind::ObjcMsgSend as u8,
                                    label: sel,
                                });
                            } else if dest_va != 0 {
                                let is_witness_call = witness_targets.contains_key(&dest_va)
                                    || (label.starts_with("_$s") && label.ends_with("TW"));
                                if is_witness_call {
                                    let proto = witness_targets
                                        .get(&dest_va)
                                        .cloned()
                                        .or_else(|| {
                                            swift_demangle::parse_swift_symbol(&label)
                                                .map(|i| i.full_name)
                                        })
                                        .unwrap_or_else(|| label.clone());
                                    sym_rows.push(DscSymbolRow {
                                        name: proto,
                                        role: DscSymbolRole::SwiftWitnessCallSite as u8,
                                        image_id: *img_id,
                                        address: caller_va,
                                        detail: caller_label,
                                    });
                                }
                                edge_rows.push(DscEdgeRow {
                                    from_va: caller_va,
                                    to_va: dest_va,
                                    from_image: *img_id,
                                    to_image: to_img,
                                    kind: if is_witness_call {
                                        DscEdgeKind::SwiftWitnessCall as u8
                                    } else {
                                        DscEdgeKind::StubCall as u8
                                    },
                                    label,
                                });
                            }
                        }
                    }
                    cur += words_len.max(4) as u64;
                    if edge_rows.len() >= 16_384
                        || sym_rows.len() >= 16_384
                        || sel_rows.len() >= 16_384
                    {
                        let (sc, selc, ec) =
                            writer.write_batch(&sym_rows, &sel_rows, &edge_rows)?;
                        total_symbols += sc;
                        total_selectors += selc;
                        total_edges += ec;
                        sym_rows.clear();
                        sel_rows.clear();
                        edge_rows.clear();
                    }
                }
            }
        }

        if !sym_rows.is_empty() || !sel_rows.is_empty() || !edge_rows.is_empty() {
            let (sc, selc, ec) = writer.write_batch(&sym_rows, &sel_rows, &edge_rows)?;
            total_symbols += sc;
            total_selectors += selc;
            total_edges += ec;
        }

        // Release framework allocations & evict subcache mmaps immediately.
        drop(sym_rows);
        drop(sel_rows);
        drop(edge_rows);
        drop(local_stubs);
        drop(func_starts);
        dsc.evict_caches(true);
    }

    let meta = DscIndexMeta {
        schema_version: DSC_INDEX_SCHEMA_VERSION,
        cache_path: dsc.cache_path.display().to_string(),
        cache_uuid: dsc::format_uuid(&dsc.header.uuid),
        images: indexed_images,
        symbols_count: total_symbols,
        selectors_count: total_selectors,
        edges_count: total_edges,
    };
    writer.finalize(&meta)?;
    dsc.evict_caches(true);
    Ok(meta)
}
