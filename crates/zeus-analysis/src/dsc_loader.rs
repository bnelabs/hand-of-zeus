use crate::{Analysis, Workspace};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use zeus_arch::decode::Flow;
use zeus_core::{
    ByteSource,
    arch::{Architecture, Endian, Layout, Section, Symbol, SymbolKind},
    workspace::{CrossImageXref, CrossXrefKind, ImageOrigin},
};
use zeus_formats::{
    dsc::{
        self, DecodedDscPointer, DscHeader, DscImageEntry, DscMapping, DscStubTarget,
        DscSubcacheEntry,
    },
    metadata::{self, MetadataMemory},
};

struct LoadedSubcache {
    bytes: ByteSource,
    mappings: Vec<DscMapping>,
}

/// Lazy, read-only, zero-copy Apple `dyld_shared_cache` session capable of
/// selectively mounting individual frameworks/dylibs in < 1s without copying multi-GB files.
pub struct DscSession {
    pub cache_path: PathBuf,
    pub header: DscHeader,
    pub subcache_entries: Vec<DscSubcacheEntry>,
    pub images: Vec<DscImageEntry>,
    subcache_spans: Vec<(u64, u64, usize)>,
    loaded: Mutex<BTreeMap<usize, (u64, Arc<LoadedSubcache>)>>,
    load_tick: AtomicU64,
    max_loaded: AtomicUsize,
    symbols_file: OnceLock<Option<ByteSource>>,
    rel_sel_base: OnceLock<Option<u64>>,
    sorted_image_addrs: Vec<(u64, usize)>,
    export_cache: Mutex<BTreeMap<u64, Arc<BTreeMap<u64, String>>>>,
    local_sym_cache: Mutex<BTreeMap<u64, Arc<BTreeMap<u64, String>>>>,
}

impl DscSession {
    pub fn open(path: &Path) -> Result<Self, String> {
        let abs = std::fs::canonicalize(path)
            .map_err(|e| format!("Could not open {}: {e}", path.display()))?;
        let primary_bytes = ByteSource::open_read_only_direct(&abs)
            .map_err(|e| format!("Could not map {}: {e}", abs.display()))?;
        let header = dsc::parse_dsc_header(&primary_bytes)?;
        let primary_mappings = dsc::parse_dsc_mappings(&primary_bytes, &header);
        let subcache_entries = dsc::parse_dsc_subcaches(&primary_bytes, &header);
        let images = dsc::parse_dsc_images(&primary_bytes, &header);

        let mut subcache_spans = Vec::with_capacity(subcache_entries.len() + 1);
        let shared_start = header.shared_region_start;
        let shared_end = shared_start.saturating_add(header.shared_region_size);
        let first_sub_start = subcache_entries
            .first()
            .map_or(shared_end, |s| shared_start.saturating_add(s.vm_offset));
        if first_sub_start > shared_start {
            subcache_spans.push((shared_start, first_sub_start, 0));
        } else if let Some(m0) = primary_mappings.first() {
            subcache_spans.push((m0.address, m0.address.saturating_add(m0.size), 0));
        }
        for (i, sub) in subcache_entries.iter().enumerate() {
            let start = shared_start.saturating_add(sub.vm_offset);
            let end = subcache_entries.get(i + 1).map_or(shared_end, |next| {
                shared_start.saturating_add(next.vm_offset)
            });
            subcache_spans.push((start, end.max(start), i + 1));
        }

        let mut loaded = BTreeMap::new();
        loaded.insert(
            0,
            (
                0,
                Arc::new(LoadedSubcache {
                    bytes: primary_bytes,
                    mappings: primary_mappings,
                }),
            ),
        );

        let mut sorted_image_addrs: Vec<(u64, usize)> = images
            .iter()
            .enumerate()
            .map(|(i, img)| (img.address, i))
            .collect();
        sorted_image_addrs.sort_unstable_by_key(|&(addr, _)| addr);

        Ok(Self {
            cache_path: abs,
            header,
            subcache_entries,
            images,
            subcache_spans,
            loaded: Mutex::new(loaded),
            load_tick: AtomicU64::new(1),
            max_loaded: AtomicUsize::new(6),
            symbols_file: OnceLock::new(),
            rel_sel_base: OnceLock::new(),
            sorted_image_addrs,
            export_cache: Mutex::new(BTreeMap::new()),
            local_sym_cache: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn list_images(&self, query: &str) -> Vec<&DscImageEntry> {
        let q = query.trim().to_ascii_lowercase();
        self.images
            .iter()
            .filter(|img| {
                q.is_empty()
                    || img.path.to_ascii_lowercase().contains(&q)
                    || img.basename.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn find_image(&self, query: &str) -> Option<&DscImageEntry> {
        let q = query.trim();
        let ql = q.to_ascii_lowercase();
        self.images
            .iter()
            .find(|img| img.path == q)
            .or_else(|| self.images.iter().find(|img| img.basename == q))
            .or_else(|| {
                self.images
                    .iter()
                    .find(|img| img.basename.eq_ignore_ascii_case(q))
            })
            .or_else(|| {
                let stem = ql.strip_suffix(".framework").unwrap_or(&ql);
                self.images.iter().find(|img| {
                    img.basename.to_ascii_lowercase() == stem
                        || img.path.to_ascii_lowercase().ends_with(&format!("/{stem}"))
                })
            })
            .or_else(|| {
                self.images
                    .iter()
                    .find(|img| img.path.to_ascii_lowercase().contains(&ql))
            })
    }

    pub fn image_owning_va(&self, va: u64) -> Option<&DscImageEntry> {
        let idx = self
            .sorted_image_addrs
            .partition_point(|&(addr, _)| addr <= va)
            .checked_sub(1)?;
        let (_, img_idx) = self.sorted_image_addrs[idx];
        Some(&self.images[img_idx])
    }

    fn subcache_for_va(&self, va: u64) -> Option<usize> {
        let idx = self
            .subcache_spans
            .partition_point(|&(start, _, _)| start <= va)
            .checked_sub(1)?;
        let (start, end, sub_idx) = self.subcache_spans[idx];
        (va >= start && va < end).then_some(sub_idx)
    }

    fn load_subcache(&self, sub_idx: usize) -> Option<Arc<LoadedSubcache>> {
        {
            let mut guard = self.loaded.lock().ok()?;
            if let Some((tick, existing)) = guard.get_mut(&sub_idx) {
                *tick = self.load_tick.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(existing));
            }
        }
        let sub_path = if sub_idx == 0 {
            self.cache_path.clone()
        } else {
            let entry = self.subcache_entries.get(sub_idx.checked_sub(1)?)?;
            let mut os_name = self.cache_path.as_os_str().to_os_string();
            os_name.push(&entry.suffix);
            PathBuf::from(os_name)
        };
        let bytes = ByteSource::open_read_only_direct(&sub_path).ok()?;
        let sub_hdr = dsc::parse_dsc_header(&bytes).ok()?;
        if sub_idx > 0
            && let Some(entry) = self.subcache_entries.get(sub_idx - 1)
            && entry.uuid != [0u8; 16]
            && sub_hdr.uuid != entry.uuid
        {
            return None;
        }
        let mappings = dsc::parse_dsc_mappings(&bytes, &sub_hdr);
        let arc = Arc::new(LoadedSubcache { bytes, mappings });
        let mut guard = self.loaded.lock().ok()?;
        let cap = self.max_loaded.load(Ordering::Relaxed).max(1);
        while guard.len() >= cap {
            let Some((&victim, _)) = guard.iter().min_by_key(|(_, (tick, _))| *tick) else {
                break;
            };
            guard.remove(&victim);
        }
        let tick = self.load_tick.fetch_add(1, Ordering::Relaxed);
        let entry_ref = guard.entry(sub_idx).or_insert((tick, arc));
        entry_ref.0 = tick;
        Some(Arc::clone(&entry_ref.1))
    }

    fn resolve_va_mapping(&self, va: u64) -> Option<(Arc<LoadedSubcache>, DscMapping, usize)> {
        let sub_idx = self.subcache_for_va(va)?;
        let sub = self.load_subcache(sub_idx)?;
        let mapping = sub.mappings.iter().find(|m| m.contains_va(va))?.clone();
        let foff = mapping.va_to_file_offset(va)?;
        Some((sub, mapping, foff))
    }

    pub fn read_va(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        let (sub, mapping, foff) = self.resolve_va_mapping(va)?;
        let avail = usize::try_from(mapping.size.saturating_sub(va - mapping.address))
            .unwrap_or(usize::MAX);
        if len > avail {
            return None;
        }
        sub.bytes
            .get(foff..foff.checked_add(len)?)
            .map(|s| s.to_vec())
    }

    pub fn decode_pointer_at(&self, slot_va: u64, raw: u64) -> Option<DecodedDscPointer> {
        let (sub, mapping, _) = self.resolve_va_mapping(slot_va)?;
        if mapping.slide_info_size >= 4 {
            let s_off = usize::try_from(mapping.slide_info_offset).ok()?;
            let s_len = usize::try_from(mapping.slide_info_size).ok()?;
            let slide = sub.bytes.get(s_off..s_off.checked_add(s_len)?)?;
            let ver = u32::from_le_bytes(slide.get(0..4)?.try_into().ok()?);
            match ver {
                5 if slide.len() >= 24 => {
                    let val_add = u64::from_le_bytes(slide.get(16..24)?.try_into().ok()?);
                    return Some(dsc::decode_slide_pointer_v5(raw, val_add));
                }
                3 if slide.len() >= 24 => {
                    let val_add = u64::from_le_bytes(slide.get(16..24)?.try_into().ok()?);
                    return Some(dsc::decode_slide_pointer_v3(raw, val_add));
                }
                2 | 4 if slide.len() >= 40 => {
                    let delta_mask = u64::from_le_bytes(slide.get(24..32)?.try_into().ok()?);
                    let val_add = u64::from_le_bytes(slide.get(32..40)?.try_into().ok()?);
                    let val = raw & !delta_mask;
                    let target_va = if val == 0 {
                        0
                    } else {
                        val.wrapping_add(val_add)
                    };
                    return Some(DecodedDscPointer {
                        raw,
                        target_va,
                        is_auth: false,
                        key: None,
                        diversity: 0,
                        addr_div: false,
                        high8: 0,
                        next_stride_units: 0,
                        slide_version: ver,
                    });
                }
                _ => {}
            }
        }
        if raw != 0 && self.subcache_for_va(raw).is_some() {
            return Some(DecodedDscPointer {
                raw,
                target_va: raw,
                is_auth: false,
                key: None,
                diversity: 0,
                addr_div: false,
                high8: 0,
                next_stride_units: 0,
                slide_version: 0,
            });
        }
        None
    }

    pub fn objc_relative_selector_base(&self) -> Option<u64> {
        *self.rel_sel_base.get_or_init(|| {
            if self.header.objc_opts_offset == 0 || self.header.objc_opts_size < 0x38 {
                return None;
            }
            let opts_va = self
                .header
                .shared_region_start
                .checked_add(self.header.objc_opts_offset)?;
            let raw = self.read_va(opts_va, 0x38)?;
            let rel_off = u64::from_le_bytes(raw.get(0x30..0x38)?.try_into().ok()?);
            (rel_off != 0).then(|| self.header.shared_region_start.wrapping_add(rel_off))
        })
    }

    fn symbols_source(&self) -> Option<&ByteSource> {
        self.symbols_file
            .get_or_init(|| {
                if self.header.local_symbols_offset != 0
                    && self.header.local_symbols_size >= 24
                    && let Some(primary) = self.load_subcache(0)
                {
                    return Some(primary.bytes.clone());
                }
                let mut sym_os = self.cache_path.as_os_str().to_os_string();
                sym_os.push(".symbols");
                let sym_path = PathBuf::from(sym_os);
                sym_path
                    .is_file()
                    .then(|| ByteSource::open_read_only_direct(&sym_path).ok())
                    .flatten()
            })
            .as_ref()
    }

    fn local_symbols_for(&self, image_addr: u64) -> Vec<dsc::DscLocalSymbol> {
        let Some(src) = self.symbols_source() else {
            return Vec::new();
        };
        let dylib_off = image_addr.saturating_sub(self.header.shared_region_start);
        let prefer_64 = self.header.subcache_array_count > 0 || self.header.mapping_offset >= 0x188;
        if self.header.local_symbols_offset != 0
            && self.header.local_symbols_size >= 24
            && self.header.symbol_file_uuid == [0u8; 16]
        {
            return dsc::parse_local_symbols_with_width(
                src,
                self.header.local_symbols_offset as usize,
                dylib_off,
                prefer_64,
            );
        }
        if let Ok(sym_hdr) = dsc::parse_dsc_header(src)
            && sym_hdr.local_symbols_offset != 0
        {
            return dsc::parse_local_symbols_with_width(
                src,
                sym_hdr.local_symbols_offset as usize,
                dylib_off,
                prefer_64 || sym_hdr.mapping_offset >= 0x188,
            );
        }
        Vec::new()
    }

    pub fn set_max_loaded_subcaches(&self, limit: usize) -> usize {
        self.max_loaded.swap(limit.clamp(1, 16), Ordering::Relaxed)
    }

    /// Evict transient symbol/export caches and optionally unmap non-primary subcaches
    /// to keep RSS strictly bounded during streaming multi-framework indexing.
    pub fn evict_caches(&self, drop_all_subcaches: bool) {
        if let Ok(mut guard) = self.export_cache.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.local_sym_cache.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.loaded.lock() {
            if drop_all_subcaches {
                guard.clear();
            } else if guard.len() > 3 {
                guard.retain(|&idx, _| idx == 0);
            }
        }
    }

    /// Lazily load and cache exported VA -> symbol names for the DSC dylib at `entry.address`
    /// without mounting its segments.
    fn load_exports_for_image(&self, entry: &DscImageEntry) -> Arc<BTreeMap<u64, String>> {
        if let Ok(guard) = self.export_cache.lock()
            && let Some(cached) = guard.get(&entry.address)
        {
            return Arc::clone(cached);
        }
        let mut by_addr = BTreeMap::new();
        if let Some(mh) = self.read_va(entry.address, 32) {
            let magic = u32::from_le_bytes(mh[0..4].try_into().unwrap_or([0; 4]));
            let wide = magic == 0xFEED_FACF;
            let hdr_sz = if wide { 32usize } else { 28usize };
            let ncmds = u32::from_le_bytes(mh[16..20].try_into().unwrap_or([0; 4])) as usize;
            let szcmds = u32::from_le_bytes(mh[20..24].try_into().unwrap_or([0; 4])) as usize;
            if matches!(magic, 0xFEED_FACF | 0xFEED_FACE)
                && szcmds <= 512 * 1024
                && let Some(raw_cmds) = self.read_va(entry.address, hdr_sz + szcmds)
            {
                let mut cur = hdr_sz;
                let mut linkedit: Option<(u64, u64)> = None;
                let mut trie_cmd: Option<(u32, u32)> = None;
                for _ in 0..ncmds.min(4_096) {
                    if cur + 8 > raw_cmds.len() {
                        break;
                    }
                    let cmd = u32::from_le_bytes(raw_cmds[cur..cur + 4].try_into().unwrap());
                    let cmdsize =
                        u32::from_le_bytes(raw_cmds[cur + 4..cur + 8].try_into().unwrap()) as usize;
                    if cmdsize < 8 || cur + cmdsize > raw_cmds.len() {
                        break;
                    }
                    let rec = &raw_cmds[cur..cur + cmdsize];
                    match cmd {
                        0x19 if rec.len() >= 56 => {
                            let seg = cstr_from_slice(&rec[8..24]);
                            if seg == "__LINKEDIT" {
                                let vmaddr = u64::from_le_bytes(rec[24..32].try_into().unwrap());
                                let fileoff = u64::from_le_bytes(rec[40..48].try_into().unwrap());
                                linkedit = Some((vmaddr, fileoff));
                            }
                        }
                        0x8000_0033 if rec.len() >= 16 => {
                            let off = u32::from_le_bytes(rec[8..12].try_into().unwrap());
                            let sz = u32::from_le_bytes(rec[12..16].try_into().unwrap());
                            trie_cmd = Some((off, sz));
                        }
                        0x8000_0022 | 0x22 if rec.len() >= 48 && trie_cmd.is_none() => {
                            let off = u32::from_le_bytes(rec[40..44].try_into().unwrap());
                            let sz = u32::from_le_bytes(rec[44..48].try_into().unwrap());
                            if sz > 0 {
                                trie_cmd = Some((off, sz));
                            }
                        }
                        _ => {}
                    }
                    cur += cmdsize;
                }
                if let (Some((le_vm, le_foff)), Some((exp_off, exp_sz))) = (linkedit, trie_cmd)
                    && exp_sz > 0
                    && let Some(va) = u64::from(exp_off)
                        .checked_sub(le_foff)
                        .and_then(|d| le_vm.checked_add(d))
                    && let Some(trie) = self.read_va(va, (exp_sz as usize).min(4 * 1024 * 1024))
                {
                    for exp in dsc::parse_macho_exports_trie(&trie, entry.address) {
                        if let Some(addr) = exp.address {
                            by_addr.entry(addr).or_insert(exp.name);
                        }
                    }
                }
            }
        }
        let arc = Arc::new(by_addr);
        if let Ok(mut guard) = self.export_cache.lock() {
            if guard.len() >= 32 {
                guard.clear();
            }
            guard.insert(entry.address, Arc::clone(&arc));
        }
        arc
    }

    fn cached_local_symbols_for_image(&self, entry_addr: u64) -> Arc<BTreeMap<u64, String>> {
        if let Ok(guard) = self.local_sym_cache.lock()
            && let Some(cached) = guard.get(&entry_addr)
        {
            return Arc::clone(cached);
        }
        let mut map = BTreeMap::new();
        for sym in self.local_symbols_for(entry_addr) {
            map.entry(sym.address).or_insert(sym.name);
        }
        let arc = Arc::new(map);
        if let Ok(mut guard) = self.local_sym_cache.lock() {
            guard.insert(entry_addr, Arc::clone(&arc));
        }
        arc
    }

    /// Resolve a virtual address anywhere in the shared cache to an exported or local symbol
    /// name lazily using the owning dylib's exports trie & `.symbols` entry.
    pub fn symbol_at_va(&self, va: u64) -> Option<String> {
        let entry = self.image_owning_va(va)?;
        if let Some(name) = self.load_exports_for_image(entry).get(&va) {
            return Some(name.clone());
        }
        self.cached_local_symbols_for_image(entry.address)
            .get(&va)
            .cloned()
    }

    pub fn resolve_stub(&self, stub_va: u64) -> Option<DscStubTarget> {
        dsc::resolve_dsc_stub(
            self.header.architecture,
            stub_va,
            &|va, len| self.read_va(va, len),
            &|slot_va, raw| self.decode_pointer_at(slot_va, raw),
        )
    }

    /// Resolve a stub VA and also synthesize the best symbolic label (`objc_msgSend$sel`,
    /// lazy cross-cache export name, or fallback `dylib!0xVA`).
    pub fn resolve_stub_label(&self, stub_va: u64) -> Option<(DscStubTarget, String)> {
        let mut stub = self.resolve_stub(stub_va)?;
        if stub.objc_selector.is_some()
            && let Some(hop) = self.resolve_stub(stub.target_va)
            && hop.target_va != 0
        {
            stub.target_va = hop.target_va;
            stub.got_slot_va = hop.got_slot_va.or(stub.got_slot_va);
            stub.pac = hop.pac.or(stub.pac);
        }
        let label = if let Some(ref sel) = stub.objc_selector {
            format!("objc_msgSend${sel}")
        } else if let Some(sym) = self.symbol_at_va(stub.target_va) {
            sym
        } else if let Some(owner) = self.image_owning_va(stub.target_va) {
            format!("{}!0x{:X}", owner.basename, stub.target_va)
        } else {
            format!("stub_0x{:X}", stub.target_va)
        };
        Some((stub, label))
    }

    /// Selectively mount a dylib (and optionally transitive `LC_LOAD_DYLIB` dependencies)
    /// into `ws`, returning mounted image IDs.
    pub fn mount_dylib_into(
        &self,
        ws: &mut Workspace,
        query: &str,
        transitive_depth: usize,
    ) -> Result<Vec<u32>, String> {
        let root = self
            .find_image(query)
            .ok_or_else(|| format!("Dylib '{query}' not found in dyld_shared_cache."))?
            .clone();
        let mut queue = VecDeque::from([(root, 0usize)]);
        let mut seen = BTreeSet::new();
        let mut mounted_ids = Vec::new();
        ws.dsc_cache_path = Some(self.cache_path.clone());

        while let Some((entry, depth)) = queue.pop_front() {
            if !seen.insert(entry.address) {
                continue;
            }
            if let Some(existing) = ws.images().find(|img| {
                matches!(
                    &img.meta.origin,
                    ImageOrigin::DscDylib { header_address, .. } if *header_address == entry.address
                )
            }) {
                mounted_ids.push(existing.meta.id);
                if depth < transitive_depth {
                    for dep in &existing.meta.dependencies {
                        if let Some(dep_img) = self.find_image(dep) {
                            queue.push_back((dep_img.clone(), depth + 1));
                        }
                    }
                }
                continue;
            }

            let analysis = self.build_dylib_analysis(&entry)?;
            let deps = analysis.layout.libraries.clone();
            let id = if ws.images().count() == 1
                && (matches!(
                    &ws.primary().meta.origin,
                    ImageOrigin::File { path } if path == &self.cache_path
                ) || matches!(
                    &ws.primary().meta.origin,
                    ImageOrigin::Memory { label } if label == "dsc-placeholder"
                )) {
                // Replace placeholder primary if Workspace was initialized from the cache file itself.
                let (_, mapped_size) = crate::workspace::layout_span(&analysis.layout);
                ws.primary_mut().meta.name = entry.basename.clone();
                ws.primary_mut().meta.install_name = Some(entry.path.clone());
                ws.primary_mut().meta.origin = ImageOrigin::DscDylib {
                    cache_path: self.cache_path.clone(),
                    install_name: entry.path.clone(),
                    header_address: entry.address,
                };
                ws.primary_mut().meta.format = analysis.layout.format.to_owned();
                ws.primary_mut().meta.architecture = analysis.layout.architecture;
                ws.primary_mut().meta.endian = analysis.layout.endian;
                ws.primary_mut().meta.bits = analysis.layout.bits;
                ws.primary_mut().meta.preferred_base = entry.address;
                ws.primary_mut().meta.mapped_base = entry.address;
                ws.primary_mut().meta.mapped_size = mapped_size;
                ws.primary_mut().meta.sha256 = analysis.hash.clone();
                ws.primary_mut().meta.dependencies = deps.clone();
                ws.primary_mut().analysis = analysis.into();
                ws.primary_id()
            } else {
                ws.mount_analysis(
                    entry.basename.clone(),
                    Some(entry.path.clone()),
                    ImageOrigin::DscDylib {
                        cache_path: self.cache_path.clone(),
                        install_name: entry.path.clone(),
                        header_address: entry.address,
                    },
                    entry.address,
                    0,
                    analysis,
                )?
            };
            mounted_ids.push(id);

            if depth < transitive_depth {
                for dep in deps {
                    if let Some(dep_img) = self.find_image(&dep) {
                        queue.push_back((dep_img.clone(), depth + 1));
                    }
                }
            }
        }
        for &id in &mounted_ids {
            self.record_stub_and_metadata_xrefs(ws, id);
        }
        self.evict_caches(true);
        Ok(mounted_ids)
    }

    pub fn build_dylib_analysis(&self, entry: &DscImageEntry) -> Result<Analysis, String> {
        let mh = self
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
        let cpusubtype = u32::from_le_bytes(mh[8..12].try_into().unwrap());
        let ncmds = u32::from_le_bytes(mh[16..20].try_into().unwrap()) as usize;
        let sizeofcmds = u32::from_le_bytes(mh[20..24].try_into().unwrap()) as usize;
        let cmds = self
            .read_va(entry.address + hdr_sz as u64, sizeofcmds.min(256 * 1024))
            .ok_or_else(|| format!("Truncated Mach-O load commands for {}", entry.path))?;

        let mut layout = Layout::new(
            "Mach-O",
            Architecture::macho(cputype),
            Endian::Little,
            if wide { 64 } else { 32 },
        );
        layout.subtype = if cputype == 0x0100_000c && (cpusubtype & 0x00ff_ffff) == 2 {
            Some("arm64e (PAC)".into())
        } else {
            self.header.subtype.clone()
        };
        layout.image_base = Some(entry.address);

        let mut text_subcache: Option<Arc<LoadedSubcache>> = None;
        let mut linkedit_seg: Option<(u64, u64, u64, u64)> = None; // (vmaddr, vmsize, fileoff, filesize)
        let mut symtab_cmd: Option<(u32, u32, u32, u32)> = None;
        let mut func_starts_cmd: Option<(u32, u32)> = None;
        let mut exports_trie_cmd: Option<(u32, u32)> = None;
        let mut seg_ranges: Vec<Range<u64>> = Vec::new();
        let mut data_sec_indices: Vec<usize> = Vec::new();

        let mut cur = 0usize;
        for _ in 0..ncmds {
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
                    let segname = cstr_from_slice(&rec[8..24]);
                    let (vmaddr, vmsize, fileoff, filesize, initprot, nsects) = if seg_wide {
                        (
                            u64::from_le_bytes(rec[24..32].try_into().unwrap()),
                            u64::from_le_bytes(rec[32..40].try_into().unwrap()),
                            u64::from_le_bytes(rec[40..48].try_into().unwrap()),
                            u64::from_le_bytes(rec[48..56].try_into().unwrap()),
                            u32::from_le_bytes(rec[60..64].try_into().unwrap()),
                            u32::from_le_bytes(rec[64..68].try_into().unwrap()) as usize,
                        )
                    } else {
                        (
                            u64::from(u32::from_le_bytes(rec[24..28].try_into().unwrap())),
                            u64::from(u32::from_le_bytes(rec[28..32].try_into().unwrap())),
                            u64::from(u32::from_le_bytes(rec[32..36].try_into().unwrap())),
                            u64::from(u32::from_le_bytes(rec[36..40].try_into().unwrap())),
                            u32::from_le_bytes(rec[48..52].try_into().unwrap()),
                            u32::from_le_bytes(rec[52..56].try_into().unwrap()) as usize,
                        )
                    };
                    if segname == "__LINKEDIT" {
                        linkedit_seg = Some((vmaddr, vmsize, fileoff, filesize));
                        continue;
                    }
                    if vmsize > 0 {
                        seg_ranges.push(vmaddr..vmaddr.saturating_add(vmsize));
                    }
                    if segname == "__TEXT"
                        && text_subcache.is_none()
                        && let Some((sub, _, _)) = self.resolve_va_mapping(vmaddr)
                    {
                        text_subcache = Some(sub);
                    }
                    for s in 0..nsects {
                        let so = seg_hdr + s * stride;
                        if so + stride > rec.len() {
                            break;
                        }
                        let sec_rec = &rec[so..so + stride];
                        let sname = cstr_from_slice(&sec_rec[0..16]);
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
                        let is_zerofill = matches!(stype, 1 | 0xc | 0x12);
                        let (offset, file_size, is_data_overlay) = if is_zerofill {
                            (0usize, 0usize, false)
                        } else if segname == "__TEXT"
                            && let Some((sub, mapping, foff)) = self.resolve_va_mapping(saddr)
                            && text_subcache
                                .as_ref()
                                .is_some_and(|t| t.bytes.ptr_eq(&sub.bytes))
                        {
                            let avail = sub.bytes.len().saturating_sub(foff);
                            let fsz = usize::try_from(ssize).unwrap_or(avail).min(avail);
                            let _ = mapping;
                            (foff, fsz, false)
                        } else {
                            (0usize, usize::try_from(ssize).unwrap_or(0), true)
                        };
                        let idx = layout.sections.len();
                        layout.sections.push(Section {
                            group: segname.clone(),
                            name: sname,
                            address: saddr,
                            size: ssize,
                            offset,
                            file_size,
                            executable,
                            writable,
                            data: None,
                        });
                        if is_data_overlay
                            && !is_zerofill
                            && file_size > 0
                            && file_size <= 8 * 1024 * 1024
                        {
                            data_sec_indices.push(idx);
                        }
                    }
                }
                0x02 => {
                    if rec.len() >= 24 {
                        symtab_cmd = Some((
                            u32::from_le_bytes(rec[8..12].try_into().unwrap()),
                            u32::from_le_bytes(rec[12..16].try_into().unwrap()),
                            u32::from_le_bytes(rec[16..20].try_into().unwrap()),
                            u32::from_le_bytes(rec[20..24].try_into().unwrap()),
                        ));
                    }
                }
                0x26 => {
                    if rec.len() >= 16 {
                        func_starts_cmd = Some((
                            u32::from_le_bytes(rec[8..12].try_into().unwrap()),
                            u32::from_le_bytes(rec[12..16].try_into().unwrap()),
                        ));
                    }
                }
                0x8000_0033 => {
                    if rec.len() >= 16 {
                        exports_trie_cmd = Some((
                            u32::from_le_bytes(rec[8..12].try_into().unwrap()),
                            u32::from_le_bytes(rec[12..16].try_into().unwrap()),
                        ));
                    }
                }
                0x0c | 0x18 | 0x8000_0018 | 0x1f | 0x8000_001f | 0x8000_0023 | 0x20 => {
                    if rec.len() >= 12 {
                        let stroff = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as usize;
                        if let Some(tail) = rec.get(stroff..) {
                            let lib = cstr_from_slice(tail);
                            if !lib.is_empty() {
                                layout.libraries.push(lib.clone());
                                if matches!(cmd, 0x1f | 0x8000_001f) {
                                    layout.macho_reexports.push(lib);
                                }
                            }
                        }
                    }
                }
                0x8000_001c if rec.len() >= 12 => {
                    let stroff = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as usize;
                    if let Some(tail) = rec.get(stroff..) {
                        let rpath = cstr_from_slice(tail);
                        if !rpath.is_empty() {
                            layout.macho_rpaths.push(rpath);
                        }
                    }
                }
                _ => {}
            }
        }

        // Apply Slide Info v1–v5 & PAC decoding for data/auth/non-__TEXT sections.
        for idx in data_sec_indices {
            let saddr = layout.sections[idx].address;
            let fsize = layout.sections[idx].file_size;
            let Some((sub, mapping, foff)) = self.resolve_va_mapping(saddr) else {
                continue;
            };
            let Some(raw_slice) = sub.bytes.get(foff..foff.saturating_add(fsize)) else {
                continue;
            };
            let mut buf = raw_slice.to_vec();
            if mapping.slide_info_size >= 4
                && let (Ok(so), Ok(sl)) = (
                    usize::try_from(mapping.slide_info_offset),
                    usize::try_from(mapping.slide_info_size),
                )
                && let Some(slide_bytes) = sub.bytes.get(so..so.saturating_add(sl))
            {
                let _ = dsc::apply_slide_to_segment_with_mapping_bytes(
                    &mapping,
                    slide_bytes,
                    |page_va, page_len| {
                        mapping
                            .va_to_file_offset(page_va)
                            .and_then(|po| sub.bytes.get(po..po.checked_add(page_len)?))
                            .map(|s| s.to_vec())
                    },
                    saddr,
                    &mut buf,
                    &mut layout.dsc_pac_pointers,
                );
            }
            layout.sections[idx].data = Some(Arc::from(buf));
        }

        // Resolve __LINKEDIT tables (exports trie, function starts, symtab).
        if let Some((le_vm, _le_vmsz, le_foff, _le_fsz)) = linkedit_seg {
            let linkedit_va = |off: u64| -> Option<u64> {
                off.checked_sub(le_foff).and_then(|d| le_vm.checked_add(d))
            };
            if let Some((exp_off, exp_sz)) = exports_trie_cmd
                && exp_sz > 0
                && let Some(va) = linkedit_va(u64::from(exp_off))
                && let Some(trie) = self.read_va(va, (exp_sz as usize).min(4 * 1024 * 1024))
            {
                for exp in dsc::parse_macho_exports_trie(&trie, entry.address) {
                    if let Some(addr) = exp.address {
                        let is_exec = layout.section(addr).is_some_and(|s| s.executable);
                        let kind = if is_exec {
                            layout.function_starts.push(addr);
                            SymbolKind::Function
                        } else {
                            SymbolKind::Data
                        };
                        layout.symbols.push(Symbol {
                            name: exp.name,
                            address: Some(addr),
                            size: 0,
                            kind,
                        });
                    }
                }
            }
            if let Some((fs_off, fs_sz)) = func_starts_cmd
                && fs_sz > 0
                && let Some(va) = linkedit_va(u64::from(fs_off))
                && let Some(encoded) = self.read_va(va, (fs_sz as usize).min(2 * 1024 * 1024))
            {
                let mut address = entry.address;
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
                    if delta == 0 || layout.function_starts.len() >= 500_000 {
                        break;
                    }
                    let Some(next) = address.checked_add(delta) else {
                        break;
                    };
                    address = next;
                    layout.function_starts.push(address);
                    delta = 0;
                    shift = 0;
                }
            }
            if let Some((symoff, nsyms, stroff, strsize)) = symtab_cmd
                && nsyms > 0
                && let Some(sym_va) = linkedit_va(u64::from(symoff))
                && let Some(str_va) = linkedit_va(u64::from(stroff))
                && let Some((sym_sub, _, sym_sub_off)) = self.resolve_va_mapping(sym_va)
                && let Some((str_sub, _, str_sub_off)) = self.resolve_va_mapping(str_va)
            {
                let stride = if wide { 16usize } else { 12usize };
                let count = (nsyms as usize).min(200_000);
                let str_pool_end = str_sub_off
                    .saturating_add(strsize as usize)
                    .min(str_sub.bytes.len());
                if let (Some(sym_slice), Some(str_pool)) = (
                    sym_sub
                        .bytes
                        .get(sym_sub_off..sym_sub_off.saturating_add(count * stride)),
                    str_sub.bytes.get(str_sub_off..str_pool_end),
                ) {
                    let mut seen_addrs: BTreeSet<(u64, String)> = layout
                        .symbols
                        .iter()
                        .filter_map(|s| Some((s.address?, s.name.clone())))
                        .collect();
                    for idx in 0..count {
                        let rec = &sym_slice[idx * stride..(idx + 1) * stride];
                        let n_type = rec[4];
                        if n_type & 0xE0 != 0 || (n_type & 0x0E) != 0x0E {
                            continue;
                        }
                        let addr = if wide {
                            u64::from_le_bytes(rec[8..16].try_into().unwrap())
                        } else {
                            u64::from(u32::from_le_bytes(rec[8..12].try_into().unwrap()))
                        };
                        if addr == 0 || !seg_ranges.iter().any(|r| r.contains(&addr)) {
                            continue;
                        }
                        let n_strx = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as usize;
                        let Some(tail) = str_pool.get(n_strx..) else {
                            continue;
                        };
                        let name = cstr_from_slice(tail);
                        if name.is_empty() || !seen_addrs.insert((addr, name.clone())) {
                            continue;
                        }
                        let is_exec = layout.section(addr).is_some_and(|s| s.executable);
                        if is_exec {
                            layout.function_starts.push(addr);
                        }
                        layout.symbols.push(Symbol {
                            name,
                            address: Some(addr),
                            size: 0,
                            kind: if is_exec {
                                SymbolKind::Function
                            } else {
                                SymbolKind::Data
                            },
                        });
                    }
                }
            }
        }

        // Local symbols from `.symbols` subcache or embedded localSymbolsOffset.
        for loc in self.local_symbols_for(entry.address) {
            if seg_ranges.iter().any(|r| r.contains(&loc.address)) {
                let is_exec = layout.section(loc.address).is_some_and(|s| s.executable);
                if is_exec {
                    layout.function_starts.push(loc.address);
                }
                if !layout
                    .symbols
                    .iter()
                    .any(|s| s.address == Some(loc.address) && s.name == loc.name)
                {
                    layout.symbols.push(Symbol {
                        name: loc.name,
                        address: Some(loc.address),
                        size: 0,
                        kind: if is_exec {
                            SymbolKind::Function
                        } else {
                            SymbolKind::Data
                        },
                    });
                }
            }
        }

        layout.function_starts.sort_unstable();
        layout.function_starts.dedup();
        layout
            .sections
            .retain(|s| s.address.checked_add(s.size).is_some());
        layout.sections.sort_by_key(|s| s.address);

        let text_src = text_subcache
            .map(|s| s.bytes.clone())
            .unwrap_or_else(|| ByteSource::from(Arc::from(&[][..])));
        layout.slice = 0..text_src.len();

        let id_input = format!(
            "dsc:{}:{}:0x{:X}",
            dsc::format_uuid(&self.header.uuid),
            entry.path,
            entry.address
        );
        let dylib_hash = zeus_core::sha256_hex(id_input.as_bytes());
        let mut analysis = Analysis::with_source_and_hash_skip_metadata(
            text_src.clone(),
            layout,
            dylib_hash,
            true,
            &mut |_| {},
        );

        // Cross-subcache ObjC & Swift extraction (resolves shared `.26.dyldreadonly` selectors & classnames).
        let meta =
            metadata::extract_runtime_metadata_with_memory(self, &text_src, &analysis.layout);
        for cls in &meta.objc_classes {
            for (sel, imp) in cls.methods.iter().chain(cls.class_methods.iter()) {
                if let Some(va) = imp
                    && analysis.layout.section(*va).is_some_and(|s| s.executable)
                {
                    analysis.layout.function_starts.push(*va);
                    analysis.set_symbol_name(*va, format!("-[{} {sel}]", cls.name));
                }
            }
        }
        for cat in &meta.objc_categories {
            for (sel, imp) in &cat.methods {
                if let Some(va) = imp
                    && analysis.layout.section(*va).is_some_and(|s| s.executable)
                {
                    analysis.layout.function_starts.push(*va);
                    let cls = cat.class_name.as_deref().unwrap_or("?");
                    analysis.set_symbol_name(*va, format!("-[{cls}({}) {sel}]", cat.name));
                }
            }
        }
        for blk in &meta.objc_blocks {
            if let Some(va) = blk.invoke_address
                && analysis.layout.section(va).is_some_and(|s| s.executable)
            {
                analysis.layout.function_starts.push(va);
                analysis.set_symbol_name(va, format!("__block_invoke_0x{:X}", blk.literal_address));
            }
        }
        analysis.metadata = meta;
        Ok(analysis)
    }

    /// Resolve stub-island / branch-pool targets and cross-image ObjC/Swift xrefs for `image_id`.
    pub fn record_stub_and_metadata_xrefs(&self, ws: &mut Workspace, image_id: u32) {
        let Some(img) = ws.image(image_id) else {
            return;
        };
        let mut discovered_stubs: Vec<(u64, DscStubTarget, Option<String>, Option<u32>)> =
            Vec::new();
        let mut seen_stubs = BTreeSet::new();

        // Check decoded calls from startup instructions whose targets fall outside this dylib.
        let mut handle_target = |target: u64| {
            if img.analysis.layout.section(target).is_none()
                && seen_stubs.insert(target)
                && let Some((stub, resolved_label)) = self.resolve_stub_label(target)
            {
                let owner = self.image_owning_va(stub.target_va);
                let target_id = owner.and_then(|o| {
                    ws.images()
                        .find(|m| m.meta.install_name.as_deref() == Some(o.path.as_str()))
                        .map(|m| m.meta.id)
                });
                let sym = if stub.objc_selector.is_some() {
                    Some(resolved_label)
                } else {
                    ws.image_at(stub.target_va)
                        .and_then(|m| m.analysis.symbol(stub.target_va).map(str::to_owned))
                        .or(Some(resolved_label))
                };
                discovered_stubs.push((target, stub, sym, target_id));
            }
        };
        if img.analysis.has_compact_instructions() {
            for c in &img.analysis.compact_instructions {
                if matches!(c.flow(), Flow::Call | Flow::Jump)
                    && let Some(target) = c.target()
                {
                    handle_target(target);
                }
            }
        } else {
            for insn in &img.analysis.instructions {
                if matches!(insn.flow, Flow::Call | Flow::Jump)
                    && let Some(target) = insn.target
                {
                    handle_target(target);
                }
            }
        }

        // Also scan __objc_stubs / __auth_stubs / __stubs if present inside this dylib.
        for sec in img
            .analysis
            .layout
            .sections
            .iter()
            .filter(|s| matches!(s.name.as_str(), "__stubs" | "__auth_stubs" | "__objc_stubs"))
        {
            let step = match sec.name.as_str() {
                "__objc_stubs" => 32u64,
                _ => 12u64,
            };
            let max = sec.size.min(step * 65_536);
            let mut off = 0u64;
            while off + step <= max {
                let stub_va = sec.address + off;
                if seen_stubs.insert(stub_va)
                    && let Some((stub, resolved_label)) = self.resolve_stub_label(stub_va)
                {
                    let owner = self.image_owning_va(stub.target_va);
                    let target_id = owner.and_then(|o| {
                        ws.images()
                            .find(|m| m.meta.install_name.as_deref() == Some(o.path.as_str()))
                            .map(|m| m.meta.id)
                    });
                    let sym = if stub.objc_selector.is_some() {
                        Some(resolved_label)
                    } else {
                        ws.image_at(stub.target_va)
                            .and_then(|m| m.analysis.symbol(stub.target_va).map(str::to_owned))
                            .or(Some(resolved_label))
                    };
                    discovered_stubs.push((stub_va, stub, sym, target_id));
                }
                off += step;
            }
        }

        // Collect ObjC / Swift cross-image xrefs from extracted metadata.
        let mut xrefs = Vec::new();
        let meta = &img.analysis.metadata;
        for cls in &meta.objc_classes {
            if let Some(sup_va) = cls.superclass_address
                && img.analysis.layout.section(sup_va).is_none()
            {
                let to_img = ws.image_at(sup_va).map_or(image_id, |m| m.meta.id);
                xrefs.push(CrossImageXref {
                    from_image: image_id,
                    from_addr: cls.address,
                    to_image: to_img,
                    to_addr: sup_va,
                    kind: CrossXrefKind::ObjcSuperclass,
                    symbol: cls.superclass.clone(),
                });
            }
        }
        for &(slot_va, ref sel) in meta.objc_selector_refs.iter().take(65_536) {
            xrefs.push(CrossImageXref {
                from_image: image_id,
                from_addr: slot_va,
                to_image: image_id,
                to_addr: slot_va,
                kind: CrossXrefKind::ObjcSelector,
                symbol: Some(sel.clone()),
            });
        }
        for blk in &meta.objc_blocks {
            if let Some(inv) = blk.invoke_address {
                xrefs.push(CrossImageXref {
                    from_image: image_id,
                    from_addr: blk.literal_address,
                    to_image: image_id,
                    to_addr: inv,
                    kind: CrossXrefKind::ObjcBlock,
                    symbol: None,
                });
            }
        }
        for conf in &meta.swift_conformances {
            if let Some(proto_va) = conf.protocol_address {
                let to_img = ws.image_at(proto_va).map_or(image_id, |m| m.meta.id);
                xrefs.push(CrossImageXref {
                    from_image: image_id,
                    from_addr: conf.descriptor_address,
                    to_image: to_img,
                    to_addr: proto_va,
                    kind: CrossXrefKind::SwiftConformance,
                    symbol: conf.protocol_name.clone(),
                });
            }
            for &w in &conf.witnesses {
                let to_img = ws.image_at(w).map_or(image_id, |m| m.meta.id);
                xrefs.push(CrossImageXref {
                    from_image: image_id,
                    from_addr: conf.descriptor_address,
                    to_image: to_img,
                    to_addr: w,
                    kind: CrossXrefKind::SwiftWitness,
                    symbol: conf.protocol_name.clone(),
                });
            }
        }

        for (stub_va, stub, sym_opt, target_id_opt) in discovered_stubs {
            if let Some(slot_va) = stub.got_slot_va {
                ws.insert_slot_binding(slot_va, stub.target_va);
            }
            ws.insert_stub_redirect(stub_va, stub.target_va);
            if let Some(sym) = &sym_opt
                && let Some(m) = ws.image_mut(image_id)
            {
                m.analysis.set_symbol_name(stub_va, sym.clone());
            }
            ws.add_cross_xref(CrossImageXref {
                from_image: image_id,
                from_addr: stub_va,
                to_image: target_id_opt.unwrap_or(image_id),
                to_addr: stub.target_va,
                kind: CrossXrefKind::StubCall,
                symbol: sym_opt,
            });
        }
        for xref in xrefs {
            ws.add_cross_xref(xref);
        }
    }

    /// Resolve external stub-island / `objc_msgSend$sel` targets called from any newly decoded
    /// function `func_addr`, updating `ws` symbols/xrefs and returning `(stub_va, name)` updates.
    pub fn resolve_function_stubs(
        &self,
        ws: &mut Workspace,
        image_id: u32,
        func_addr: u64,
    ) -> Vec<(u64, String)> {
        let Some(img) = ws.image(image_id) else {
            return Vec::new();
        };
        let Some(func) = img.analysis.function(func_addr) else {
            return Vec::new();
        };
        let start = func.start;
        let end = func.end.max(func.start);
        let mut seen = BTreeSet::new();
        let mut found = Vec::new();
        let mut handle_fn_target = |target: u64| {
            if img.analysis.layout.section(target).is_none()
                && seen.insert(target)
                && let Some((stub, label)) = self.resolve_stub_label(target)
            {
                let owner = self.image_owning_va(stub.target_va);
                let target_id = owner.and_then(|o| {
                    ws.images()
                        .find(|m| m.meta.install_name.as_deref() == Some(o.path.as_str()))
                        .map(|m| m.meta.id)
                });
                let sym = if stub.objc_selector.is_some() {
                    label
                } else {
                    ws.image_at(stub.target_va)
                        .and_then(|m| m.analysis.symbol(stub.target_va).map(str::to_owned))
                        .unwrap_or(label)
                };
                found.push((target, stub, sym, target_id));
            }
        };
        if img.analysis.has_compact_instructions() {
            let range = img.analysis.instruction_range(start, end.saturating_add(1));
            for c in &img.analysis.compact_instructions[range] {
                if matches!(c.flow(), Flow::Call | Flow::Jump)
                    && let Some(target) = c.target()
                {
                    handle_fn_target(target);
                }
            }
        } else {
            for insn in &img.analysis.instructions {
                if insn.address < start || insn.address > end {
                    continue;
                }
                if matches!(insn.flow, Flow::Call | Flow::Jump)
                    && let Some(target) = insn.target
                {
                    handle_fn_target(target);
                }
            }
        }
        let mut updates = Vec::with_capacity(found.len());
        for (stub_va, stub, sym, target_id) in found {
            if let Some(slot_va) = stub.got_slot_va {
                ws.insert_slot_binding(slot_va, stub.target_va);
            }
            ws.insert_stub_redirect(stub_va, stub.target_va);
            if let Some(m) = ws.image_mut(image_id) {
                m.analysis.set_symbol_name(stub_va, sym.clone());
            }
            let kind = if stub.objc_selector.is_some() {
                CrossXrefKind::ObjcSelector
            } else {
                CrossXrefKind::StubCall
            };
            ws.add_cross_xref(CrossImageXref {
                from_image: image_id,
                from_addr: stub_va,
                to_image: target_id.unwrap_or(image_id),
                to_addr: stub.target_va,
                kind,
                symbol: Some(sym.clone()),
            });
            updates.push((stub_va, sym));
        }
        updates
    }
}

impl MetadataMemory for DscSession {
    fn read_va(&self, va: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.read_va(va, len).map(Cow::Owned)
    }

    fn is_executable(&self, va: u64) -> bool {
        self.resolve_va_mapping(va)
            .is_some_and(|(_, m, _)| (m.init_prot & 4) != 0 || (m.max_prot & 4) != 0)
    }

    fn relative_selector_base(&self) -> Option<u64> {
        self.objc_relative_selector_base()
    }

    fn decode_pointer(&self, raw: u64, slot_va: u64) -> Option<u64> {
        if raw == 0 {
            return None;
        }
        if let Some(decoded) = self.decode_pointer_at(slot_va, raw)
            && decoded.target_va != 0
            && self.subcache_for_va(decoded.target_va).is_some()
        {
            return Some(decoded.target_va);
        }
        if self.subcache_for_va(raw).is_some() {
            return Some(raw);
        }
        let low48 = raw & 0x0000_FFFF_FFFF_FFFF;
        if low48 != 0 && self.subcache_for_va(low48).is_some() {
            return Some(low48);
        }
        None
    }
}

fn cstr_from_slice(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
