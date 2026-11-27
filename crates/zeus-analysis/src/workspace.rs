use crate::{Document, analysis::Analysis, index};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Path, PathBuf},
};
use zeus_core::{
    ByteSource,
    arch::{Layout, PeExportTarget, PeSymbol, SymbolKind},
    db::{IndexCounts, ZeusDb},
    project::Project,
    workspace::{CrossImageXref, CrossXrefKind, ImageOrigin, MountedImageMeta, WorkspaceManifest},
};
use zeus_formats::binary;

pub const WORKSPACE_MANIFEST_KEY: &str = "workspace_manifest_v1";
pub const WORKSPACE_XREFS_KEY: &str = "workspace_cross_xrefs_v1";
pub const WORKSPACE_BINDINGS_KEY: &str = "workspace_slot_bindings_v1";
pub const WORKSPACE_STUBS_KEY: &str = "workspace_stub_redirects_v1";

const DEFAULT_REBASE_START: u64 = 0x2_0000_0000;
const REBASE_ALIGN: u64 = 0x1_0000;

#[derive(Clone)]
pub struct MountedImage {
    pub meta: MountedImageMeta,
    pub analysis: Analysis,
}

impl MountedImage {
    pub fn range(&self) -> Range<u64> {
        self.meta
            .mapped_base
            .range_to(self.meta.mapped_base.saturating_add(self.meta.mapped_size))
    }
}

trait RangeExt {
    fn range_to(self, end: Self) -> Range<Self>
    where
        Self: Sized;
}

impl RangeExt for u64 {
    fn range_to(self, end: Self) -> Range<Self> {
        self..end
    }
}

#[derive(Clone)]
pub struct Workspace {
    primary_id: u32,
    next_id: u32,
    images: BTreeMap<u32, MountedImage>,
    cross_xrefs: Vec<CrossImageXref>,
    slot_bindings: BTreeMap<u64, u64>,
    stub_redirects: BTreeMap<u64, u64>,
    pub dsc_cache_path: Option<PathBuf>,
    pub apk_path: Option<PathBuf>,
    pub apk_abi: Option<String>,
    pub search_dirs: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct PersistedBindings {
    slots: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize)]
struct PersistedStubs {
    stubs: Vec<(u64, u64)>,
}

impl Workspace {
    pub fn from_document(doc: &Document) -> Self {
        let origin = match &doc.path {
            Some(path) => ImageOrigin::File { path: path.clone() },
            None => ImageOrigin::Memory {
                label: doc.title.clone(),
            },
        };
        Self::from_analysis(doc.title.clone(), None, origin, doc.analysis.clone())
    }

    pub fn from_analysis(
        name: String,
        install_name: Option<String>,
        origin: ImageOrigin,
        analysis: Analysis,
    ) -> Self {
        let (mapped_base, mapped_size) = layout_span(&analysis.layout);
        let meta = MountedImageMeta {
            id: 1,
            name,
            install_name,
            origin,
            format: analysis.layout.format.to_owned(),
            architecture: analysis.layout.architecture,
            endian: analysis.layout.endian,
            bits: analysis.layout.bits,
            preferred_base: analysis.layout.image_base.unwrap_or(mapped_base),
            mapped_base,
            mapped_size,
            slide: 0,
            sha256: analysis.hash.clone(),
            dependencies: analysis.layout.libraries.clone(),
            is_primary: true,
        };
        let mut images = BTreeMap::new();
        images.insert(1, MountedImage { meta, analysis });
        Self {
            primary_id: 1,
            next_id: 2,
            images,
            cross_xrefs: Vec::new(),
            slot_bindings: BTreeMap::new(),
            stub_redirects: BTreeMap::new(),
            dsc_cache_path: None,
            apk_path: None,
            apk_abi: None,
            search_dirs: Vec::new(),
        }
    }

    pub fn primary_id(&self) -> u32 {
        self.primary_id
    }

    pub fn primary(&self) -> &MountedImage {
        self.images
            .get(&self.primary_id)
            .expect("workspace always has a primary image")
    }

    pub fn primary_mut(&mut self) -> &mut MountedImage {
        self.images
            .get_mut(&self.primary_id)
            .expect("workspace always has a primary image")
    }

    pub fn images(&self) -> impl Iterator<Item = &MountedImage> {
        self.images.values()
    }

    pub fn extra_analyses(&self) -> Vec<&Analysis> {
        self.images
            .iter()
            .filter(|&(id, _)| *id != self.primary_id)
            .map(|(_, img)| &img.analysis)
            .collect()
    }

    pub fn image(&self, id: u32) -> Option<&MountedImage> {
        self.images.get(&id)
    }

    pub fn image_mut(&mut self, id: u32) -> Option<&mut MountedImage> {
        self.images.get_mut(&id)
    }

    pub fn image_by_name(&self, name: &str) -> Option<&MountedImage> {
        let lower = name.to_ascii_lowercase();
        self.images.values().find(|img| {
            img.meta.name.to_ascii_lowercase() == lower
                || img
                    .meta
                    .install_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase() == lower)
        })
    }

    pub fn image_at(&self, va: u64) -> Option<&MountedImage> {
        self.images
            .values()
            .find(|img| img.analysis.layout.section(va).is_some())
            .or_else(|| {
                self.images.values().find(|img| {
                    let r = img.range();
                    r.start < r.end && r.contains(&va)
                })
            })
    }

    pub fn cross_xrefs(&self) -> &[CrossImageXref] {
        &self.cross_xrefs
    }

    pub fn add_cross_xref(&mut self, xref: CrossImageXref) {
        if !self.cross_xrefs.contains(&xref) {
            self.cross_xrefs.push(xref);
        }
    }

    pub fn slot_bindings(&self) -> &BTreeMap<u64, u64> {
        &self.slot_bindings
    }

    pub fn stub_redirects(&self) -> &BTreeMap<u64, u64> {
        &self.stub_redirects
    }

    pub fn insert_slot_binding(&mut self, slot: u64, target: u64) {
        self.slot_bindings.insert(slot, target);
    }

    pub fn insert_stub_redirect(&mut self, stub: u64, target: u64) {
        self.stub_redirects.insert(stub, target);
    }

    pub fn allocate_base(&self, size: u64, alignment: u64) -> Result<u64, String> {
        let align = alignment.max(0x1000);
        let span = size.max(0x1000).next_multiple_of(align);
        let mut occupied: Vec<Range<u64>> = self
            .images
            .values()
            .map(MountedImage::range)
            .filter(|r| r.start < r.end)
            .collect();
        occupied.sort_by_key(|r| r.start);
        let mut candidate = if self.primary().meta.bits <= 32 {
            0x2000_0000_u64
        } else {
            DEFAULT_REBASE_START
        };
        loop {
            let end = candidate
                .checked_add(span)
                .ok_or("Workspace virtual address space exhausted.")?;
            let overlap = occupied.iter().find(|r| r.start < end && candidate < r.end);
            let Some(hit) = overlap else {
                return Ok(candidate);
            };
            candidate = hit.end.next_multiple_of(align);
        }
    }

    pub fn has_collision(&self, range: &Range<u64>) -> bool {
        if range.start >= range.end {
            return false;
        }
        self.images.values().any(|img| {
            let existing = img.range();
            existing.start < existing.end
                && existing.start < range.end
                && range.start < existing.end
        })
    }

    pub fn mount_analysis(
        &mut self,
        name: String,
        install_name: Option<String>,
        origin: ImageOrigin,
        preferred_base: u64,
        slide: i64,
        analysis: Analysis,
    ) -> Result<u32, String> {
        if let ImageOrigin::DscDylib { header_address, .. } = &origin
            && let Some(existing) = self.images.values().find(|img| {
                matches!(
                    &img.meta.origin,
                    ImageOrigin::DscDylib { header_address: h, .. } if h == header_address
                )
            })
        {
            return Ok(existing.meta.id);
        }
        let (mapped_base, mapped_size) = layout_span(&analysis.layout);
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let meta = MountedImageMeta {
            id,
            name,
            install_name,
            origin,
            format: analysis.layout.format.to_owned(),
            architecture: analysis.layout.architecture,
            endian: analysis.layout.endian,
            bits: analysis.layout.bits,
            preferred_base,
            mapped_base,
            mapped_size,
            slide,
            sha256: analysis.hash.clone(),
            dependencies: analysis.layout.libraries.clone(),
            is_primary: false,
        };
        self.images.insert(id, MountedImage { meta, analysis });
        self.resolve_import_links();
        Ok(id)
    }

    pub fn mount_file(&mut self, path: &Path, preferred_base: Option<u64>) -> Result<u32, String> {
        let abs = std::fs::canonicalize(path)
            .map_err(|e| format!("Could not resolve {}: {e}", path.display()))?;
        if let Some(existing) = self
            .images
            .values()
            .find(|img| matches!(&img.meta.origin, ImageOrigin::File { path: p } if p == &abs))
        {
            return Ok(existing.meta.id);
        }
        let bytes =
            ByteSource::open(&abs).map_err(|e| format!("Could not open {}: {e}", abs.display()))?;
        let hash = bytes
            .sha256()
            .map_err(|e| format!("Could not hash {}: {e}", abs.display()))?;
        let layout = binary::parse(&bytes, None, None)?;
        let name = zeus_core::file_title(&abs);
        let (span_base, span_size) = layout_span(&layout);
        let orig_base = layout.image_base.unwrap_or(span_base);
        let target_base = match preferred_base {
            Some(base) => base,
            None if self.has_collision(&(span_base..span_base.saturating_add(span_size)))
                || orig_base == 0 =>
            {
                self.allocate_base(span_size.max(0x1000), REBASE_ALIGN)?
            }
            None => orig_base,
        };
        let slide = target_base.wrapping_sub(orig_base) as i64;
        let analysis = if target_base != orig_base {
            match layout.format {
                "PE" if layout.bits == 64 => {
                    let relocated = binary::rebase_pe64(&bytes, &layout, target_base)?;
                    let reloc_src = ByteSource::from(std::sync::Arc::from(relocated));
                    let reloc_layout = binary::parse(&reloc_src, None, None)?;
                    Analysis::with_source_and_hash(
                        reloc_src,
                        reloc_layout,
                        hash,
                        false,
                        &mut |_| {},
                    )
                }
                "ELF" => {
                    let rebased = binary::rebase_elf(&bytes, &layout, target_base)?;
                    Analysis::with_source_and_hash(bytes, rebased, hash, false, &mut |_| {})
                }
                "Mach-O" => {
                    let rebased = binary::rebase_macho(&bytes, &layout, target_base)?;
                    Analysis::with_source_and_hash(bytes, rebased, hash, false, &mut |_| {})
                }
                _ => {
                    let mut rebased = layout;
                    rebase_layout_simple(&mut rebased, slide);
                    Analysis::with_source_and_hash(bytes, rebased, hash, false, &mut |_| {})
                }
            }
        } else {
            Analysis::with_source_and_hash(bytes, layout, hash, false, &mut |_| {})
        };
        self.mount_analysis(
            name,
            None,
            ImageOrigin::File { path: abs },
            orig_base,
            slide,
            analysis,
        )
    }

    /// Mount an image from `path` (or locate existing primary) and transitively mount its
    /// dependencies using platform-specific search rules (PE/WinSxS, ELF `$ORIGIN`/RPATH/RUNPATH, Mach-O `@rpath`/`@loader_path`).
    pub fn mount_with_dependencies(
        &mut self,
        path: &Path,
        search_dirs: &[PathBuf],
    ) -> Result<Vec<u32>, String> {
        let abs = std::fs::canonicalize(path)
            .map_err(|e| format!("Could not resolve {}: {e}", path.display()))?;
        for d in search_dirs {
            if !self.search_dirs.contains(d) {
                self.search_dirs.push(d.clone());
            }
        }
        let root_id = if matches!(&self.primary().meta.origin, ImageOrigin::File { path: p } if p == &abs)
        {
            self.primary_id
        } else {
            self.mount_file(&abs, None)?
        };
        let exe_dir = abs.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        let mut mounted_ids = vec![root_id];
        let mut queue: Vec<(u32, PathBuf, usize)> = vec![(root_id, abs, 0)];
        let mut visited_libs: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();

        while let Some((img_id, img_path, depth)) = queue.pop() {
            if depth >= 8 {
                continue;
            }
            let Some(img) = self.images.get(&img_id) else {
                continue;
            };
            let format = img.analysis.layout.format;
            let mut libs = img.analysis.layout.libraries.clone();
            if format == "PE" {
                for exp in &img.analysis.layout.pe_exports {
                    if let PeExportTarget::Forward { library, .. } = &exp.target {
                        let dll = if library.to_ascii_lowercase().ends_with(".dll") {
                            library.clone()
                        } else {
                            format!("{library}.dll")
                        };
                        if !libs.iter().any(|l| l.eq_ignore_ascii_case(&dll)) {
                            libs.push(dll);
                        }
                    }
                }
            } else if format == "Mach-O" {
                for re in &img.analysis.layout.macho_reexports {
                    if !libs.contains(re) {
                        libs.push(re.clone());
                    }
                }
                for (dep_lib, _) in img.analysis.layout.macho_export_reexports.values() {
                    if !libs.contains(dep_lib) {
                        libs.push(dep_lib.clone());
                    }
                }
            }
            let macho_rpaths = img.analysis.layout.macho_rpaths.clone();
            let elf_rpaths = {
                let mut combined = img.analysis.layout.elf_rpath.clone();
                combined.extend(img.analysis.layout.elf_runpath.clone());
                combined
            };
            let loader_dir = img_path.parent().unwrap_or_else(|| Path::new("."));
            let extra_dirs = self.search_dirs.clone();

            for dep in libs {
                let dep_key = format!("{format}:{}", dep.to_ascii_lowercase());
                if !visited_libs.insert(dep_key) {
                    continue;
                }
                let resolved = resolve_dependency_path(
                    format,
                    &dep,
                    &exe_dir,
                    loader_dir,
                    &extra_dirs,
                    &macho_rpaths,
                    &elf_rpaths,
                );
                let Some(dep_path) = resolved else {
                    continue;
                };
                if let Ok(dep_id) = self.mount_file(&dep_path, None) {
                    if !mounted_ids.contains(&dep_id) {
                        mounted_ids.push(dep_id);
                    }
                    queue.push((dep_id, dep_path, depth + 1));
                }
            }
        }
        self.resolve_import_links();
        Ok(mounted_ids)
    }

    /// Open an Android `.apk` bundle by extracting `lib/<abi>/*.so` and mounting all native libs.
    pub fn open_apk(apk_path: &Path, abi: Option<&str>) -> Result<Self, String> {
        let abs = std::fs::canonicalize(apk_path)
            .map_err(|e| format!("Could not resolve {}: {e}", apk_path.display()))?;
        let apk_bytes = std::fs::read(&abs)
            .map_err(|e| format!("Could not read APK {}: {e}", abs.display()))?;
        let mut libs = zeus_formats::apk::extract_apk_native_libs(&apk_bytes, abi)?;
        if libs.is_empty() {
            return Err("APK contains no extractable native ELF shared libraries.".into());
        }
        // Prefer the library with JNI_OnLoad / most JNI exports / first alphabetically as primary.
        libs.sort_by(|a, b| {
            let a_onload = a.jni_exports.iter().any(|j| j.symbol == "JNI_OnLoad");
            let b_onload = b.jni_exports.iter().any(|j| j.symbol == "JNI_OnLoad");
            b_onload
                .cmp(&a_onload)
                .then_with(|| b.jni_exports.len().cmp(&a.jni_exports.len()))
                .then_with(|| a.basename.cmp(&b.basename))
        });

        let chosen_abi = libs[0].abi.clone();
        let primary_lib = libs.remove(0);
        let p_src = ByteSource::from(std::sync::Arc::<[u8]>::from(primary_lib.bytes));
        let p_hash = p_src.sha256().map_err(|e| e.to_string())?;
        let p_layout_raw = binary::parse(&p_src, None, None)?;
        let (p_orig, _) = layout_span(&p_layout_raw);
        let p_target = if p_orig == 0 { 0x1_0000_0000 } else { p_orig };
        let p_layout = if p_target != p_orig {
            binary::rebase_elf(&p_src, &p_layout_raw, p_target)?
        } else {
            p_layout_raw
        };
        let p_analysis =
            Analysis::with_source_and_hash(p_src, p_layout, p_hash, false, &mut |_| {});
        let mut ws = Self::from_analysis(
            primary_lib.basename.clone(),
            Some(primary_lib.basename),
            ImageOrigin::ApkMember {
                apk_path: abs.clone(),
                member_path: primary_lib.path,
                abi: chosen_abi.clone(),
            },
            p_analysis,
        );
        ws.apk_path = Some(abs.clone());
        ws.apk_abi = Some(chosen_abi.clone());

        for lib in libs {
            let src = ByteSource::from(std::sync::Arc::<[u8]>::from(lib.bytes));
            let hash = src.sha256().map_err(|e| e.to_string())?;
            let raw_layout = binary::parse(&src, None, None)?;
            let (orig_base, orig_size) = layout_span(&raw_layout);
            let target_base = if orig_base == 0
                || ws.has_collision(&(orig_base..orig_base.saturating_add(orig_size)))
            {
                ws.allocate_base(orig_size, REBASE_ALIGN)?
            } else {
                orig_base
            };
            let rebased = binary::rebase_elf(&src, &raw_layout, target_base)?;
            let slide = target_base.wrapping_sub(orig_base) as i64;
            let analysis = Analysis::with_source_and_hash(src, rebased, hash, false, &mut |_| {});
            ws.mount_analysis(
                lib.basename.clone(),
                Some(lib.basename),
                ImageOrigin::ApkMember {
                    apk_path: abs.clone(),
                    member_path: lib.path,
                    abi: lib.abi,
                },
                orig_base,
                slide,
                analysis,
            )?;
        }
        ws.resolve_import_links();
        Ok(ws)
    }

    /// Mount all native `.so` libraries from `apk_path` into an existing `Workspace`.
    pub fn mount_apk(&mut self, apk_path: &Path, abi: Option<&str>) -> Result<Vec<u32>, String> {
        let abs = std::fs::canonicalize(apk_path)
            .map_err(|e| format!("Could not resolve {}: {e}", apk_path.display()))?;
        let apk_bytes = std::fs::read(&abs)
            .map_err(|e| format!("Could not read APK {}: {e}", abs.display()))?;
        let libs = zeus_formats::apk::extract_apk_native_libs(&apk_bytes, abi)?;
        self.apk_path = Some(abs.clone());
        if let Some(first) = libs.first() {
            self.apk_abi = Some(first.abi.clone());
        }
        let mut mounted = Vec::new();
        for lib in libs {
            if let Some(existing) = self.images.values().find(|img| {
                matches!(
                    &img.meta.origin,
                    ImageOrigin::ApkMember { apk_path: p, member_path: m, .. }
                        if p == &abs && m == &lib.path
                )
            }) {
                mounted.push(existing.meta.id);
                continue;
            }
            let src = ByteSource::from(std::sync::Arc::<[u8]>::from(lib.bytes));
            let hash = src.sha256().map_err(|e| e.to_string())?;
            let raw_layout = binary::parse(&src, None, None)?;
            let (span_base, span_size) = layout_span(&raw_layout);
            let orig_base = raw_layout.image_base.unwrap_or(span_base);
            let target_base = if orig_base == 0
                || self.has_collision(&(span_base..span_base.saturating_add(span_size)))
            {
                self.allocate_base(span_size.max(0x1000), REBASE_ALIGN)?
            } else {
                orig_base
            };
            let rebased = if target_base != orig_base {
                binary::rebase_elf(&src, &raw_layout, target_base)?
            } else {
                raw_layout
            };
            let slide = target_base.wrapping_sub(orig_base) as i64;
            let analysis = Analysis::with_source_and_hash(src, rebased, hash, false, &mut |_| {});
            let id = self.mount_analysis(
                lib.basename.clone(),
                Some(lib.basename),
                ImageOrigin::ApkMember {
                    apk_path: abs.clone(),
                    member_path: lib.path,
                    abi: lib.abi,
                },
                orig_base,
                slide,
                analysis,
            )?;
            mounted.push(id);
        }
        self.resolve_import_links();
        Ok(mounted)
    }

    pub fn unmount_image(&mut self, id: u32) -> Result<(), String> {
        if id == self.primary_id {
            return Err("Cannot unmount the primary workspace image.".into());
        }
        if self.images.remove(&id).is_none() {
            return Err(format!("No mounted image with id {id}."));
        }
        self.cross_xrefs
            .retain(|x| x.from_image != id && x.to_image != id);
        self.slot_bindings.clear();
        self.stub_redirects.clear();
        self.resolve_import_links();
        Ok(())
    }

    pub fn read_virtual(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let image = self.image_at(va)?;
        let section = image.analysis.layout.section(va)?;
        let delta = usize::try_from(va - section.address).ok()?;
        let payload = &image.analysis.bytes[image.analysis.layout.slice.clone()];
        let bytes = section.bytes(payload);
        bytes
            .get(delta..delta.checked_add(len)?)
            .map(|s| s.to_vec())
    }

    pub fn resolve_location(&self, spec: &str) -> Result<(u32, u64), String> {
        let trimmed = spec.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            let addr = u64::from_str_radix(hex, 16)
                .map_err(|_| format!("Invalid hexadecimal address '{spec}'."))?;
            let id = self
                .image_at(addr)
                .map(|img| img.meta.id)
                .unwrap_or(self.primary_id);
            return Ok((id, addr));
        }
        if let Some((img_name, sym)) = trimmed.split_once('!') {
            if let Some(img) = self.image_by_name(img_name)
                && let Some(addr) = find_symbol_in_analysis(&img.analysis, sym)
            {
                return Ok((img.meta.id, addr));
            }
            return Err(format!("Symbol '{sym}' not found in '{img_name}'."));
        }
        for img in self.images.values() {
            if let Some(addr) = find_symbol_in_analysis(&img.analysis, trimmed) {
                return Ok((img.meta.id, addr));
            }
        }
        Err(format!("Location '{spec}' not found in workspace."))
    }

    /// Link PE IAT/forwarders, ELF GOT/PLT, Mach-O GOT/stubs, and direct cross-image calls.
    pub fn resolve_import_links(&mut self) {
        let ids: Vec<u32> = self.images.keys().copied().collect();
        if ids.len() < 2 {
            return;
        }
        // Build global & per-image export tables.
        type PeImageExports<'a> = (
            u32,
            BTreeMap<String, &'a PeExportTarget>,
            BTreeMap<u32, &'a PeExportTarget>,
        );
        let mut exports_by_name: BTreeMap<String, (u32, u64, String)> = BTreeMap::new();
        let mut strong_exports: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut pe_exports_by_image: BTreeMap<String, PeImageExports<'_>> = BTreeMap::new();
        type MachoReexportMap<'a> = BTreeMap<String, (u32, &'a BTreeMap<String, (String, String)>)>;
        let mut macho_reexports_by_image: MachoReexportMap<'_> = BTreeMap::new();

        for img in self.images.values() {
            let id = img.meta.id;
            let key = img.meta.name.to_ascii_lowercase();
            let mut by_name = BTreeMap::new();
            let mut by_ord = BTreeMap::new();
            for exp in &img.analysis.layout.pe_exports {
                by_ord.insert(exp.ordinal, &exp.target);
                for n in &exp.names {
                    by_name.insert(n.clone(), &exp.target);
                }
            }
            if !by_name.is_empty() || !by_ord.is_empty() {
                pe_exports_by_image.insert(key.clone(), (id, by_name, by_ord));
            }
            if img.analysis.layout.format == "Mach-O"
                && !img.analysis.layout.macho_export_reexports.is_empty()
            {
                macho_reexports_by_image.insert(
                    key.clone(),
                    (id, &img.analysis.layout.macho_export_reexports),
                );
                if let Some(base) = img.meta.name.split('.').next() {
                    macho_reexports_by_image.insert(
                        base.to_ascii_lowercase(),
                        (id, &img.analysis.layout.macho_export_reexports),
                    );
                }
                if let Some(inst) = &img.meta.install_name {
                    macho_reexports_by_image.insert(
                        inst.to_ascii_lowercase(),
                        (id, &img.analysis.layout.macho_export_reexports),
                    );
                }
            }
            let weak_set = &img.analysis.layout.elf_weak_symbols;
            let mut record_export = |key_name: &str, sym_name: &str, va: u64, is_strong: bool| {
                if is_strong {
                    strong_exports.insert(key_name.to_owned());
                    exports_by_name.insert(key_name.to_owned(), (id, va, sym_name.to_owned()));
                } else if !strong_exports.contains(key_name) {
                    exports_by_name
                        .entry(key_name.to_owned())
                        .or_insert_with(|| (id, va, sym_name.to_owned()));
                }
            };
            for sym in &img.analysis.layout.symbols {
                if sym.kind == SymbolKind::Import {
                    continue;
                }
                let Some(addr) = sym.address else {
                    continue;
                };
                if addr == 0 {
                    continue;
                }
                let bare = sym.name.split('@').next().unwrap_or(&sym.name);
                let is_strong = !weak_set.contains(&sym.name) && !weak_set.contains(bare);
                record_export(bare, bare, addr, is_strong);
                let no_under = bare.trim_start_matches('_');
                if !no_under.is_empty() && no_under != bare {
                    record_export(no_under, bare, addr, is_strong);
                }
            }
            for func in &img.analysis.functions {
                if !func.name.starts_with("sub_") && !func.name.starts_with("fn_") {
                    let is_strong = !weak_set.contains(&func.name);
                    record_export(&func.name, &func.name, func.start, is_strong);
                    let no_under = func.name.trim_start_matches('_');
                    if !no_under.is_empty() && no_under != func.name {
                        record_export(no_under, &func.name, func.start, is_strong);
                    }
                }
            }
        }

        let mut new_xrefs = Vec::new();
        let mut new_slot_bindings = Vec::new();
        let mut new_stub_redirects = Vec::new();
        let mut symbol_updates: Vec<(u32, u64, String)> = Vec::new();

        for &caller_id in &ids {
            let caller = &self.images[&caller_id];
            // 1. PE IAT & export forwarding
            if caller.analysis.layout.format == "PE" {
                for sym in &caller.analysis.layout.symbols {
                    if sym.kind != SymbolKind::Import {
                        continue;
                    }
                    let (Some(slot), Some((lib, imp_name))) =
                        (sym.address, sym.name.split_once('!'))
                    else {
                        continue;
                    };
                    let cur_lib = lib.to_ascii_lowercase();
                    let mut cur_sym = caller
                        .analysis
                        .layout
                        .pe_ordinal_imports
                        .get(&slot)
                        .map_or_else(
                            || PeSymbol::Name(imp_name.to_owned()),
                            |&o| PeSymbol::Ordinal(u32::from(o)),
                        );
                    let mut forwarded = false;
                    let mut candidates: Vec<String> = Vec::new();
                    candidates.push(cur_lib.clone());
                    if let Some(mapped) = resolve_windows_api_set(&cur_lib) {
                        forwarded = true;
                        for &phys in mapped {
                            candidates.push(phys.to_owned());
                        }
                    }
                    let mut active_lib = candidates.remove(0);
                    'forward_loop: for _ in 0..16 {
                        if !pe_exports_by_image.contains_key(&active_lib) {
                            while let Some(next) = candidates.first().cloned() {
                                candidates.remove(0);
                                if pe_exports_by_image.contains_key(&next) {
                                    active_lib = next;
                                    break;
                                }
                            }
                        }
                        let Some(&(target_id, ref names_map, ref ords_map)) =
                            pe_exports_by_image.get(&active_lib)
                        else {
                            break 'forward_loop;
                        };
                        let found = match &cur_sym {
                            PeSymbol::Name(n) => names_map.get(n).copied(),
                            PeSymbol::Ordinal(o) => ords_map.get(o).copied(),
                        };
                        match found {
                            Some(PeExportTarget::Address(target_va)) => {
                                new_slot_bindings.push((slot, *target_va));
                                new_stub_redirects.push((slot, *target_va));
                                let label = format!("{lib}!{imp_name}");
                                symbol_updates.push((caller_id, slot, label.clone()));
                                new_xrefs.push(CrossImageXref {
                                    from_image: caller_id,
                                    from_addr: slot,
                                    to_image: target_id,
                                    to_addr: *target_va,
                                    kind: if forwarded {
                                        CrossXrefKind::ExportForward
                                    } else {
                                        CrossXrefKind::IatImport
                                    },
                                    symbol: Some(label),
                                });
                                break 'forward_loop;
                            }
                            Some(PeExportTarget::Forward { library, symbol }) => {
                                forwarded = true;
                                let lower = library.to_ascii_lowercase();
                                active_lib = if Path::new(&lower).extension().is_some() {
                                    lower
                                } else {
                                    format!("{lower}.dll")
                                };
                                cur_sym = symbol.clone();
                                if let Some(mapped) = resolve_windows_api_set(&active_lib) {
                                    for &phys in mapped {
                                        candidates.push(phys.to_owned());
                                    }
                                }
                            }
                            None => {
                                if let Some(next) = candidates.first().cloned() {
                                    candidates.remove(0);
                                    active_lib = next;
                                } else {
                                    break 'forward_loop;
                                }
                            }
                        }
                    }
                }
            }

            // 2. ELF @plt / GOT imports
            for sym in &caller.analysis.layout.symbols {
                if sym.kind != SymbolKind::Import {
                    continue;
                }
                let Some(addr) = sym.address else {
                    continue;
                };
                if let Some(base_name) = sym.name.strip_suffix("@plt") {
                    let clean = base_name.split('@').next().unwrap_or(base_name);
                    if let Some(&(target_id, target_va, ref target_name)) =
                        exports_by_name.get(clean)
                    {
                        new_stub_redirects.push((addr, target_va));
                        symbol_updates.push((
                            caller_id,
                            addr,
                            format!("{}!{target_name}", self.images[&target_id].meta.name),
                        ));
                        new_xrefs.push(CrossImageXref {
                            from_image: caller_id,
                            from_addr: addr,
                            to_image: target_id,
                            to_addr: target_va,
                            kind: CrossXrefKind::StubCall,
                            symbol: Some(target_name.clone()),
                        });
                    }
                }
            }
            for (&got_va, imp_name) in &caller.analysis.layout.elf_got_imports {
                let clean = imp_name.split('@').next().unwrap_or(imp_name);
                if let Some(&(target_id, target_va, ref target_name)) = exports_by_name.get(clean)
                    && target_id != caller_id
                {
                    new_slot_bindings.push((got_va, target_va));
                    symbol_updates.push((
                        caller_id,
                        got_va,
                        format!("{}!{target_name}", self.images[&target_id].meta.name),
                    ));
                    new_xrefs.push(CrossImageXref {
                        from_image: caller_id,
                        from_addr: got_va,
                        to_image: target_id,
                        to_addr: target_va,
                        kind: CrossXrefKind::GotImport,
                        symbol: Some(target_name.clone()),
                    });
                }
            }

            // 3. Mach-O __stubs / __auth_stubs / GOT imports
            for (slot_va, imp_opt, _) in zeus_formats::metadata::macho_got_entries(
                &caller.analysis.bytes,
                &caller.analysis.layout,
            ) {
                if let Some(imp_name) = imp_opt {
                    let needle = imp_name.trim_start_matches('_');
                    if let Some(&(target_id, target_va, ref target_name)) = exports_by_name
                        .get(imp_name.as_str())
                        .or_else(|| exports_by_name.get(needle))
                        && target_id != caller_id
                    {
                        new_slot_bindings.push((slot_va, target_va));
                        symbol_updates.push((
                            caller_id,
                            slot_va,
                            format!("{}!{target_name}", self.images[&target_id].meta.name),
                        ));
                        new_xrefs.push(CrossImageXref {
                            from_image: caller_id,
                            from_addr: slot_va,
                            to_image: target_id,
                            to_addr: target_va,
                            kind: CrossXrefKind::GotImport,
                            symbol: Some(target_name.clone()),
                        });
                    }
                }
            }
            for sym in &caller.analysis.layout.symbols {
                if sym.kind != SymbolKind::Import {
                    continue;
                }
                let Some(stub_va) = sym.address else {
                    continue;
                };
                if caller.analysis.layout.format == "Mach-O" {
                    let needle = sym.name.trim_start_matches('_');
                    if let Some(&(target_id, target_va, ref target_name)) = exports_by_name
                        .get(&sym.name)
                        .or_else(|| exports_by_name.get(needle))
                        && target_id != caller_id
                    {
                        new_stub_redirects.push((stub_va, target_va));
                        symbol_updates.push((
                            caller_id,
                            stub_va,
                            format!("{}!{target_name}", self.images[&target_id].meta.name),
                        ));
                        new_xrefs.push(CrossImageXref {
                            from_image: caller_id,
                            from_addr: stub_va,
                            to_image: target_id,
                            to_addr: target_va,
                            kind: CrossXrefKind::StubCall,
                            symbol: Some(target_name.clone()),
                        });
                    } else if !macho_reexports_by_image.is_empty() {
                        // Walk transitive Mach-O LC_DYLD_EXPORTS_TRIE re-exports.
                        let mut cur_name = sym.name.clone();
                        for _ in 0..8 {
                            let found_re =
                                macho_reexports_by_image.values().find_map(|(_, map)| {
                                    map.get(&cur_name).or_else(|| {
                                        map.get(&format!("_{}", cur_name.trim_start_matches('_')))
                                    })
                                });
                            let Some((_, next_sym)) = found_re else {
                                break;
                            };
                            cur_name = next_sym.clone();
                            let c_needle = cur_name.trim_start_matches('_');
                            if let Some(&(target_id, target_va, ref target_name)) = exports_by_name
                                .get(&cur_name)
                                .or_else(|| exports_by_name.get(c_needle))
                                && target_id != caller_id
                            {
                                new_stub_redirects.push((stub_va, target_va));
                                symbol_updates.push((
                                    caller_id,
                                    stub_va,
                                    format!("{}!{target_name}", self.images[&target_id].meta.name),
                                ));
                                new_xrefs.push(CrossImageXref {
                                    from_image: caller_id,
                                    from_addr: stub_va,
                                    to_image: target_id,
                                    to_addr: target_va,
                                    kind: CrossXrefKind::ExportForward,
                                    symbol: Some(target_name.clone()),
                                });
                                break;
                            }
                        }
                    }
                }
            }
            // 4. ELF GNU IFUNC (`R_*_IRELATIVE` / `STT_GNU_IFUNC`): static fast-path decode for simple resolvers
            for (&slot_va, &resolver_va) in &caller.analysis.layout.elf_ifuncs {
                let existing = self
                    .slot_bindings
                    .get(&slot_va)
                    .copied()
                    .filter(|&cur| cur != 0 && cur != resolver_va);
                let impl_va = existing
                    .or_else(|| static_decode_ifunc_resolver(&caller.analysis, resolver_va))
                    .unwrap_or(resolver_va);
                new_slot_bindings.push((slot_va, impl_va));
                if caller
                    .analysis
                    .layout
                    .section(slot_va)
                    .is_some_and(|s| s.executable)
                {
                    new_stub_redirects.push((slot_va, impl_va));
                }
                let owner_id = self.image_at(impl_va).map_or(caller_id, |m| m.meta.id);
                let label = format!("ifunc_0x{impl_va:X}");
                symbol_updates.push((caller_id, slot_va, label.clone()));
                new_xrefs.push(CrossImageXref {
                    from_image: caller_id,
                    from_addr: slot_va,
                    to_image: owner_id,
                    to_addr: impl_va,
                    kind: CrossXrefKind::GotImport,
                    symbol: Some(label),
                });
            }
        }

        for (slot, target) in new_slot_bindings {
            self.slot_bindings.insert(slot, target);
        }
        for (stub, target) in new_stub_redirects {
            self.stub_redirects.insert(stub, target);
        }
        for (img_id, va, name) in symbol_updates {
            if let Some(img) = self.images.get_mut(&img_id) {
                img.analysis.set_symbol_name(va, name);
            }
        }
        for xref in new_xrefs {
            self.add_cross_xref(xref);
        }
        self.refresh_metadata_xrefs();
    }

    /// Extract cross-image ObjC/Swift metadata xrefs across all mounted workspace images.
    pub fn refresh_metadata_xrefs(&mut self) {
        struct WsMem<'a>(&'a Workspace);
        impl<'a> zeus_formats::metadata::MetadataMemory for WsMem<'a> {
            fn read_va(&self, va: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
                let img = self.0.image_at(va)?;
                let sec = img
                    .analysis
                    .layout
                    .sections
                    .iter()
                    .find(|s| s.contains(va))?;
                let delta = usize::try_from(va - sec.address).ok()?;
                let payload = img
                    .analysis
                    .bytes
                    .get(img.analysis.layout.slice.clone())
                    .unwrap_or(&img.analysis.bytes);
                let slice = sec.bytes(payload);
                slice
                    .get(delta..delta.checked_add(len)?)
                    .map(std::borrow::Cow::Borrowed)
            }

            fn is_executable(&self, va: u64) -> bool {
                self.0
                    .image_at(va)
                    .and_then(|img| img.analysis.layout.section(va))
                    .is_some_and(|s| s.executable)
            }

            fn decode_pointer(&self, raw: u64, slot_va: u64) -> Option<u64> {
                if raw == 0 {
                    return None;
                }
                if let Some(img) = self.0.image_at(slot_va) {
                    if let Some(pac) = img.analysis.layout.dsc_pac_pointers.get(&slot_va) {
                        return Some(pac.target_va);
                    }
                    if self.0.image_at(raw).is_some() {
                        return Some(raw);
                    }
                    let offset32 = raw & 0xFFFF_FFFF;
                    if let Some(base) = img.analysis.layout.image_base {
                        let candidate = base.saturating_add(offset32);
                        if self.0.image_at(candidate).is_some() {
                            return Some(candidate);
                        }
                    }
                }
                if self.0.image_at(raw).is_some() {
                    Some(raw)
                } else {
                    None
                }
            }
        }

        let ids: Vec<u32> = self.images.keys().copied().collect();
        if ids.is_empty() {
            return;
        }
        let mut class_owners: BTreeMap<String, (u32, u64)> = BTreeMap::new();
        let mut proto_owners: BTreeMap<String, (u32, u64)> = BTreeMap::new();
        let mut pending_metas = Vec::new();
        {
            let mem = WsMem(self);
            for &id in &ids {
                let img = &self.images[&id];
                let meta = zeus_formats::metadata::extract_runtime_metadata_with_memory(
                    &mem,
                    &img.analysis.bytes,
                    &img.analysis.layout,
                );
                for cls in &meta.objc_classes {
                    class_owners
                        .entry(cls.name.clone())
                        .or_insert((id, cls.address));
                }
                for proto in &meta.objc_protocols {
                    proto_owners
                        .entry(proto.name.clone())
                        .or_insert((id, proto.address));
                }
                pending_metas.push((id, meta));
            }
        }

        let mut extracted_xrefs = Vec::new();
        for (img_id, meta) in pending_metas {
            for cls in &meta.objc_classes {
                if let Some(super_name) = &cls.superclass
                    && let Some(&(target_id, target_addr)) = class_owners.get(super_name)
                    && target_id != img_id
                {
                    extracted_xrefs.push(CrossImageXref {
                        from_image: img_id,
                        from_addr: cls.address,
                        to_image: target_id,
                        to_addr: target_addr,
                        kind: CrossXrefKind::ObjcSuperclass,
                        symbol: Some(super_name.clone()),
                    });
                }
                for proto_name in &cls.protocols {
                    if let Some(&(target_id, target_addr)) = proto_owners.get(proto_name)
                        && target_id != img_id
                    {
                        extracted_xrefs.push(CrossImageXref {
                            from_image: img_id,
                            from_addr: cls.address,
                            to_image: target_id,
                            to_addr: target_addr,
                            kind: CrossXrefKind::ObjcProtocol,
                            symbol: Some(proto_name.clone()),
                        });
                    }
                }
            }
            for blk in &meta.objc_blocks {
                if let Some(invoke_va) = blk.invoke_address
                    && let Some(target_img) = self.image_at(invoke_va)
                    && target_img.meta.id != img_id
                {
                    extracted_xrefs.push(CrossImageXref {
                        from_image: img_id,
                        from_addr: blk.descriptor_address,
                        to_image: target_img.meta.id,
                        to_addr: invoke_va,
                        kind: CrossXrefKind::ObjcBlock,
                        symbol: Some(blk.kind.clone()),
                    });
                }
            }
            for conf in &meta.swift_conformances {
                if let Some(proto_addr) = conf.protocol_address
                    && let Some(target_img) = self.image_at(proto_addr)
                    && target_img.meta.id != img_id
                {
                    extracted_xrefs.push(CrossImageXref {
                        from_image: img_id,
                        from_addr: conf.descriptor_address,
                        to_image: target_img.meta.id,
                        to_addr: proto_addr,
                        kind: CrossXrefKind::SwiftConformance,
                        symbol: conf.protocol_name.clone(),
                    });
                }
                for &witness in &conf.witnesses {
                    if let Some(target_img) = self.image_at(witness)
                        && target_img.meta.id != img_id
                    {
                        extracted_xrefs.push(CrossImageXref {
                            from_image: img_id,
                            from_addr: conf.descriptor_address,
                            to_image: target_img.meta.id,
                            to_addr: witness,
                            kind: CrossXrefKind::SwiftWitness,
                            symbol: conf.protocol_name.clone(),
                        });
                    }
                }
            }
            for async_fn in &meta.swift_async_functions {
                if let Some(target_img) = self.image_at(async_fn.resume_address)
                    && target_img.meta.id != img_id
                {
                    extracted_xrefs.push(CrossImageXref {
                        from_image: img_id,
                        from_addr: async_fn.function_address,
                        to_image: target_img.meta.id,
                        to_addr: async_fn.resume_address,
                        kind: CrossXrefKind::SwiftAsyncResume,
                        symbol: Some(async_fn.kind.clone()),
                    });
                }
            }
        }
        for xref in extracted_xrefs {
            self.add_cross_xref(xref);
        }
    }

    pub fn manifest(&self) -> WorkspaceManifest {
        WorkspaceManifest {
            schema_version: zeus_core::workspace::WORKSPACE_SCHEMA_VERSION,
            primary_id: self.primary_id,
            dsc_cache_path: self.dsc_cache_path.clone(),
            apk_path: self.apk_path.clone(),
            apk_abi: self.apk_abi.clone(),
            search_dirs: self.search_dirs.clone(),
            images: self.images.values().map(|img| img.meta.clone()).collect(),
        }
    }

    /// Persist workspace manifest, cross-image xrefs, and slot/stub bindings into `.zeusdb`.
    pub fn persist_to_zeusdb(&self, db: &ZeusDb) -> Result<(), String> {
        let manifest_json = serde_json::to_string(&self.manifest()).map_err(|e| e.to_string())?;
        let xrefs_json = serde_json::to_string(&self.cross_xrefs).map_err(|e| e.to_string())?;
        let bindings_json = serde_json::to_string(&PersistedBindings {
            slots: self.slot_bindings.iter().map(|(&k, &v)| (k, v)).collect(),
        })
        .map_err(|e| e.to_string())?;
        let stubs_json = serde_json::to_string(&PersistedStubs {
            stubs: self.stub_redirects.iter().map(|(&k, &v)| (k, v)).collect(),
        })
        .map_err(|e| e.to_string())?;
        db.set_kv(WORKSPACE_MANIFEST_KEY, Some(&manifest_json))?;
        db.set_kv(WORKSPACE_XREFS_KEY, Some(&xrefs_json))?;
        db.set_kv(WORKSPACE_BINDINGS_KEY, Some(&bindings_json))?;
        db.set_kv(WORKSPACE_STUBS_KEY, Some(&stubs_json))?;
        Ok(())
    }

    /// Save the primary project index AND multi-image workspace state into a new `.zeusdb` file.
    pub fn save_to_zeusdb(
        &self,
        doc: &Document,
        project: &Project,
        input_project: Option<&Path>,
        output: &Path,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<IndexCounts, String> {
        let counts = index::build_project_index(doc, project, input_project, output, stage)?;
        let db = ZeusDb::open(output)?;
        self.persist_to_zeusdb(&db)?;
        Ok(counts)
    }

    /// Restore a saved workspace manifest & cross-image state from an opened `.zeusdb` database.
    pub fn restore_from_zeusdb_into(
        &mut self,
        db_path: &Path,
    ) -> Result<Option<WorkspaceManifest>, String> {
        let db = ZeusDb::open(db_path)?;
        let Some(raw) = db.get_kv(WORKSPACE_MANIFEST_KEY)? else {
            return Ok(None);
        };
        let manifest: WorkspaceManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("Corrupt workspace manifest in .zeusdb: {e}"))?;
        self.dsc_cache_path = manifest.dsc_cache_path.clone();
        self.apk_path = manifest.apk_path.clone();
        self.apk_abi = manifest.apk_abi.clone();
        self.search_dirs = manifest.search_dirs.clone();

        let mut dsc_sessions: BTreeMap<PathBuf, crate::dsc_loader::DscSession> = BTreeMap::new();
        let mut apk_cache: BTreeMap<(PathBuf, String), Vec<zeus_formats::apk::ApkNativeLib>> =
            BTreeMap::new();

        for meta in &manifest.images {
            if meta.is_primary {
                continue;
            }
            match &meta.origin {
                ImageOrigin::File { path } => {
                    let target_base = meta.preferred_base.wrapping_add_signed(meta.slide);
                    let _ = self.mount_file(path, Some(target_base));
                }
                ImageOrigin::DscDylib {
                    cache_path,
                    install_name,
                    ..
                } => {
                    if !dsc_sessions.contains_key(cache_path)
                        && let Ok(session) = crate::dsc_loader::DscSession::open(cache_path)
                    {
                        dsc_sessions.insert(cache_path.clone(), session);
                    }
                    if let Some(session) = dsc_sessions.get(cache_path) {
                        let _ = session.mount_dylib_into(self, install_name, 0);
                    }
                }
                ImageOrigin::ApkMember {
                    apk_path,
                    member_path,
                    abi,
                } => {
                    let cache_key = (apk_path.clone(), abi.clone());
                    if !apk_cache.contains_key(&cache_key)
                        && let Ok(apk_bytes) = std::fs::read(apk_path)
                        && let Ok(libs) =
                            zeus_formats::apk::extract_apk_native_libs(&apk_bytes, Some(abi))
                    {
                        apk_cache.insert(cache_key.clone(), libs);
                    }
                    if let Some(lib) = apk_cache
                        .get(&cache_key)
                        .and_then(|libs| libs.iter().find(|l| &l.path == member_path))
                    {
                        let src =
                            ByteSource::from(std::sync::Arc::<[u8]>::from(lib.bytes.as_slice()));
                        if let Ok(hash) = src.sha256()
                            && let Ok(raw_layout) = binary::parse(&src, None, None)
                        {
                            let (span_base, _) = layout_span(&raw_layout);
                            let orig_base = raw_layout.image_base.unwrap_or(span_base);
                            let target_base = meta.preferred_base.wrapping_add_signed(meta.slide);
                            let layout = if target_base != orig_base {
                                binary::rebase_elf(&src, &raw_layout, target_base)
                                    .unwrap_or(raw_layout)
                            } else {
                                raw_layout
                            };
                            let analysis = Analysis::with_source_and_hash(
                                src,
                                layout,
                                hash,
                                false,
                                &mut |_| {},
                            );
                            let _ = self.mount_analysis(
                                lib.basename.clone(),
                                Some(lib.basename.clone()),
                                meta.origin.clone(),
                                orig_base,
                                meta.slide,
                                analysis,
                            );
                        }
                    }
                }
                ImageOrigin::Memory { .. } => {}
            }
        }
        if let Some(raw_xrefs) = db.get_kv(WORKSPACE_XREFS_KEY)? {
            let xrefs: Vec<CrossImageXref> = serde_json::from_str(&raw_xrefs)
                .map_err(|e| format!("Corrupt workspace cross-xrefs in .zeusdb: {e}"))?;
            for xref in xrefs {
                self.add_cross_xref(xref);
            }
        }
        if let Some(raw_bindings) = db.get_kv(WORKSPACE_BINDINGS_KEY)? {
            let bindings: PersistedBindings = serde_json::from_str(&raw_bindings)
                .map_err(|e| format!("Corrupt workspace slot bindings in .zeusdb: {e}"))?;
            for (slot, target) in bindings.slots {
                self.slot_bindings.insert(slot, target);
            }
        }
        if let Some(raw_stubs) = db.get_kv(WORKSPACE_STUBS_KEY)? {
            let stubs: PersistedStubs = serde_json::from_str(&raw_stubs)
                .map_err(|e| format!("Corrupt workspace stub redirects in .zeusdb: {e}"))?;
            for (stub, target) in stubs.stubs {
                self.stub_redirects.insert(stub, target);
            }
        }
        Ok(Some(manifest))
    }
}

fn resolve_dependency_path(
    format: &str,
    dep: &str,
    exe_dir: &Path,
    loader_dir: &Path,
    search_dirs: &[PathBuf],
    macho_rpaths: &[String],
    elf_rpaths: &[String],
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    match format {
        "PE" => {
            let file_name = Path::new(dep)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(dep);
            let mut pe_targets = vec![file_name];
            if let Some(mapped) = resolve_windows_api_set(file_name) {
                pe_targets.extend_from_slice(mapped);
            }
            for &target_name in &pe_targets {
                candidates.push(loader_dir.join(target_name));
                candidates.push(exe_dir.join(target_name));
                for dir in search_dirs {
                    candidates.push(dir.join(target_name));
                    candidates.push(dir.join("system32").join(target_name));
                }
            }
            // Case-insensitive directory & WinSxS search in search_dirs and exe_dir.
            let mut dirs_to_scan = vec![loader_dir.to_path_buf(), exe_dir.to_path_buf()];
            dirs_to_scan.extend(search_dirs.iter().cloned());
            for &target_name in &pe_targets {
                let lower_target = target_name.to_ascii_lowercase();
                for dir in &dirs_to_scan {
                    if let Ok(entries) = std::fs::read_dir(dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_file()
                                && p.file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| n.to_ascii_lowercase() == lower_target)
                            {
                                return std::fs::canonicalize(p).ok();
                            }
                        }
                    }
                    for sxs_name in ["WinSxS", "winsxs"] {
                        let sxs_dir = dir.join(sxs_name);
                        if let Ok(sxs_entries) = std::fs::read_dir(&sxs_dir) {
                            for pkg in sxs_entries.flatten().take(512) {
                                let pkg_path = pkg.path();
                                if !pkg_path.is_dir() {
                                    continue;
                                }
                                if let Ok(inner) = std::fs::read_dir(&pkg_path) {
                                    for f in inner.flatten() {
                                        let fp = f.path();
                                        if fp.is_file()
                                            && fp.file_name().and_then(|n| n.to_str()).is_some_and(
                                                |n| n.to_ascii_lowercase() == lower_target,
                                            )
                                        {
                                            return std::fs::canonicalize(fp).ok();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "ELF" => {
            let file_name = Path::new(dep)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(dep);
            let origin_str = loader_dir.to_string_lossy();
            for rpath in elf_rpaths {
                let expanded = rpath
                    .replace("$ORIGIN", &origin_str)
                    .replace("${ORIGIN}", &origin_str);
                candidates.push(PathBuf::from(&expanded).join(file_name));
            }
            candidates.push(loader_dir.join(file_name));
            candidates.push(exe_dir.join(file_name));
            for dir in search_dirs {
                candidates.push(dir.join(file_name));
                for sub in ["lib", "usr/lib", "lib64", "usr/lib64"] {
                    candidates.push(dir.join(sub).join(file_name));
                }
            }
        }
        "Mach-O" => {
            if let Some(rel) = dep.strip_prefix("@executable_path/") {
                candidates.push(exe_dir.join(rel));
            } else if let Some(rel) = dep.strip_prefix("@loader_path/") {
                candidates.push(loader_dir.join(rel));
            } else if let Some(rel) = dep.strip_prefix("@rpath/") {
                let exe_str = exe_dir.to_string_lossy();
                let loader_str = loader_dir.to_string_lossy();
                for rp in macho_rpaths {
                    let expanded = rp
                        .replace("@executable_path", &exe_str)
                        .replace("@loader_path", &loader_str);
                    candidates.push(PathBuf::from(expanded).join(rel));
                }
                candidates.push(loader_dir.join(rel));
                candidates.push(exe_dir.join(rel));
            }
            let file_name = Path::new(dep)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(dep);
            candidates.push(loader_dir.join(file_name));
            candidates.push(exe_dir.join(file_name));
            for dir in search_dirs {
                candidates.push(dir.join(file_name));
                candidates.push(dir.join(dep.trim_start_matches('/')));
            }
        }
        _ => {}
    }
    for c in candidates {
        if c.is_file() {
            return std::fs::canonicalize(c).ok();
        }
    }
    None
}

/// Map Windows virtual API-Set schema DLL names (`api-ms-win-*` / `ext-ms-win-*`) to physical host DLLs.
pub fn resolve_windows_api_set(dll: &str) -> Option<&'static [&'static str]> {
    let lower = dll.to_ascii_lowercase();
    if lower.starts_with("api-ms-win-crt-") {
        Some(&["ucrtbase.dll"])
    } else if lower.starts_with("api-ms-win-core-") {
        Some(&["kernelbase.dll", "kernel32.dll"])
    } else if lower.starts_with("api-ms-win-security-") {
        Some(&["advapi32.dll", "sechost.dll"])
    } else if lower.starts_with("api-ms-win-ntuser-") {
        Some(&["user32.dll"])
    } else if lower.starts_with("ext-ms-win-") {
        Some(&["kernelbase.dll", "user32.dll"])
    } else {
        None
    }
}

fn static_decode_ifunc_resolver(analysis: &Analysis, resolver_va: u64) -> Option<u64> {
    let sec = analysis.layout.section(resolver_va)?;
    let off = usize::try_from(resolver_va - sec.address).ok()?;
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&analysis.bytes);
    let code = sec.bytes(payload).get(off..)?;
    match analysis.layout.architecture {
        zeus_core::arch::Architecture::Arm64 if code.len() >= 12 => {
            let w0 = u32::from_le_bytes(code[0..4].try_into().ok()?);
            let w1 = u32::from_le_bytes(code[4..8].try_into().ok()?);
            let w2 = u32::from_le_bytes(code[8..12].try_into().ok()?);
            // ADRP X0, page; ADD X0, X0, #imm12; RET
            if (w0 & 0x9F00_001F) == 0x9000_0000
                && (w1 & 0xFF80_03FF) == 0x9100_0000
                && w2 == 0xD65F_03C0
            {
                let immlo = u64::from((w0 >> 29) & 0x3);
                let immhi = u64::from((w0 >> 5) & 0x7_FFFF);
                let raw = (immhi << 2) | immlo;
                let signed = if raw & (1 << 20) != 0 {
                    (raw | !((1u64 << 21) - 1)) as i64
                } else {
                    raw as i64
                };
                let page = (resolver_va & !0xFFF).wrapping_add_signed(signed << 12);
                let imm12 = u64::from((w1 >> 10) & 0xFFF) << (((w1 >> 22) & 1) * 12);
                let tgt = page.wrapping_add(imm12);
                return analysis.layout.section(tgt).is_some().then_some(tgt);
            }
            None
        }
        zeus_core::arch::Architecture::X86_64 if code.len() >= 8 => {
            // LEA RAX, [RIP + disp32] (48 8D 05 <disp32>) ; RET (C3)
            if code[0] == 0x48 && code[1] == 0x8D && code[2] == 0x05 && code[7] == 0xC3 {
                let disp = i32::from_le_bytes(code[3..7].try_into().ok()?);
                let tgt = resolver_va
                    .wrapping_add(7)
                    .wrapping_add_signed(i64::from(disp));
                return analysis.layout.section(tgt).is_some().then_some(tgt);
            }
            None
        }
        _ => None,
    }
}

fn find_symbol_in_analysis(analysis: &Analysis, name: &str) -> Option<u64> {
    analysis.by_name(name).or_else(|| {
        let with_under = format!("_{name}");
        analysis.by_name(&with_under)
    })
}

pub fn layout_span(layout: &Layout) -> (u64, u64) {
    if layout.format == "PE"
        && let (Some(base), Some(size)) = (layout.image_base, layout.pe_image_size)
    {
        return (base, size);
    }
    let mut min_va = u64::MAX;
    let mut max_va = 0_u64;
    for sec in &layout.sections {
        if sec.size == 0 || sec.name == "__PAGEZERO" || sec.group == "__PAGEZERO" {
            continue;
        }
        min_va = min_va.min(sec.address);
        max_va = max_va.max(sec.address.saturating_add(sec.size));
    }
    if min_va == u64::MAX {
        (layout.image_base.unwrap_or(0), 0)
    } else {
        (min_va, max_va.saturating_sub(min_va))
    }
}

fn rebase_layout_simple(layout: &mut Layout, slide: i64) {
    let shift = |va: u64| va.wrapping_add_signed(slide);
    if let Some(base) = layout.image_base.as_mut() {
        *base = shift(*base);
    }
    if let Some(entry) = layout.entry.as_mut() {
        *entry = shift(*entry);
    }
    for sec in &mut layout.sections {
        if sec.name == "__PAGEZERO" || sec.group == "__PAGEZERO" {
            continue;
        }
        sec.address = shift(sec.address);
    }
    for sym in &mut layout.symbols {
        if let Some(addr) = sym.address.as_mut() {
            *addr = shift(*addr);
        }
    }
    for start in &mut layout.function_starts {
        *start = shift(*start);
    }
    layout.unwind_ends = layout
        .unwind_ends
        .iter()
        .map(|(&s, &e)| (shift(s), shift(e)))
        .collect();
    layout.itanium_lsda = layout
        .itanium_lsda
        .iter()
        .map(|(&f, &t)| (shift(f), shift(t)))
        .collect();
    layout.elf_got_imports = layout
        .elf_got_imports
        .iter()
        .map(|(&a, n)| (shift(a), n.clone()))
        .collect();
    layout.macho_got_imports = layout
        .macho_got_imports
        .iter()
        .map(|(&a, n)| (shift(a), n.clone()))
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian, RawOptions};

    #[test]
    fn workspace_mounts_multiple_images_and_persists_to_zeusdb() {
        let primary_bytes: std::sync::Arc<[u8]> =
            std::sync::Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]);
        let primary = Analysis::analyze(
            primary_bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1_0000_0000,
                endian: Some(Endian::Little),
            }),
        )
        .unwrap();
        let mut ws = Workspace::from_analysis(
            "main".into(),
            None,
            ImageOrigin::Memory {
                label: "main".into(),
            },
            primary,
        );
        let helper_base = ws.allocate_base(0x4000, 0x1000).unwrap();
        assert!(helper_base >= DEFAULT_REBASE_START);
        let helper_bytes: std::sync::Arc<[u8]> =
            std::sync::Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]);
        let helper = Analysis::analyze(
            helper_bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: helper_base,
                endian: Some(Endian::Little),
            }),
        )
        .unwrap();
        let helper_id = ws
            .mount_analysis(
                "helper.dylib".into(),
                Some("/usr/lib/helper.dylib".into()),
                ImageOrigin::Memory {
                    label: "helper".into(),
                },
                helper_base,
                0,
                helper,
            )
            .unwrap();
        ws.add_cross_xref(CrossImageXref {
            from_image: 1,
            from_addr: 0x1_0000_0000,
            to_image: helper_id,
            to_addr: helper_base,
            kind: CrossXrefKind::StubCall,
            symbol: Some("_helper_fn".into()),
        });
        assert_eq!(ws.images().count(), 2);
        assert_eq!(ws.image_at(helper_base).unwrap().meta.id, helper_id);

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ws.zeusdb");
        let db = ZeusDb::create(&db_path).unwrap();
        ws.persist_to_zeusdb(&db).unwrap();
        drop(db);

        let mut ws2 = Workspace::from_analysis(
            "main".into(),
            None,
            ImageOrigin::Memory {
                label: "main".into(),
            },
            ws.primary().analysis.clone(),
        );
        let manifest = ws2.restore_from_zeusdb_into(&db_path).unwrap().unwrap();
        assert_eq!(manifest.images.len(), 2);
        assert_eq!(ws2.cross_xrefs().len(), 1);
        assert_eq!(ws2.cross_xrefs()[0].symbol.as_deref(), Some("_helper_fn"));
    }

    #[test]
    fn resolve_dependency_path_finds_winsxs_and_rpath_libs() {
        let dir = tempfile::tempdir().unwrap();
        let sxs_pkg = dir.path().join("WinSxS").join("amd64_demo_1.0");
        std::fs::create_dir_all(&sxs_pkg).unwrap();
        let dll = sxs_pkg.join("DemoCore.dll");
        std::fs::write(&dll, b"MZ").unwrap();

        let found =
            resolve_dependency_path("PE", "democore.dll", dir.path(), dir.path(), &[], &[], &[]);
        assert_eq!(
            found.as_deref(),
            Some(std::fs::canonicalize(&dll).unwrap().as_path())
        );

        let elf_sub = dir.path().join("libs");
        std::fs::create_dir_all(&elf_sub).unwrap();
        let so = elf_sub.join("libmath.so");
        std::fs::write(&so, b"\x7fELF").unwrap();
        let found_so = resolve_dependency_path(
            "ELF",
            "libmath.so",
            dir.path(),
            dir.path(),
            &[],
            &[],
            &["$ORIGIN/libs".into()],
        );
        assert_eq!(
            found_so.as_deref(),
            Some(std::fs::canonicalize(&so).unwrap().as_path())
        );
    }
}
