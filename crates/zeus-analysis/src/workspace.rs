use crate::{
    Document,
    analysis::{Analysis, SharedAnalysis},
    index,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Path, PathBuf},
};
use zeus_android::{
    AndroidBundle,
    dex::ACC_NATIVE,
    is_android_managed_bytes,
    jni::{mangle_jni_symbol, scan_native_jni_callbacks},
};
use zeus_core::{
    ByteSource,
    arch::{Layout, PeExportTarget, PeSymbol, SymbolKind},
    db::{IndexCounts, ZeusDb},
    project::Project,
    workspace::{
        CrossImageXref, CrossXrefKind, ImageOrigin, ManagedKind, ManagedModuleMeta,
        ManagedNativeBridge, ManagedOrigin, MountedImageMeta, WorkspaceManifest,
    },
};
use zeus_dotnet::{
    DotNetAssembly, Il2CppMetadata, Il2CppReconstruction, NativeAotInfo, is_dotnet_pe,
    is_il2cpp_metadata, parse_native_aot,
};
use zeus_formats::binary;

pub const WORKSPACE_MANIFEST_KEY: &str = "workspace_manifest_v1";
pub const WORKSPACE_XREFS_KEY: &str = "workspace_cross_xrefs_v1";
pub const WORKSPACE_BINDINGS_KEY: &str = "workspace_slot_bindings_v1";
pub const WORKSPACE_STUBS_KEY: &str = "workspace_stub_redirects_v1";
pub const WORKSPACE_BRIDGES_KEY: &str = "workspace_managed_bridges_v1";
pub const WORKSPACE_TRACES_KEY: &str = "workspace_m14_traces_v1";
pub const WORKSPACE_DEOBF_KEY: &str = "workspace_m14_deobf_v1";
pub const WORKSPACE_DYNAMIC_FEEDBACK_KEY: &str = "workspace_m15_dynamic_v1";
pub const WORKSPACE_DUMPS_KEY: &str = "workspace_m15_dumps_v1";
pub const WORKSPACE_TTD_KEY: &str = "workspace_m15_ttd_v1";
pub const WORKSPACE_COLLAB_LOG_KEY: &str = "workspace_m16_collab_log_v1";
pub const WORKSPACE_PLUGIN_PANELS_KEY: &str = "workspace_m16_plugin_panels_v1";
pub const WORKSPACE_PLUGIN_REGISTRY_KEY: &str = "workspace_n7_plugin_registry_v1";
pub const WORKSPACE_EVIDENCE_CHAIN_KEY: &str = "workspace_m16_evidence_chain_v1";
pub const WORKSPACE_DEOBF_RULES_KEY: &str = "workspace_m16_deobf_rules_v1";
pub const WORKSPACE_PLUGIN_LOADERS_KEY: &str = "workspace_m16_plugin_loaders_v1";
pub const WORKSPACE_IR_TRANSFORMS_KEY: &str = "workspace_m16_ir_transforms_v1";
pub const WORKSPACE_OBJC_BLOCKS_KEY: &str = "workspace_objc_blocks_v1";
pub const WORKSPACE_IL2CPP_OVERLAYS_KEY: &str = "workspace_n4_il2cpp_overlays_v1";
pub const WORKSPACE_NATIVE_AOT_KEY: &str = "workspace_n4_native_aot_v1";

const DEFAULT_REBASE_START: u64 = 0x2_0000_0000;
const REBASE_ALIGN: u64 = 0x1_0000;

type CrossXrefKey = (u32, u64, u32, u64, CrossXrefKind, u64);

fn xref_key(x: &CrossImageXref) -> CrossXrefKey {
    let sym_hash = match x.symbol.as_deref() {
        None => 0,
        Some(s) => {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for &b in s.as_bytes() {
                h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
            h | 1
        }
    };
    (
        x.from_image,
        x.from_addr,
        x.to_image,
        x.to_addr,
        x.kind,
        sym_hash,
    )
}

#[derive(Clone)]
pub struct MountedImage {
    pub meta: MountedImageMeta,
    pub analysis: SharedAnalysis,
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
    next_managed_id: u32,
    images: BTreeMap<u32, MountedImage>,
    pub(crate) ecu: Option<crate::ecu_workspace::SocMetadata>,
    cross_xrefs: Vec<CrossImageXref>,
    cross_xref_set: std::collections::BTreeSet<CrossXrefKey>,
    slot_bindings: BTreeMap<u64, u64>,
    stub_redirects: BTreeMap<u64, u64>,
    managed_modules: Vec<ManagedModuleMeta>,
    android_bundles: BTreeMap<u32, AndroidBundle>,
    dotnet_assemblies: BTreeMap<u32, DotNetAssembly>,
    il2cpp_overlays: BTreeMap<u32, (Il2CppMetadata, Il2CppReconstruction)>,
    native_aot_modules: BTreeMap<u32, NativeAotInfo>,
    managed_bridges: Vec<ManagedNativeBridge>,
    pub dsc_cache_path: Option<PathBuf>,
    pub dsc_index_path: Option<PathBuf>,
    pub apk_path: Option<PathBuf>,
    pub apk_abi: Option<String>,
    pub search_dirs: Vec<PathBuf>,
    pub m14_traces: Vec<serde_json::Value>,
    pub m14_deobf_overlays: BTreeMap<u64, serde_json::Value>,
    pub m15_dynamic_feedback: serde_json::Value,
    pub m15_dumps: Vec<serde_json::Value>,
    pub m15_ttd_traces: Vec<serde_json::Value>,
    pub m16_collab_log: Option<zeus_core::collab::CrdtLog>,
    pub m16_plugin_panels: Vec<serde_json::Value>,
    pub n7_plugin_states: BTreeMap<String, bool>,
    pub n7_plugin_registry_dir: Option<String>,
    pub m16_evidence_chain: Option<zeus_core::evidence_chain::EvidenceChain>,
    pub m16_deobf_rules: BTreeMap<(u64, String), zeus_core::collab::DeobfRule>,
    pub m16_plugin_loaders: Vec<serde_json::Value>,
    pub m16_ir_transforms: Vec<serde_json::Value>,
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
        analysis: impl Into<SharedAnalysis>,
    ) -> Self {
        let analysis: SharedAnalysis = analysis.into();
        let (mapped_base, mapped_size) = layout_span(&analysis.layout);
        let meta = MountedImageMeta {
            id: 1,
            name: name.clone(),
            install_name,
            origin: origin.clone(),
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
        let mut ws = Self {
            primary_id: 1,
            next_id: 2,
            next_managed_id: 1,
            images,
            ecu: None,
            cross_xrefs: Vec::new(),
            cross_xref_set: std::collections::BTreeSet::new(),
            slot_bindings: BTreeMap::new(),
            stub_redirects: BTreeMap::new(),
            managed_modules: Vec::new(),
            android_bundles: BTreeMap::new(),
            dotnet_assemblies: BTreeMap::new(),
            il2cpp_overlays: BTreeMap::new(),
            native_aot_modules: BTreeMap::new(),
            managed_bridges: Vec::new(),
            dsc_cache_path: None,
            dsc_index_path: None,
            apk_path: None,
            apk_abi: None,
            search_dirs: Vec::new(),
            m14_traces: Vec::new(),
            m14_deobf_overlays: BTreeMap::new(),
            m15_dynamic_feedback: serde_json::Value::Null,
            m15_dumps: Vec::new(),
            m15_ttd_traces: Vec::new(),
            m16_collab_log: None,
            m16_plugin_panels: Vec::new(),
            n7_plugin_states: BTreeMap::new(),
            n7_plugin_registry_dir: None,
            m16_evidence_chain: None,
            m16_deobf_rules: BTreeMap::new(),
            m16_plugin_loaders: Vec::new(),
            m16_ir_transforms: Vec::new(),
        };
        ws.auto_register_managed_from_image(1, &name, &origin);
        ws.link_managed_native_bridges(&[]);
        ws
    }

    pub fn primary_id(&self) -> u32 {
        self.primary_id
    }

    pub fn ensure_collab_log(&mut self, peer_id: &str) -> &mut zeus_core::collab::CrdtLog {
        let sample_sha = self.primary().analysis.hash.clone();
        self.m16_collab_log.get_or_insert_with(|| {
            zeus_core::collab::CrdtLog::new(
                sample_sha,
                if peer_id.trim().is_empty() {
                    "local"
                } else {
                    peer_id
                },
            )
        })
    }

    pub fn ensure_evidence_chain(&mut self) -> &mut zeus_core::evidence_chain::EvidenceChain {
        let sample_sha = self.primary().analysis.hash.clone();
        self.m16_evidence_chain
            .get_or_insert_with(|| zeus_core::evidence_chain::EvidenceChain::new(sample_sha))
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
            .map(|(_, img)| img.analysis.as_ref())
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
        if self.cross_xref_set.insert(xref_key(&xref)) {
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
        self.allocate_base_for_bits(size, alignment, self.primary().meta.bits)
    }

    pub fn allocate_base_for_bits(
        &self,
        size: u64,
        alignment: u64,
        bits: u8,
    ) -> Result<u64, String> {
        let align = alignment.max(0x1000);
        let span = size.max(0x1000).next_multiple_of(align);
        let mut occupied: Vec<Range<u64>> = self
            .images
            .values()
            .map(MountedImage::range)
            .filter(|r| r.start < r.end)
            .collect();
        occupied.sort_by_key(|r| r.start);
        let mut candidate = if bits > 0 && bits <= 32 {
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
        analysis: impl Into<SharedAnalysis>,
    ) -> Result<u32, String> {
        let analysis: SharedAnalysis = analysis.into();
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
        let is_ecu = matches!(meta.origin, ImageOrigin::EcuFlash);
        self.images.insert(id, MountedImage { meta, analysis });
        if !is_ecu {
            self.resolve_import_links();
        }
        Ok(id)
    }

    fn restore_ecu_image(&mut self, db: &ZeusDb, meta: &MountedImageMeta) -> Result<(), String> {
        let analysis = crate::ecu_workspace::read_flash_analysis(db, meta, &mut |_| {})?;
        self.next_id = self.next_id.max(meta.id.saturating_add(1));
        self.images.insert(
            meta.id,
            MountedImage {
                meta: meta.clone(),
                analysis: analysis.into(),
            },
        );
        Ok(())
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
                self.allocate_base_for_bits(span_size.max(0x1000), REBASE_ALIGN, layout.bits)?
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
        let id = self.mount_analysis(
            name.clone(),
            None,
            ImageOrigin::File { path: abs.clone() },
            orig_base,
            slide,
            analysis,
        )?;
        self.auto_register_managed_from_image(id, &name, &ImageOrigin::File { path: abs });
        self.link_managed_native_bridges(&[]);
        Ok(id)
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

    /// Open an Android `.apk` bundle by extracting `lib/<abi>/*.so` and DEX/AXML/ARSC managed modules.
    pub fn open_apk(apk_path: &Path, abi: Option<&str>) -> Result<Self, String> {
        let abs = std::fs::canonicalize(apk_path)
            .map_err(|e| format!("Could not resolve {}: {e}", apk_path.display()))?;
        let apk_bytes = std::fs::read(&abs)
            .map_err(|e| format!("Could not read APK {}: {e}", abs.display()))?;
        let apk_title = zeus_core::file_title(&abs);
        let android_bundle = AndroidBundle::from_apk_bytes(&apk_bytes, apk_title.clone()).ok();
        let libs_res = zeus_formats::apk::extract_apk_native_libs(&apk_bytes, abi);

        let mut ws = match libs_res {
            Ok(mut libs) if !libs.is_empty() => {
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
                ws.apk_abi = Some(chosen_abi);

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
                    let analysis =
                        Analysis::with_source_and_hash(src, rebased, hash, false, &mut |_| {});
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
                ws
            }
            _ => {
                let Some(_) = android_bundle else {
                    return Err(
                        "APK contains neither extractable native ELF libraries nor DEX/Manifest."
                            .into(),
                    );
                };
                let src = ByteSource::from(std::sync::Arc::<[u8]>::from(apk_bytes.as_slice()));
                let hash = src.sha256().map_err(|e| e.to_string())?;
                let layout = Layout::file_bytes("Android APK", apk_bytes.len());
                let analysis =
                    Analysis::with_source_and_hash(src, layout, hash, false, &mut |_| {});
                let mut ws = Self::from_analysis(
                    apk_title.clone(),
                    None,
                    ImageOrigin::File { path: abs.clone() },
                    analysis,
                );
                ws.apk_path = Some(abs.clone());
                ws
            }
        };

        if let Some(bundle) = android_bundle {
            let sha = zeus_core::sha256_hex(&apk_bytes);
            ws.register_android_bundle(
                apk_title,
                ManagedKind::Apk,
                ManagedOrigin::ApkArchive { apk_path: abs },
                sha,
                bundle,
            );
        }
        ws.resolve_import_links();
        ws.link_managed_native_bridges(&[]);
        Ok(ws)
    }

    /// Mount all native `.so` libraries and managed DEX/AXML/ARSC modules from `apk_path`.
    pub fn mount_apk(&mut self, apk_path: &Path, abi: Option<&str>) -> Result<Vec<u32>, String> {
        let abs = std::fs::canonicalize(apk_path)
            .map_err(|e| format!("Could not resolve {}: {e}", apk_path.display()))?;
        let apk_bytes = std::fs::read(&abs)
            .map_err(|e| format!("Could not read APK {}: {e}", abs.display()))?;
        self.apk_path = Some(abs.clone());
        if let Ok(bundle) = AndroidBundle::from_apk_bytes(&apk_bytes, zeus_core::file_title(&abs))
            && !self.managed_modules.iter().any(
                |m| matches!(&m.origin, ManagedOrigin::ApkArchive { apk_path: p } if p == &abs),
            )
        {
            let sha = zeus_core::sha256_hex(&apk_bytes);
            self.register_android_bundle(
                zeus_core::file_title(&abs),
                ManagedKind::Apk,
                ManagedOrigin::ApkArchive {
                    apk_path: abs.clone(),
                },
                sha,
                bundle,
            );
        }
        let libs = zeus_formats::apk::extract_apk_native_libs(&apk_bytes, abi).unwrap_or_default();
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
        self.link_managed_native_bridges(&[]);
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
        self.cross_xref_set
            .retain(|&(fi, _, ti, _, _, _)| fi != id && ti != id);
        self.slot_bindings.clear();
        self.stub_redirects.clear();
        self.resolve_import_links();
        Ok(())
    }

    pub fn read_virtual(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let image = self.image_at(va)?;
        if image.meta.origin == ImageOrigin::EcuFlash {
            return self
                .ecu_address_space(image.meta.id)
                .ok()?
                .read_virtual(va, len);
        }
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
            if let Some(img) = self.image_by_name(img_name) {
                let address = sym
                    .strip_prefix("0x")
                    .or_else(|| sym.strip_prefix("0X"))
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    .filter(|&addr| img.analysis.layout.section(addr).is_some())
                    .or_else(|| find_symbol_in_analysis(&img.analysis, sym));
                if let Some(address) = address {
                    return Ok((img.meta.id, address));
                }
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
        if self.primary().meta.origin == ImageOrigin::EcuFlash {
            return;
        }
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

    pub fn managed_modules(&self) -> &[ManagedModuleMeta] {
        &self.managed_modules
    }

    pub fn android_bundles(&self) -> &BTreeMap<u32, AndroidBundle> {
        &self.android_bundles
    }

    pub fn dotnet_assemblies(&self) -> &BTreeMap<u32, DotNetAssembly> {
        &self.dotnet_assemblies
    }

    pub fn il2cpp_overlays(&self) -> &BTreeMap<u32, (Il2CppMetadata, Il2CppReconstruction)> {
        &self.il2cpp_overlays
    }

    pub fn native_aot_modules(&self) -> &BTreeMap<u32, NativeAotInfo> {
        &self.native_aot_modules
    }

    pub fn managed_bridges(&self) -> &[ManagedNativeBridge] {
        &self.managed_bridges
    }

    fn register_android_bundle(
        &mut self,
        name: String,
        kind: ManagedKind,
        origin: ManagedOrigin,
        sha256: String,
        bundle: AndroidBundle,
    ) -> u32 {
        let id = self.next_managed_id;
        self.next_managed_id = self.next_managed_id.saturating_add(1);
        self.managed_modules.push(ManagedModuleMeta {
            id,
            name,
            kind,
            origin,
            sha256,
        });
        self.android_bundles.insert(id, bundle);
        id
    }

    fn register_dotnet_assembly(
        &mut self,
        name: String,
        origin: ManagedOrigin,
        sha256: String,
        asm: DotNetAssembly,
    ) -> u32 {
        let id = self.next_managed_id;
        self.next_managed_id = self.next_managed_id.saturating_add(1);
        self.managed_modules.push(ManagedModuleMeta {
            id,
            name,
            kind: ManagedKind::DotNet,
            origin,
            sha256,
        });
        self.dotnet_assemblies.insert(id, asm);
        id
    }

    fn register_native_aot(
        &mut self,
        img_id: u32,
        name: String,
        origin: ManagedOrigin,
        sha256: String,
        aot: NativeAotInfo,
    ) -> u32 {
        let id = self.next_managed_id;
        self.next_managed_id = self.next_managed_id.saturating_add(1);
        self.managed_modules.push(ManagedModuleMeta {
            id,
            name,
            kind: ManagedKind::NativeAot,
            origin,
            sha256,
        });
        if let Some(img) = self.images.get_mut(&img_id) {
            for m in &aot.methods {
                if img
                    .analysis
                    .layout
                    .section(m.native_va)
                    .is_some_and(|s| s.executable)
                {
                    if img
                        .analysis
                        .function(m.native_va)
                        .is_none_or(|f| f.start != m.native_va)
                    {
                        let _ = img.analysis.define_code(
                            m.native_va,
                            (m.size as usize).clamp(32, 4096),
                            Some(m.name.clone()),
                        );
                    }
                    img.analysis.rename_symbol(m.native_va, m.name.clone());
                }
            }
        }
        self.native_aot_modules.insert(img_id, aot);
        id
    }

    fn auto_register_managed_from_image(&mut self, img_id: u32, name: &str, origin: &ImageOrigin) {
        let Some(img) = self.images.get(&img_id) else {
            return;
        };
        let bytes = &img.analysis.bytes;
        let sha256 = img.analysis.hash.clone();
        let file_path = match origin {
            ImageOrigin::File { path } => path.clone(),
            _ => return,
        };
        if is_dotnet_pe(bytes) {
            let m_origin = ManagedOrigin::File {
                path: file_path,
                kind: ManagedKind::DotNet,
            };
            if let Ok(asm) = DotNetAssembly::from_bytes(bytes, name)
                && !self
                    .managed_modules
                    .iter()
                    .any(|m| m.sha256 == sha256 && m.kind == ManagedKind::DotNet)
            {
                self.register_dotnet_assembly(name.to_owned(), m_origin, sha256, asm);
            }
        } else if is_android_managed_bytes(bytes) {
            if let Ok(bundle) = AndroidBundle::from_bytes(bytes, name)
                && !self
                    .managed_modules
                    .iter()
                    .any(|m| m.sha256 == sha256 && m.kind == bundle.kind)
            {
                let m_origin = ManagedOrigin::File {
                    path: file_path,
                    kind: bundle.kind,
                };
                self.register_android_bundle(
                    name.to_owned(),
                    bundle.kind,
                    m_origin,
                    sha256,
                    bundle,
                );
            }
        } else if let Some(aot) = parse_native_aot(bytes, &img.analysis.layout)
            && !self
                .managed_modules
                .iter()
                .any(|m| m.sha256 == sha256 && m.kind == ManagedKind::NativeAot)
        {
            let m_origin = ManagedOrigin::File {
                path: file_path,
                kind: ManagedKind::NativeAot,
            };
            self.register_native_aot(img_id, name.to_owned(), m_origin, sha256, aot);
        }
    }

    pub fn mount_managed_file(
        &mut self,
        path: &Path,
        target_image_id: Option<u32>,
    ) -> Result<ManagedModuleMeta, String> {
        let abs = std::fs::canonicalize(path)
            .map_err(|e| format!("Could not resolve {}: {e}", path.display()))?;
        let bytes =
            std::fs::read(&abs).map_err(|e| format!("Could not read {}: {e}", abs.display()))?;
        let title = zeus_core::file_title(&abs);
        let sha = zeus_core::sha256_hex(&bytes);

        if is_il2cpp_metadata(&bytes) {
            let (meta, _, _) = self.apply_il2cpp_metadata(&abs, target_image_id)?;
            return Ok(meta);
        }
        if zeus_formats::apk::is_apk_or_zip(&bytes) {
            let _ = self.mount_apk(&abs, None);
            if let Some(m) = self.managed_modules.last().cloned() {
                return Ok(m);
            }
            return Err("APK contained no managed or native modules.".into());
        }
        if is_dotnet_pe(&bytes) {
            let asm = DotNetAssembly::from_bytes(&bytes, &title)?;
            let id = self.register_dotnet_assembly(
                title,
                ManagedOrigin::File {
                    path: abs,
                    kind: ManagedKind::DotNet,
                },
                sha,
                asm,
            );
            self.link_managed_native_bridges(&[]);
            return Ok(self
                .managed_modules
                .iter()
                .find(|m| m.id == id)
                .cloned()
                .expect("registered"));
        }
        if is_android_managed_bytes(&bytes) {
            let bundle = AndroidBundle::from_bytes(&bytes, &title)?;
            let kind = bundle.kind;
            let id = self.register_android_bundle(
                title,
                kind,
                ManagedOrigin::File { path: abs, kind },
                sha,
                bundle,
            );
            self.link_managed_native_bridges(&[]);
            return Ok(self
                .managed_modules
                .iter()
                .find(|m| m.id == id)
                .cloned()
                .expect("registered"));
        }
        if let Ok(src) = ByteSource::open(&abs)
            && let Ok(layout) = binary::parse(&src, None, None)
            && zeus_dotnet::is_native_aot_binary(&bytes, &layout)
        {
            let img_id = self.mount_file(&abs, None)?;
            if let Some(m) = self
                .managed_modules
                .iter()
                .find(|m| m.sha256 == sha && m.kind == ManagedKind::NativeAot)
                .cloned()
            {
                return Ok(m);
            }
            if let Some(img) = self.images.get(&img_id) {
                return Err(format!(
                    "{} ({}) had no recoverable NativeAOT metadata.",
                    abs.display(),
                    img.analysis.layout.format
                ));
            }
        }
        Err(format!(
            "{} is not a supported managed module (.apk/.dex/.odex/.vdex/.oat/.NET/NativeAOT/global-metadata.dat).",
            abs.display()
        ))
    }

    pub fn apply_il2cpp_metadata(
        &mut self,
        metadata_path: &Path,
        target_image_id: Option<u32>,
    ) -> Result<(ManagedModuleMeta, usize, usize), String> {
        self.apply_il2cpp_metadata_with_key(metadata_path, target_image_id, None)
    }

    pub fn apply_il2cpp_metadata_with_key(
        &mut self,
        metadata_path: &Path,
        target_image_id: Option<u32>,
        xor_key: Option<&[u8]>,
    ) -> Result<(ManagedModuleMeta, usize, usize), String> {
        let abs = std::fs::canonicalize(metadata_path)
            .map_err(|e| format!("Could not resolve {}: {e}", metadata_path.display()))?;
        let bytes =
            std::fs::read(&abs).map_err(|e| format!("Could not read {}: {e}", abs.display()))?;
        self.apply_il2cpp_metadata_bytes(&abs, &bytes, target_image_id, xor_key, None, None)
    }

    #[allow(clippy::type_complexity)]
    pub fn apply_il2cpp_metadata_bytes(
        &mut self,
        metadata_path: &Path,
        raw_bytes: &[u8],
        target_image_id: Option<u32>,
        xor_key: Option<&[u8]>,
        decryption_method: Option<String>,
        reg_overrides: Option<(Option<u64>, Option<u64>, BTreeMap<u64, u8>)>,
    ) -> Result<(ManagedModuleMeta, usize, usize), String> {
        let abs =
            std::fs::canonicalize(metadata_path).unwrap_or_else(|_| metadata_path.to_path_buf());
        let sha = zeus_core::sha256_hex(raw_bytes);
        let mut meta = Il2CppMetadata::parse_with_key(raw_bytes, xor_key)?;
        if decryption_method.is_some() {
            meta.decryption_method = decryption_method;
        } else if meta.decrypted_xor_key.is_some() {
            meta.decryption_method = Some("xor".into());
        } else if meta.header_recovered_heuristically {
            meta.decryption_method = Some("stripped_header_heuristic".into());
        }

        let tid = target_image_id
            .or_else(|| {
                self.images
                    .values()
                    .find(|i| {
                        let low = i.meta.name.to_ascii_lowercase();
                        low.contains("il2cpp") || low.contains("gameassembly")
                    })
                    .map(|i| i.meta.id)
            })
            .unwrap_or(self.primary_id);

        let (code_ov, meta_ov, mem_ov) = reg_overrides.unwrap_or_default();
        let (target_name, recon) = {
            let img = self
                .images
                .get(&tid)
                .ok_or_else(|| format!("Target image id {tid} not found."))?;
            (
                img.meta.name.clone(),
                meta.reconstruct_against_binary_with_overrides(
                    &img.analysis.bytes,
                    &img.analysis.layout,
                    code_ov,
                    meta_ov,
                    &mem_ov,
                ),
            )
        };

        let methods_applied = recon.methods.len();
        let classes_count = recon.classes.len();

        if let Some(img) = self.images.get_mut(&tid) {
            for m in &recon.methods {
                if img.analysis.function(m.va).is_none_or(|f| f.start != m.va) {
                    let _ = img
                        .analysis
                        .define_code(m.va, 256, Some(m.full_name.clone()));
                }
                img.analysis.rename_symbol(m.va, m.full_name.clone());
            }
        }

        let mod_id = if let Some(existing) = self.managed_modules.iter().find(|m| {
            matches!(
                &m.origin,
                ManagedOrigin::Il2CppOverlay { metadata_path: p, target_image_id: t }
                    if p == &abs && *t == tid
            )
        }) {
            existing.id
        } else {
            let id = self.next_managed_id;
            self.next_managed_id = self.next_managed_id.saturating_add(1);
            self.managed_modules.push(ManagedModuleMeta {
                id,
                name: zeus_core::file_title(&abs),
                kind: ManagedKind::Il2CppMetadata,
                origin: ManagedOrigin::Il2CppOverlay {
                    metadata_path: abs,
                    target_image_id: tid,
                },
                sha256: sha,
            });
            id
        };

        for m in &recon.methods {
            self.add_cross_xref(CrossImageXref {
                from_image: tid,
                from_addr: m.va,
                to_image: tid,
                to_addr: m.va,
                kind: CrossXrefKind::Il2CppMethod,
                symbol: Some(m.full_name.clone()),
            });
            let bridge = ManagedNativeBridge {
                managed_module: "IL2CPP".into(),
                managed_class: m.class_name.clone(),
                managed_method: m.method_name.clone(),
                managed_signature: format!("({})", m.param_names.join(", ")),
                native_image_id: tid,
                native_image_name: target_name.clone(),
                native_addr: m.va,
                native_symbol: m.full_name.clone(),
                kind: CrossXrefKind::Il2CppMethod,
                direction: "il2cpp_to_native".into(),
            };
            if !self.managed_bridges.contains(&bridge) {
                self.managed_bridges.push(bridge);
            }
        }

        self.il2cpp_overlays.insert(mod_id, (meta, recon));
        let mod_meta = self
            .managed_modules
            .iter()
            .find(|m| m.id == mod_id)
            .cloned()
            .expect("registered");
        Ok((mod_meta, methods_applied, classes_count))
    }

    /// Link Dalvik JNI (`Java_*` & `RegisterNatives`), OAT, reverse Native->Java callbacks,
    /// .NET `[DllImport]` P/Invoke, and ReadyToRun entrypoints across mounted workspace images.
    pub fn link_managed_native_bridges(&mut self, recovered_jni: &[(String, String, String, u64)]) {
        self.managed_bridges
            .retain(|b| b.kind == CrossXrefKind::Il2CppMethod);

        let mut new_xrefs = Vec::new();
        let mut new_bridges = Vec::new();

        // 1. Android Dalvik <-> Native JNI + OAT AOT + Native -> Java callbacks
        let known_classes: Vec<String> = self
            .android_bundles
            .values()
            .flat_map(|b| {
                b.dex_files
                    .iter()
                    .flat_map(|d| d.classes.iter().map(|c| c.java_name.clone()))
            })
            .collect();

        for bundle in self.android_bundles.values() {
            for dex in &bundle.dex_files {
                for cls in &dex.classes {
                    for m in &cls.methods {
                        if let Some(oat_va) = m.oat_code_offset
                            && let Some(owner) = self.image_at(oat_va)
                        {
                            new_xrefs.push(CrossImageXref {
                                from_image: self.primary_id,
                                from_addr: oat_va,
                                to_image: owner.meta.id,
                                to_addr: oat_va,
                                kind: CrossXrefKind::OatPrecompiled,
                                symbol: Some(format!("{}.{}", cls.java_name, m.name)),
                            });
                            new_bridges.push(ManagedNativeBridge {
                                managed_module: bundle.name.clone(),
                                managed_class: cls.java_name.clone(),
                                managed_method: m.name.clone(),
                                managed_signature: m.proto.descriptor(),
                                native_image_id: owner.meta.id,
                                native_image_name: owner.meta.name.clone(),
                                native_addr: oat_va,
                                native_symbol: format!("oat_{}", m.name),
                                kind: CrossXrefKind::OatPrecompiled,
                                direction: "oat_to_native".into(),
                            });
                        }

                        if (m.access_flags & ACC_NATIVE) == 0 {
                            continue;
                        }
                        let params_desc = m.proto.params.join("");
                        let overload_sym =
                            mangle_jni_symbol(&cls.java_name, &m.name, Some(&params_desc));
                        let short_sym = mangle_jni_symbol(&cls.java_name, &m.name, None);

                        // Static Java_* export lookup across all mounted native images.
                        for img in self.images.values() {
                            if img.meta.bits == 0 {
                                continue;
                            }
                            let hit = find_symbol_in_analysis(&img.analysis, &overload_sym)
                                .map(|va| (va, overload_sym.clone()))
                                .or_else(|| {
                                    find_symbol_in_analysis(&img.analysis, &short_sym)
                                        .map(|va| (va, short_sym.clone()))
                                });
                            if let Some((va, sym_name)) = hit {
                                new_xrefs.push(CrossImageXref {
                                    from_image: self.primary_id,
                                    from_addr: va,
                                    to_image: img.meta.id,
                                    to_addr: va,
                                    kind: CrossXrefKind::JniStaticExport,
                                    symbol: Some(sym_name.clone()),
                                });
                                new_bridges.push(ManagedNativeBridge {
                                    managed_module: bundle.name.clone(),
                                    managed_class: cls.java_name.clone(),
                                    managed_method: m.name.clone(),
                                    managed_signature: m.proto.descriptor(),
                                    native_image_id: img.meta.id,
                                    native_image_name: img.meta.name.clone(),
                                    native_addr: va,
                                    native_symbol: sym_name,
                                    kind: CrossXrefKind::JniStaticExport,
                                    direction: "managed_to_native".into(),
                                });
                            }
                        }

                        // Dynamic RegisterNatives match
                        for (r_cls, r_mth, r_sig, r_va) in recovered_jni {
                            let r_java = r_cls.replace('/', ".");
                            if r_java == cls.java_name && r_mth == &m.name {
                                let (nid, nname) = self
                                    .image_at(*r_va)
                                    .map(|i| (i.meta.id, i.meta.name.clone()))
                                    .unwrap_or((self.primary_id, self.primary().meta.name.clone()));
                                let sym = format!("Java_{}_{}", r_cls.replace('/', "_"), r_mth);
                                new_xrefs.push(CrossImageXref {
                                    from_image: self.primary_id,
                                    from_addr: *r_va,
                                    to_image: nid,
                                    to_addr: *r_va,
                                    kind: CrossXrefKind::JniRegisterNatives,
                                    symbol: Some(sym.clone()),
                                });
                                new_bridges.push(ManagedNativeBridge {
                                    managed_module: bundle.name.clone(),
                                    managed_class: cls.java_name.clone(),
                                    managed_method: m.name.clone(),
                                    managed_signature: if r_sig.is_empty() {
                                        m.proto.descriptor()
                                    } else {
                                        r_sig.clone()
                                    },
                                    native_image_id: nid,
                                    native_image_name: nname,
                                    native_addr: *r_va,
                                    native_symbol: sym,
                                    kind: CrossXrefKind::JniRegisterNatives,
                                    direction: "managed_to_native".into(),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Reverse Native -> Java callbacks in mounted ELF images.
        if !known_classes.is_empty() {
            for img in self.images.values() {
                if img.analysis.layout.format != "ELF" || img.meta.bits == 0 {
                    continue;
                }
                for cb in scan_native_jni_callbacks(
                    &img.analysis.bytes,
                    &img.analysis.layout,
                    &known_classes,
                ) {
                    new_xrefs.push(CrossImageXref {
                        from_image: img.meta.id,
                        from_addr: cb.native_addr,
                        to_image: self.primary_id,
                        to_addr: cb.native_addr,
                        kind: CrossXrefKind::JniNativeCallback,
                        symbol: Some(format!(
                            "{}.{}",
                            cb.class_name,
                            cb.member_name.as_deref().unwrap_or("<class>")
                        )),
                    });
                    new_bridges.push(ManagedNativeBridge {
                        managed_module: "APK/DEX".into(),
                        managed_class: cb.class_name,
                        managed_method: cb.member_name.unwrap_or_else(|| "<class>".into()),
                        managed_signature: cb.descriptor.unwrap_or_default(),
                        native_image_id: img.meta.id,
                        native_image_name: img.meta.name.clone(),
                        native_addr: cb.native_addr,
                        native_symbol: img
                            .analysis
                            .function(cb.native_addr)
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| format!("0x{:X}", cb.native_addr)),
                        kind: CrossXrefKind::JniNativeCallback,
                        direction: "native_to_managed".into(),
                    });
                }
            }
        }

        // 2. .NET P/Invoke & ReadyToRun entrypoints
        for asm in self.dotnet_assemblies.values() {
            for td in &asm.cli.types {
                for m in &td.methods {
                    let Some(pinv) = &m.pinvoke else {
                        continue;
                    };
                    let mod_low = pinv.module_name.to_ascii_lowercase();
                    let mod_stem = mod_low
                        .trim_end_matches(".dll")
                        .trim_end_matches(".dylib")
                        .trim_end_matches(".so");
                    for img in self.images.values() {
                        if img.meta.bits == 0 {
                            continue;
                        }
                        let img_low = img.meta.name.to_ascii_lowercase();
                        let img_stem = img_low
                            .trim_end_matches(".dll")
                            .trim_end_matches(".dylib")
                            .trim_end_matches(".so");
                        let matches_lib = img_low == mod_low
                            || img_stem == mod_stem
                            || img_stem == format!("lib{mod_stem}")
                            || format!("lib{img_stem}") == mod_stem;
                        if !matches_lib {
                            continue;
                        }
                        if let Some(va) = find_symbol_in_analysis(&img.analysis, &pinv.entry_point)
                        {
                            new_xrefs.push(CrossImageXref {
                                from_image: self.primary_id,
                                from_addr: va,
                                to_image: img.meta.id,
                                to_addr: va,
                                kind: CrossXrefKind::PInvokeImport,
                                symbol: Some(format!("{}!{}", pinv.module_name, pinv.entry_point)),
                            });
                            new_bridges.push(ManagedNativeBridge {
                                managed_module: asm.name.clone(),
                                managed_class: td.full_name.clone(),
                                managed_method: m.name.clone(),
                                managed_signature: format!("params({})", m.signature.params.len()),
                                native_image_id: img.meta.id,
                                native_image_name: img.meta.name.clone(),
                                native_addr: va,
                                native_symbol: pinv.entry_point.clone(),
                                kind: CrossXrefKind::PInvokeImport,
                                direction: "managed_to_native".into(),
                            });
                        }
                    }
                }
            }
            if let Some(r2r) = &asm.r2r {
                for ep in &r2r.entrypoints {
                    let (nid, nname) = self
                        .image_at(ep.native_va)
                        .map(|i| (i.meta.id, i.meta.name.clone()))
                        .unwrap_or((self.primary_id, self.primary().meta.name.clone()));
                    new_xrefs.push(CrossImageXref {
                        from_image: self.primary_id,
                        from_addr: ep.native_va,
                        to_image: nid,
                        to_addr: ep.native_va,
                        kind: CrossXrefKind::R2RPrecompiled,
                        symbol: Some(ep.method_name.clone()),
                    });
                    let (cls, mth) = ep
                        .method_name
                        .rsplit_once('.')
                        .unwrap_or(("", &ep.method_name));
                    new_bridges.push(ManagedNativeBridge {
                        managed_module: asm.name.clone(),
                        managed_class: cls.to_owned(),
                        managed_method: mth.to_owned(),
                        managed_signature: format!("R2R_RTF#{}", ep.runtime_function_idx),
                        native_image_id: nid,
                        native_image_name: nname,
                        native_addr: ep.native_va,
                        native_symbol: ep.method_name.clone(),
                        kind: CrossXrefKind::R2RPrecompiled,
                        direction: "r2r_to_native".into(),
                    });
                }
            }
        }

        // 3. .NET NativeAOT static binaries
        for (&img_id, aot) in &self.native_aot_modules {
            let img_name = self
                .images
                .get(&img_id)
                .map(|i| i.meta.name.clone())
                .unwrap_or_else(|| format!("image_{img_id}"));
            for m in &aot.methods {
                new_xrefs.push(CrossImageXref {
                    from_image: img_id,
                    from_addr: m.native_va,
                    to_image: img_id,
                    to_addr: m.native_va,
                    kind: CrossXrefKind::NativeAotMethod,
                    symbol: Some(m.name.clone()),
                });
                new_bridges.push(ManagedNativeBridge {
                    managed_module: img_name.clone(),
                    managed_class: m.class_name.clone(),
                    managed_method: m.method_name.clone(),
                    managed_signature: m.source.clone(),
                    native_image_id: img_id,
                    native_image_name: img_name.clone(),
                    native_addr: m.native_va,
                    native_symbol: m.name.clone(),
                    kind: CrossXrefKind::NativeAotMethod,
                    direction: "native_aot".into(),
                });
            }
        }

        for xref in new_xrefs {
            self.add_cross_xref(xref);
        }
        for b in new_bridges {
            if !self.managed_bridges.contains(&b) {
                self.managed_bridges.push(b);
            }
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
            managed_modules: self.managed_modules.clone(),
        }
    }

    /// Persist workspace manifest, cross-image xrefs, slot/stub bindings, and managed bridges into `.zeusdb`.
    pub fn persist_to_zeusdb(&self, db: &ZeusDb) -> Result<(), String> {
        crate::ecu_workspace::persist_ecu_state(db, self)?;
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
        let bridges_json =
            serde_json::to_string(&self.managed_bridges).map_err(|e| e.to_string())?;
        db.set_kv(WORKSPACE_MANIFEST_KEY, Some(&manifest_json))?;
        db.set_kv(WORKSPACE_XREFS_KEY, Some(&xrefs_json))?;
        db.set_kv(WORKSPACE_BINDINGS_KEY, Some(&bindings_json))?;
        db.set_kv(WORKSPACE_STUBS_KEY, Some(&stubs_json))?;
        db.set_kv(WORKSPACE_BRIDGES_KEY, Some(&bridges_json))?;
        if !self.m14_traces.is_empty() {
            let traces_json = serde_json::to_string(&self.m14_traces).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_TRACES_KEY, Some(&traces_json))?;
        }
        if !self.m14_deobf_overlays.is_empty() {
            let deobf_json =
                serde_json::to_string(&self.m14_deobf_overlays).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_DEOBF_KEY, Some(&deobf_json))?;
        }
        if !self.m15_dynamic_feedback.is_null() {
            let dyn_json =
                serde_json::to_string(&self.m15_dynamic_feedback).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_DYNAMIC_FEEDBACK_KEY, Some(&dyn_json))?;
        }
        if !self.m15_dumps.is_empty() {
            let dumps_json = serde_json::to_string(&self.m15_dumps).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_DUMPS_KEY, Some(&dumps_json))?;
        }
        if !self.m15_ttd_traces.is_empty() {
            let ttd_json =
                serde_json::to_string(&self.m15_ttd_traces).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_TTD_KEY, Some(&ttd_json))?;
        }
        if let Some(ref collab_log) = self.m16_collab_log {
            let collab_json = serde_json::to_string(collab_log).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_COLLAB_LOG_KEY, Some(&collab_json))?;
        }
        if !self.m16_plugin_panels.is_empty() {
            let panels_json =
                serde_json::to_string(&self.m16_plugin_panels).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_PLUGIN_PANELS_KEY, Some(&panels_json))?;
        }
        if !self.n7_plugin_states.is_empty() || self.n7_plugin_registry_dir.is_some() {
            let reg_payload = serde_json::json!({
                "registry_dir": self.n7_plugin_registry_dir,
                "states": self.n7_plugin_states,
            });
            db.set_kv(
                WORKSPACE_PLUGIN_REGISTRY_KEY,
                Some(&reg_payload.to_string()),
            )?;
        }
        if let Some(ref chain) = self.m16_evidence_chain {
            let chain_json = serde_json::to_string(chain).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_EVIDENCE_CHAIN_KEY, Some(&chain_json))?;
        }
        if !self.m16_deobf_rules.is_empty() {
            let rules_vec: Vec<((u64, String), zeus_core::collab::DeobfRule)> = self
                .m16_deobf_rules
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let rules_json = serde_json::to_string(&rules_vec).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_DEOBF_RULES_KEY, Some(&rules_json))?;
        }
        if !self.m16_plugin_loaders.is_empty() {
            let loaders_json =
                serde_json::to_string(&self.m16_plugin_loaders).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_PLUGIN_LOADERS_KEY, Some(&loaders_json))?;
        }
        if !self.m16_ir_transforms.is_empty() {
            let xforms_json =
                serde_json::to_string(&self.m16_ir_transforms).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_IR_TRANSFORMS_KEY, Some(&xforms_json))?;
        }
        if !self.primary().analysis.metadata.objc_blocks.is_empty() {
            let blocks_json = serde_json::to_string(&self.primary().analysis.metadata.objc_blocks)
                .map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_OBJC_BLOCKS_KEY, Some(&blocks_json))?;
        }
        if !self.il2cpp_overlays.is_empty() {
            let overlays_vec: Vec<(ManagedModuleMeta, Il2CppMetadata, Il2CppReconstruction)> = self
                .il2cpp_overlays
                .iter()
                .filter_map(|(&id, (meta, recon))| {
                    let mmeta = self.managed_modules.iter().find(|m| m.id == id)?.clone();
                    Some((mmeta, meta.clone(), recon.clone()))
                })
                .collect();
            let il2cpp_json = serde_json::to_string(&overlays_vec).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_IL2CPP_OVERLAYS_KEY, Some(&il2cpp_json))?;
        }
        if !self.native_aot_modules.is_empty() {
            let aot_vec: Vec<(u32, Option<ManagedModuleMeta>, NativeAotInfo)> = self
                .native_aot_modules
                .iter()
                .map(|(&img_id, aot)| {
                    let img_sha = self.images.get(&img_id).map(|i| i.meta.sha256.as_str());
                    let mmeta = self
                        .managed_modules
                        .iter()
                        .find(|m| {
                            m.kind == ManagedKind::NativeAot && img_sha == Some(m.sha256.as_str())
                        })
                        .cloned();
                    (img_id, mmeta, aot.clone())
                })
                .collect();
            let aot_json = serde_json::to_string(&aot_vec).map_err(|e| e.to_string())?;
            db.set_kv(WORKSPACE_NATIVE_AOT_KEY, Some(&aot_json))?;
        }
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
        drop(db);
        if let Some(ref idx_path) = self.dsc_index_path {
            let _ = zeus_core::db::DscCrossIndex::copy_tables(idx_path, output)?;
        }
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
        self.ecu = crate::ecu_workspace::read_ecu_state(&db)?;
        if let Some(primary) = manifest
            .images
            .iter()
            .find(|meta| meta.id == manifest.primary_id && meta.origin == ImageOrigin::EcuFlash)
        {
            if self.primary().analysis.hash != primary.sha256 || self.primary_id != primary.id {
                return Err("ECU workspace root does not match the stored primary core.".into());
            }
            self.primary_mut().meta = primary.clone();
        }

        let mut dsc_sessions: BTreeMap<PathBuf, crate::dsc_loader::DscSession> = BTreeMap::new();
        let mut apk_cache: BTreeMap<(PathBuf, String), Vec<zeus_formats::apk::ApkNativeLib>> =
            BTreeMap::new();

        for meta in &manifest.images {
            if meta.is_primary {
                continue;
            }
            match &meta.origin {
                ImageOrigin::EcuFlash => self.restore_ecu_image(&db, meta)?,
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
                if self.ecu.is_none() || xref.kind != CrossXrefKind::SocIpc {
                    self.add_cross_xref(xref);
                }
            }
        }
        if self.ecu.is_some() {
            self.cross_xrefs
                .retain(|xref| xref.kind != CrossXrefKind::SocIpc);
            self.cross_xref_set
                .retain(|key| key.4 != CrossXrefKind::SocIpc);
            self.restore_ecu_ipc();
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
        if let Some(raw_il2cpp) = db.get_kv(WORKSPACE_IL2CPP_OVERLAYS_KEY)? {
            let overlays_vec: Vec<(ManagedModuleMeta, Il2CppMetadata, Il2CppReconstruction)> =
                serde_json::from_str(&raw_il2cpp)
                    .map_err(|e| format!("Corrupt workspace IL2CPP overlays in .zeusdb: {e}"))?;
            for (mmeta, meta, recon) in overlays_vec {
                let target_tid = match &mmeta.origin {
                    ManagedOrigin::Il2CppOverlay {
                        target_image_id, ..
                    } => *target_image_id,
                    _ => self.primary_id,
                };
                if let Some(img) = self.images.get_mut(&target_tid) {
                    for m in &recon.methods {
                        if img.analysis.function(m.va).is_none_or(|f| f.start != m.va) {
                            let _ = img
                                .analysis
                                .define_code(m.va, 256, Some(m.full_name.clone()));
                        }
                        img.analysis.rename_symbol(m.va, m.full_name.clone());
                    }
                }
                self.next_managed_id = self.next_managed_id.max(mmeta.id.saturating_add(1));
                if !self.managed_modules.iter().any(|e| e.id == mmeta.id) {
                    self.managed_modules.push(mmeta.clone());
                }
                self.il2cpp_overlays.insert(mmeta.id, (meta, recon));
            }
        }
        if let Some(raw_aot) = db.get_kv(WORKSPACE_NATIVE_AOT_KEY)? {
            let aot_vec: Vec<(u32, Option<ManagedModuleMeta>, NativeAotInfo)> =
                serde_json::from_str(&raw_aot)
                    .map_err(|e| format!("Corrupt workspace NativeAOT modules in .zeusdb: {e}"))?;
            for (img_id, mmeta_opt, aot) in aot_vec {
                if let Some(img) = self.images.get_mut(&img_id) {
                    for m in &aot.methods {
                        if img
                            .analysis
                            .layout
                            .section(m.native_va)
                            .is_some_and(|s| s.executable)
                        {
                            if img
                                .analysis
                                .function(m.native_va)
                                .is_none_or(|f| f.start != m.native_va)
                            {
                                let _ = img.analysis.define_code(
                                    m.native_va,
                                    (m.size as usize).clamp(32, 4096),
                                    Some(m.name.clone()),
                                );
                            }
                            img.analysis.rename_symbol(m.native_va, m.name.clone());
                        }
                    }
                }
                if let Some(mmeta) = mmeta_opt {
                    self.next_managed_id = self.next_managed_id.max(mmeta.id.saturating_add(1));
                    if !self
                        .managed_modules
                        .iter()
                        .any(|e| e.origin == mmeta.origin && e.sha256 == mmeta.sha256)
                    {
                        self.managed_modules.push(mmeta);
                    }
                }
                self.native_aot_modules.insert(img_id, aot);
            }
        }
        for mmeta in &manifest.managed_modules {
            let already = self
                .managed_modules
                .iter()
                .any(|e| e.origin == mmeta.origin && e.sha256 == mmeta.sha256);
            if already {
                continue;
            }
            match &mmeta.origin {
                ManagedOrigin::File { path, .. } => {
                    let _ = self.mount_managed_file(path, None);
                }
                ManagedOrigin::ApkArchive { apk_path } => {
                    if let Ok(apk_bytes) = std::fs::read(apk_path)
                        && let Ok(bundle) = AndroidBundle::from_apk_bytes(&apk_bytes, &mmeta.name)
                    {
                        self.register_android_bundle(
                            mmeta.name.clone(),
                            ManagedKind::Apk,
                            mmeta.origin.clone(),
                            mmeta.sha256.clone(),
                            bundle,
                        );
                    }
                }
                ManagedOrigin::Il2CppOverlay {
                    metadata_path,
                    target_image_id,
                } => {
                    let _ = self.apply_il2cpp_metadata(metadata_path, Some(*target_image_id));
                }
            }
        }
        if let Some(raw_bridges) = db.get_kv(WORKSPACE_BRIDGES_KEY)? {
            let bridges: Vec<ManagedNativeBridge> = serde_json::from_str(&raw_bridges)
                .map_err(|e| format!("Corrupt workspace managed bridges in .zeusdb: {e}"))?;
            for b in bridges {
                if !self.managed_bridges.contains(&b) {
                    self.managed_bridges.push(b);
                }
            }
        }
        self.link_managed_native_bridges(&[]);
        if let Some(raw_traces) = db.get_kv(WORKSPACE_TRACES_KEY)? {
            let traces: Vec<serde_json::Value> = serde_json::from_str(&raw_traces)
                .map_err(|e| format!("Corrupt workspace M14 traces in .zeusdb: {e}"))?;
            self.m14_traces = traces;
        }
        if let Some(raw_deobf) = db.get_kv(WORKSPACE_DEOBF_KEY)? {
            let overlays: BTreeMap<u64, serde_json::Value> = serde_json::from_str(&raw_deobf)
                .map_err(|e| format!("Corrupt workspace M14 deobf overlays in .zeusdb: {e}"))?;
            self.m14_deobf_overlays = overlays;
        }
        if let Some(raw_dyn) = db.get_kv(WORKSPACE_DYNAMIC_FEEDBACK_KEY)? {
            let dyn_val: serde_json::Value = serde_json::from_str(&raw_dyn)
                .map_err(|e| format!("Corrupt workspace M15 dynamic feedback in .zeusdb: {e}"))?;
            self.m15_dynamic_feedback = dyn_val;
        }
        if let Some(raw_dumps) = db.get_kv(WORKSPACE_DUMPS_KEY)? {
            let dumps: Vec<serde_json::Value> = serde_json::from_str(&raw_dumps)
                .map_err(|e| format!("Corrupt workspace M15 dumps in .zeusdb: {e}"))?;
            self.m15_dumps = dumps;
        }
        if let Some(raw_ttd) = db.get_kv(WORKSPACE_TTD_KEY)? {
            let ttd: Vec<serde_json::Value> = serde_json::from_str(&raw_ttd)
                .map_err(|e| format!("Corrupt workspace M15 TTD traces in .zeusdb: {e}"))?;
            self.m15_ttd_traces = ttd;
        }
        if let Some(raw_collab) = db.get_kv(WORKSPACE_COLLAB_LOG_KEY)? {
            let log: zeus_core::collab::CrdtLog = serde_json::from_str(&raw_collab)
                .map_err(|e| format!("Corrupt workspace M16 collab log in .zeusdb: {e}"))?;
            self.m16_collab_log = Some(log);
        }
        if let Some(raw_panels) = db.get_kv(WORKSPACE_PLUGIN_PANELS_KEY)? {
            let panels: Vec<serde_json::Value> = serde_json::from_str(&raw_panels)
                .map_err(|e| format!("Corrupt workspace M16 plugin panels in .zeusdb: {e}"))?;
            self.m16_plugin_panels = panels;
        }
        if let Some(raw_reg) = db.get_kv(WORKSPACE_PLUGIN_REGISTRY_KEY)? {
            let val: serde_json::Value = serde_json::from_str(&raw_reg)
                .map_err(|e| format!("Corrupt workspace N7 plugin registry in .zeusdb: {e}"))?;
            self.n7_plugin_registry_dir = val
                .get("registry_dir")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            if let Some(obj) = val.get("states").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(b) = v.as_bool() {
                        self.n7_plugin_states.insert(k.clone(), b);
                    }
                }
            }
        }
        if let Some(raw_chain) = db.get_kv(WORKSPACE_EVIDENCE_CHAIN_KEY)? {
            let chain: zeus_core::evidence_chain::EvidenceChain = serde_json::from_str(&raw_chain)
                .map_err(|e| format!("Corrupt workspace M16 evidence chain in .zeusdb: {e}"))?;
            self.m16_evidence_chain = Some(chain);
        }
        if let Some(raw_rules) = db.get_kv(WORKSPACE_DEOBF_RULES_KEY)? {
            let rules_vec: Vec<((u64, String), zeus_core::collab::DeobfRule)> =
                serde_json::from_str(&raw_rules)
                    .map_err(|e| format!("Corrupt workspace M16 deobf rules in .zeusdb: {e}"))?;
            self.m16_deobf_rules = rules_vec.into_iter().collect();
        }
        if let Some(raw_loaders) = db.get_kv(WORKSPACE_PLUGIN_LOADERS_KEY)? {
            let loaders: Vec<serde_json::Value> = serde_json::from_str(&raw_loaders)
                .map_err(|e| format!("Corrupt workspace M16 plugin loaders in .zeusdb: {e}"))?;
            self.m16_plugin_loaders = loaders;
        }
        if let Some(raw_xforms) = db.get_kv(WORKSPACE_IR_TRANSFORMS_KEY)? {
            let xforms: Vec<serde_json::Value> = serde_json::from_str(&raw_xforms)
                .map_err(|e| format!("Corrupt workspace M16 IR transforms in .zeusdb: {e}"))?;
            self.m16_ir_transforms = xforms;
        }
        if let Some(raw_blocks) = db.get_kv(WORKSPACE_OBJC_BLOCKS_KEY)? {
            let blocks: Vec<zeus_formats::metadata::ObjcBlockInfo> =
                serde_json::from_str(&raw_blocks)
                    .map_err(|e| format!("Corrupt workspace ObjC blocks in .zeusdb: {e}"))?;
            let primary = self.primary_mut();
            let mut seen: std::collections::BTreeSet<(u64, Option<u64>)> = primary
                .analysis
                .metadata
                .objc_blocks
                .iter()
                .map(|b| (b.literal_address, b.invoke_address))
                .collect();
            for blk in blocks {
                if seen.insert((blk.literal_address, blk.invoke_address)) {
                    primary.analysis.metadata.objc_blocks.push(blk);
                }
            }
        }
        drop(db);
        if zeus_core::db::DscCrossIndex::open(db_path)?.is_some() {
            self.dsc_index_path = Some(db_path.to_path_buf());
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

pub fn static_decode_ifunc_resolver(analysis: &Analysis, resolver_va: u64) -> Option<u64> {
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
    layout.cold_fragment_parents = layout
        .cold_fragment_parents
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
        .collect();
    layout.cold_fragment_candidates = layout
        .cold_fragment_candidates
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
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
    layout.elf_mips_local_got_range = layout
        .elf_mips_local_got_range
        .map(|(start, end)| (shift(start), shift(end)));
    layout.elf_relative_targets = layout
        .elf_relative_targets
        .iter()
        .map(|(&a, &t)| (shift(a), shift(t)))
        .collect();
    layout.pe_iat_slots = layout.pe_iat_slots.iter().map(|&a| shift(a)).collect();
    if let Some(ref mut entries) = layout.pe_known_personalities {
        for (va, _) in entries.iter_mut() {
            *va = shift(*va);
        }
    }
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
    fn workspace_state_persists_to_zeusdb_and_reopens() {
        let primary_bytes: std::sync::Arc<[u8]> =
            std::sync::Arc::from(&[0xc0, 0x03, 0x5f, 0xd6][..]);
        let primary = Analysis::analyze(
            primary_bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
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
        let sha = ws.primary().analysis.hash.clone();
        ws.ensure_collab_log("alice").record_local(
            1,
            zeus_core::collab::MutationKind::SetComment {
                address: 0x1000,
                comment: "persisted note".into(),
            },
        );
        ws.m16_plugin_panels.push(serde_json::json!({
            "plugin": "demo",
            "title": "Demo Panel",
            "widgets": []
        }));
        ws.m16_plugin_loaders.push(serde_json::json!({
            "name": "demo_loader",
            "architecture": "Arm64"
        }));
        ws.m16_ir_transforms.push(serde_json::json!({
            "kind": "nop_insn",
            "address": 0x1004
        }));
        ws.m16_deobf_rules.insert(
            (0x1000, "opaque_branch".into()),
            zeus_core::collab::DeobfRule {
                kind: "opaque_branch".into(),
                summary: "always true".into(),
                branch_taken: Some(true),
                formula: None,
                evidence_hash: None,
            },
        );
        ws.ensure_evidence_chain()
            .append(zeus_core::evidence_chain::NewEvidenceRecord {
                mapping_revision: 1,
                hypothesis_kind: "opaque_predicate".into(),
                location: Some("0x1000".into()),
                claim: "always true".into(),
                engine: "zeus_smt".into(),
                status: zeus_core::evidence_chain::VerificationStatus::Verified,
                bounds: zeus_core::evidence_chain::ExperimentBounds {
                    max_steps: 1000,
                    timeout_ms: 1000,
                    steps_used: 1,
                    elapsed_ms: 0,
                },
                inputs: serde_json::json!({}),
                outputs: serde_json::json!({}),
                witness: Some("ProvenTrue".into()),
                committed: true,
                committed_op_ids: vec![],
            });

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("m16_ws.zeusdb");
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
        ws2.restore_from_zeusdb_into(&db_path).unwrap();
        assert_eq!(ws2.m16_collab_log.as_ref().unwrap().ops.len(), 1);
        assert_eq!(ws2.m16_plugin_panels.len(), 1);
        assert_eq!(ws2.m16_deobf_rules.len(), 1);
        assert_eq!(ws2.m16_plugin_loaders.len(), 1);
        assert_eq!(ws2.m16_ir_transforms.len(), 1);
        let chain_rep = ws2
            .m16_evidence_chain
            .as_ref()
            .unwrap()
            .verify_chain(&sha, Some(1));
        assert!(chain_rep.valid, "{:?}", chain_rep.errors);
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
