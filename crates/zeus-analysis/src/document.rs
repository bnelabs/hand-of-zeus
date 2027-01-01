use crate::{
    analysis::{Analysis, SharedAnalysis},
    demand::LARGE_FILE_BYTES,
    index,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeus_core::{
    ByteSource,
    arch::{Architecture, RawOptions},
    db::ProjectIndex,
    mapping::MemoryBank,
    project::{Annotation, Project, Sample, is_zeusdb},
};
pub use zeus_core::{file_title, project::is_project};
use zeus_firmware::{self as firmware, Mapping, MappingExt, Report};
use zeus_formats::{artifact, binary};

pub const DEMO: &[u8] = include_bytes!("../../../demo/signal-survey");

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Selection {
    pub slice: Option<usize>,
    pub raw: Option<RawOptions>,
    pub firmware: Option<Mapping>,
}

#[derive(Clone)]
pub struct Document {
    pub title: String,
    pub path: Option<PathBuf>,
    sample: Option<Sample>,
    pub analysis: SharedAnalysis,
    pub firmware: Option<FirmwareDocument>,
    pub artifact: Option<Arc<artifact::Report>>,
}

#[derive(Clone)]
pub struct FirmwareDocument {
    pub report: Arc<Report>,
    pub mapping: Mapping,
}

#[derive(Clone, Copy)]
enum Reuse<'a> {
    None,
    Mapping(&'a Document),
    Project(&'a Path),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FastReadMode {
    Lazy,
    ForExport,
    ForSweep,
}

impl Document {
    pub fn sample() -> Result<Self, String> {
        Self::builtin(Selection::default(), &mut |_| {})
    }

    pub fn firmware_sample(mapping: Mapping) -> Result<Self, String> {
        Self::builtin(
            Selection {
                firmware: Some(mapping),
                ..Selection::default()
            },
            &mut |_| {},
        )
    }

    pub fn open(
        path: PathBuf,
        slice: Option<usize>,
        raw: Option<RawOptions>,
        firmware: Option<Mapping>,
    ) -> Result<Self, String> {
        Self::read(
            &path,
            Selection {
                slice,
                raw,
                firmware,
            },
            false,
            &mut |_| {},
        )
    }

    pub fn open_project(
        path: &Path,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<(Self, Project), String> {
        Self::read_project(path, true, stage)
    }

    pub fn open_project_for_index(
        path: &Path,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<(Self, Project), String> {
        Self::read_project(path, false, stage)
    }

    fn read_project(
        path: &Path,
        reuse_index: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<(Self, Project), String> {
        stage("read_project");
        let project = Project::load(path)?;
        let selection = Selection {
            slice: Some(project.slice),
            raw: project.raw,
            firmware: project.firmware,
        };
        let reuse = if reuse_index && is_zeusdb(path) {
            Reuse::Project(path)
        } else {
            Reuse::None
        };
        if is_zeusdb(path)
            && let Ok(db) = zeus_core::db::ZeusDb::open(path)
            && let Ok(Some(raw_manifest)) = db.get_kv(crate::workspace::WORKSPACE_MANIFEST_KEY)
            && let Ok(manifest) =
                serde_json::from_str::<zeus_core::workspace::WorkspaceManifest>(&raw_manifest)
            && let Some(primary) = manifest
                .images
                .iter()
                .find(|m| m.id == manifest.primary_id || m.is_primary)
        {
            match &primary.origin {
                zeus_core::workspace::ImageOrigin::EcuFlash => {
                    let analysis = crate::ecu_workspace::read_flash_analysis(&db, primary, stage)?;
                    if analysis.hash != project.sha256 {
                        return Err("ECU assembly hash differs from project metadata.".into());
                    }
                    return Ok((
                        Self::from_analysis(primary.name.clone(), None, analysis),
                        project,
                    ));
                }
                zeus_core::workspace::ImageOrigin::DscDylib {
                    cache_path,
                    install_name,
                    ..
                } => {
                    let dsc = crate::dsc_loader::DscSession::open(cache_path)?;
                    let entry = dsc
                        .find_image(install_name)
                        .ok_or_else(|| {
                            format!(
                                "DSC dylib '{install_name}' missing in {}.",
                                cache_path.display()
                            )
                        })?
                        .clone();
                    let mut analysis = dsc.build_dylib_analysis(&entry)?;
                    if reuse_index
                        && let Ok(identity) = index::identity(
                            &analysis.hash,
                            &analysis.layout,
                            None,
                            project.binary.as_deref(),
                        )
                        && let Ok(Some(store)) = ProjectIndex::open(path, &identity)
                    {
                        let _ = analysis.attach_project_index(store);
                    }
                    return Ok((
                        Self::from_analysis(primary.name.clone(), project.binary.clone(), analysis),
                        project,
                    ));
                }
                zeus_core::workspace::ImageOrigin::ApkMember {
                    apk_path,
                    member_path,
                    abi,
                } => {
                    let apk_bytes = std::fs::read(apk_path)
                        .map_err(|e| format!("Could not read APK {}: {e}", apk_path.display()))?;
                    let libs = zeus_formats::apk::extract_apk_native_libs(&apk_bytes, Some(abi))?;
                    let lib = libs
                        .into_iter()
                        .find(|l| l.path == *member_path)
                        .ok_or_else(|| {
                            format!(
                                "APK member '{member_path}' missing in {}.",
                                apk_path.display()
                            )
                        })?;
                    let src = ByteSource::from(Arc::<[u8]>::from(lib.bytes));
                    let hash = src.sha256().map_err(|e| e.to_string())?;
                    let raw_layout = binary::parse(&src, None, None)?;
                    let (orig_base, _) = crate::workspace::layout_span(&raw_layout);
                    let layout = if primary.mapped_base != orig_base {
                        binary::rebase_elf(&src, &raw_layout, primary.mapped_base)?
                    } else {
                        raw_layout
                    };
                    let mut analysis =
                        Analysis::with_source_and_hash(src, layout, hash, false, stage);
                    if reuse_index
                        && let Ok(identity) = index::identity(
                            &analysis.hash,
                            &analysis.layout,
                            None,
                            project.binary.as_deref(),
                        )
                        && let Ok(Some(store)) = ProjectIndex::open(path, &identity)
                    {
                        let _ = analysis.attach_project_index(store);
                    }
                    return Ok((
                        Self::from_analysis(primary.name.clone(), project.binary.clone(), analysis),
                        project,
                    ));
                }
                _ => {}
            }
        }
        let document = match &project.binary {
            Some(binary) => {
                Self::read_with_banks(binary, selection, false, reuse, &project.banks, stage)?
            }
            None => Self::from_sample_with_banks(
                project
                    .sample
                    .unwrap_or_else(|| Self::default_sample(selection)),
                selection,
                reuse,
                &project.banks,
                stage,
            )?,
        };
        if document.analysis.hash != project.sha256 {
            return Err(
                "The binary’s SHA-256 has changed. Open the matching file to restore this project."
                    .into(),
            );
        }
        Ok((document, project))
    }

    pub fn read(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::read_with(path, selection, recover_invalid_header, Reuse::None, stage)
    }

    /// Open a native ELF/Mach-O/PE without full-section disassembly or string scanning so
    /// single-function cold queries stay near zero-copy latency and minimal RSS.
    pub fn read_lazy(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::read_native_fast(
            path,
            selection,
            recover_invalid_header,
            FastReadMode::Lazy,
            stage,
        )
    }

    /// Open a native compact-capable ELF/Mach-O/PE with full call-target function boundary
    /// discovery, then release compact instruction and xref tables before streaming export.
    pub fn read_for_export(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::read_native_fast(
            path,
            selection,
            recover_invalid_header,
            FastReadMode::ForExport,
            stage,
        )
    }

    /// Open a binary for whole-binary sweeping: keeps the low-RSS embedded fast path on
    /// architectures whose lazy discovery already scans the full image, and runs full
    /// compact discovery on x86/x86-64/arm64 and other native formats.
    pub fn read_for_sweep(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::read_native_fast(
            path,
            selection,
            recover_invalid_header,
            FastReadMode::ForSweep,
            stage,
        )
    }

    fn read_native_fast(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        mode: FastReadMode,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        let for_export = mode == FastReadMode::ForExport;
        if selection.raw.is_none() && matches!(selection.firmware, None | Some(Mapping::Image)) {
            let canon = std::fs::canonicalize(path)
                .map_err(|error| format!("Could not find {}. {error}", path.display()))?;
            let bytes = ByteSource::open_read_only_direct(&canon)
                .or_else(|_| ByteSource::open(&canon))
                .map_err(|error| format!("Could not open {}. {error}", path.display()))?;
            if bytes.is_empty() {
                return Err("The selected file is empty.".into());
            }
            if selection.firmware.is_none()
                && binary::has_native_header(&bytes)
                && bytes.len() >= 64 * 1024
            {
                stage("map_file");
                if let Ok(mut layout) = binary::parse(&bytes, selection.slice, None)
                    && matches!(layout.format, "ELF" | "Mach-O" | "PE")
                {
                    let payload = &bytes[layout.slice.clone()];
                    let total_exec_bytes = layout
                        .sections
                        .iter()
                        .filter(|s| s.executable)
                        .fold(0usize, |acc, s| acc.saturating_add(s.bytes(payload).len()));
                    let arm_thumb_small =
                        matches!(layout.architecture, Architecture::Arm | Architecture::Thumb)
                            && total_exec_bytes <= 1024 * 1024;
                    let sweep_fast_embedded = (mode != FastReadMode::ForSweep
                        || matches!(
                            layout.architecture,
                            Architecture::Arm
                                | Architecture::Thumb
                                | Architecture::Mips32
                                | Architecture::Mips64
                                | Architecture::RiscV32
                                | Architecture::RiscV64
                                | Architecture::Xtensa
                        ))
                        && !(arm_thumb_small && mode != FastReadMode::Lazy);
                    if sweep_fast_embedded {
                        let companion_pdb = if layout.format == "PE" {
                            zeus_formats::debuginfo::find_companion_pdb(&canon, &layout)
                        } else {
                            None
                        };
                        if for_export && let Some(pdb_path) = companion_pdb.as_deref() {
                            let _ = zeus_formats::debuginfo::apply_pdb_file_symbols_only(
                                &mut layout,
                                pdb_path,
                            );
                        }
                        let export_eligible = !for_export
                            || (total_exec_bytes > 32 * 1024
                                && matches!(
                                    layout.architecture,
                                    Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
                                )
                                && layout.mode_spans.is_empty());
                        if bytes.len() <= LARGE_FILE_BYTES
                            && total_exec_bytes <= crate::demand::LARGE_CODE_BYTES
                            && export_eligible
                        {
                            stage("fingerprint_file");
                            let hash = bytes
                                .sha256()
                                .map_err(|error| format!("Could not hash the input. {error}"))?;
                            let title = file_title(&canon);
                            let mut analysis = if for_export {
                                Analysis::with_source_for_export(bytes, layout, hash, stage)
                            } else {
                                Analysis::with_source_lazy(bytes, layout, hash, stage)
                            };
                            if let Some(pdb_path) = companion_pdb {
                                analysis = analysis.with_lazy_pdb(pdb_path);
                            }
                            return Ok(Self {
                                title,
                                path: Some(canon),
                                sample: None,
                                analysis: analysis.into(),
                                firmware: None,
                                artifact: None,
                            });
                        }
                    }
                }
            } else if !for_export
                && bytes.len() >= 64 * 1024
                && bytes.len() <= LARGE_FILE_BYTES
                && bytes.first() == Some(&0xE9)
                && let Ok(layout) = firmware::iot::esp32::esp32_auto_image_to_layout(&bytes)
            {
                stage("map_file");
                let payload = &bytes[layout.slice.clone()];
                let total_exec_bytes = layout
                    .sections
                    .iter()
                    .filter(|s| s.executable)
                    .fold(0usize, |acc, s| acc.saturating_add(s.bytes(payload).len()));
                if total_exec_bytes <= crate::demand::LARGE_CODE_BYTES {
                    stage("fingerprint_file");
                    let hash = bytes
                        .sha256()
                        .map_err(|error| format!("Could not hash the input. {error}"))?;
                    let title = file_title(&canon);
                    let analysis = Analysis::with_source_lazy(bytes, layout, hash, stage);
                    return Ok(Self {
                        title,
                        path: Some(canon),
                        sample: None,
                        analysis: analysis.into(),
                        firmware: None,
                        artifact: None,
                    });
                }
            }
        }
        Self::read_with(path, selection, recover_invalid_header, Reuse::None, stage)
    }

    pub fn upgrade_lazy(&self, stage: &mut dyn FnMut(&'static str)) -> Self {
        let mut layout = self.analysis.layout.clone();
        if let Some(pdb_path) = self.analysis.lazy_pdb_path() {
            let _ = zeus_formats::debuginfo::apply_pdb_file_symbols_only(&mut layout, pdb_path);
        }
        let mut analysis = Analysis::with_source(
            self.analysis.bytes.clone(),
            layout,
            self.analysis.hash.clone(),
            false,
            stage,
        );
        if let Some(pdb_path) = self.analysis.lazy_pdb_path() {
            analysis = analysis.with_lazy_pdb(pdb_path.to_path_buf());
        }
        let artifact = self
            .artifact
            .clone()
            .or_else(|| artifact::inspect(&self.analysis.bytes).map(Arc::new));
        Self {
            title: self.title.clone(),
            path: self.path.clone(),
            sample: self.sample,
            analysis: analysis.into(),
            firmware: self.firmware.clone(),
            artifact,
        }
    }

    fn read_with(
        path: &Path,
        selection: Selection,
        recover_invalid_header: bool,
        reuse: Reuse<'_>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::read_with_banks(path, selection, recover_invalid_header, reuse, &[], stage)
    }

    fn read_with_banks(
        path: &Path,
        mut selection: Selection,
        recover_invalid_header: bool,
        reuse: Reuse<'_>,
        banks: &[MemoryBank],
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        stage("read_file");
        let path = std::fs::canonicalize(path)
            .map_err(|error| format!("Could not find {}. {error}", path.display()))?;
        let bytes = ByteSource::open(&path)
            .map_err(|error| format!("Could not open {}. {error}", path.display()))?;
        if bytes.is_empty() {
            return Err("The selected file is empty.".into());
        }
        let title = file_title(&path);
        if recover_invalid_header
            && selection.firmware.is_none()
            && selection.raw.is_none()
            && binary::has_native_header(&bytes)
        {
            let error = match Self::build_with_banks(
                title.clone(),
                Some(path.clone()),
                None,
                bytes.clone(),
                selection,
                Reuse::None,
                banks,
                stage,
            ) {
                Ok(document) => return Ok(document),
                Err(error) => error,
            };
            selection.firmware = Some(Mapping::Image);
            let mut document = Self::build_with_banks(
                title,
                Some(path),
                None,
                bytes,
                selection,
                Reuse::None,
                banks,
                stage,
            )?;
            document.analysis.warnings.insert(
                0,
                format!("The native mapping failed. The file was scanned as an image. {error}"),
            );
            return Ok(document);
        }
        Self::build_with_banks(
            title,
            Some(path),
            None,
            bytes,
            selection,
            reuse,
            banks,
            stage,
        )
    }

    pub fn builtin(
        selection: Selection,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::from_sample_with_banks(
            Self::default_sample(selection),
            selection,
            Reuse::None,
            &[],
            stage,
        )
    }

    fn default_sample(selection: Selection) -> Sample {
        if selection.firmware.is_some() {
            Sample::Firmware
        } else {
            Sample::Executable
        }
    }

    fn from_sample_with_banks(
        sample: Sample,
        selection: Selection,
        reuse: Reuse<'_>,
        banks: &[MemoryBank],
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        stage("load_sample");
        let (title, bytes) = match sample {
            Sample::Firmware => ("sensor-controller.img", firmware::sample(DEMO)?),
            Sample::Executable => ("signal-survey", Arc::from(DEMO)),
        };
        Self::build_with_banks(
            title.into(),
            None,
            Some(sample),
            bytes.into(),
            selection,
            reuse,
            banks,
            stage,
        )
    }

    fn build(
        title: String,
        path: Option<PathBuf>,
        sample: Option<Sample>,
        bytes: ByteSource,
        selection: Selection,
        reuse: Reuse<'_>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::build_with_banks(title, path, sample, bytes, selection, reuse, &[], stage)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_banks(
        title: String,
        path: Option<PathBuf>,
        sample: Option<Sample>,
        bytes: ByteSource,
        selection: Selection,
        reuse: Reuse<'_>,
        extra_banks: &[MemoryBank],
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        let cached = match reuse {
            Reuse::Mapping(document) => Some(document),
            _ => None,
        };
        let artifact = if let Some(document) = cached {
            document.artifact.clone()
        } else {
            stage("index_contents");
            artifact::inspect(&bytes).map(Arc::new)
        };
        let non_native = selection.raw.is_none() && !binary::has_native_header(&bytes);
        let android_non_native = non_native
            && (zeus_android::is_android_managed_bytes(&bytes)
                || (path
                    .as_deref()
                    .and_then(|p| p.extension().and_then(|e| e.to_str()))
                    .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
                    && zeus_formats::apk::is_apk_or_zip(&bytes)));
        let mapping = selection.firmware.or_else(|| {
            (non_native && artifact.is_none() && !android_non_native).then_some(Mapping::Image)
        });
        stage("map_file");
        let (mut layout, firmware, companion_pdb) = match mapping {
            Some(mapping) => {
                let layout = mapping.layout(&bytes, selection.slice)?;
                let report = cached
                    .and_then(|document| document.firmware.as_ref())
                    .map(|firmware| Arc::clone(&firmware.report))
                    .unwrap_or_else(|| {
                        stage("scan_firmware");
                        let length = if bytes.len() > LARGE_FILE_BYTES {
                            16 * 1024 * 1024
                        } else {
                            bytes.len()
                        };
                        let mut report = Report::scan(&bytes[..length]);
                        report.limited |= length < bytes.len();
                        Arc::new(report)
                    });
                (layout, Some(FirmwareDocument { report, mapping }), None)
            }
            None if non_native => {
                let format = artifact
                    .as_ref()
                    .map(|a| a.format)
                    .unwrap_or("Android Bytecode");
                (binary::Layout::file_bytes(format, bytes.len()), None, None)
            }
            None => {
                let mut layout = binary::parse(&bytes, selection.slice, selection.raw)?;
                let found_pdb = if layout.format == "PE"
                    && let Some(bin_path) = path.as_deref()
                {
                    zeus_formats::debuginfo::find_companion_pdb(bin_path, &layout)
                } else {
                    None
                };
                if let Some(pdb_path) = found_pdb.as_deref() {
                    let _ =
                        zeus_formats::debuginfo::apply_pdb_file_symbols_only(&mut layout, pdb_path);
                }
                (layout, None, found_pdb)
            }
        };
        if !extra_banks.is_empty() {
            for bank in extra_banks {
                if !layout
                    .banks
                    .iter()
                    .any(|b| b.id == bank.id && b.virtual_base == bank.virtual_base)
                {
                    layout.banks.push(bank.clone());
                } else if bank.active {
                    for existing in &mut layout.banks {
                        if existing.virtual_base == bank.virtual_base && existing.size == bank.size
                        {
                            existing.active = existing.id == bank.id;
                        }
                    }
                }
            }
        }
        stage("fingerprint_file");
        let hash = bytes
            .sha256()
            .map_err(|error| format!("Could not hash the input. {error}"))?;
        let mut warning = None;
        let store = if let Reuse::Project(project) = reuse {
            stage("read_project_index");
            match index::identity(&hash, &layout, mapping, path.as_deref())
                .and_then(|identity| ProjectIndex::open(project, &identity))
            {
                Ok(store) => store,
                Err(error) => {
                    warning = Some(error);
                    None
                }
            }
        } else {
            None
        };
        let mut analysis = if let Some(store) = store {
            let mut analysis =
                Analysis::with_source(bytes.clone(), layout.clone(), hash.clone(), true, stage);
            match analysis.attach_project_index(store) {
                Ok(()) => analysis,
                Err(error) => {
                    warning = Some(error);
                    Analysis::with_source(bytes, layout, hash, false, stage)
                }
            }
        } else {
            Analysis::with_source(bytes, layout, hash, false, stage)
        };
        analysis.warnings.extend(warning);
        if let Some(pdb_path) = companion_pdb {
            analysis = analysis.with_lazy_pdb(pdb_path);
        }
        Ok(Self {
            title,
            path,
            sample,
            analysis: analysis.into(),
            firmware,
            artifact,
        })
    }

    pub fn selection(&self) -> Selection {
        Selection {
            slice: Some(self.analysis.layout.slice_index),
            raw: self.analysis.layout.raw.filter(|_| self.firmware.is_none()),
            firmware: self.firmware.as_ref().map(|firmware| firmware.mapping),
        }
    }

    pub fn rebuild(
        &self,
        selection: Selection,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::build(
            self.title.clone(),
            self.path.clone(),
            self.sample,
            self.analysis.bytes.clone(),
            selection,
            Reuse::Mapping(self),
            stage,
        )
    }

    pub fn remap(
        &self,
        mapping: Mapping,
        slice: Option<usize>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        self.rebuild(
            Selection {
                slice,
                firmware: Some(mapping),
                raw: None,
            },
            stage,
        )
    }

    pub fn image_only(&self) -> bool {
        self.analysis.layout.bits == 0
    }

    pub fn start_address(&self) -> u64 {
        if self.firmware.is_none()
            && self.path.is_none()
            && let Some(address) = self.analysis.by_name("_summarize_readings")
        {
            return address;
        }
        self.analysis.default_address()
    }

    pub fn from_analysis(
        title: String,
        path: Option<PathBuf>,
        analysis: impl Into<SharedAnalysis>,
    ) -> Self {
        Self {
            title,
            path,
            sample: None,
            analysis: analysis.into(),
            firmware: None,
            artifact: None,
        }
    }

    pub fn project(&self, address: u64, annotations: BTreeMap<u64, Annotation>) -> Project {
        let selection = self.selection();
        Project {
            version: 1,
            binary: self.path.clone(),
            sample: self.sample,
            sha256: self.analysis.hash.clone(),
            slice: selection.slice.unwrap_or_default(),
            raw: selection.raw,
            firmware: selection.firmware,
            banks: self.analysis.layout.banks.clone(),
            address,
            annotations,
            type_library: None,
            patches: zeus_core::patch::PatchLayer::new(),
        }
    }
}
