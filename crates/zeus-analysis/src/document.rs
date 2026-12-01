use crate::{analysis::Analysis, demand::LARGE_FILE_BYTES, index};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeus_core::{
    ByteSource,
    arch::RawOptions,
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
    pub analysis: Analysis,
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
        let (mut layout, firmware) = match mapping {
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
                (layout, Some(FirmwareDocument { report, mapping }))
            }
            None if non_native => {
                let format = artifact
                    .as_ref()
                    .map(|a| a.format)
                    .unwrap_or("Android Bytecode");
                (binary::Layout::file_bytes(format, bytes.len()), None)
            }
            None => {
                let mut layout = binary::parse(&bytes, selection.slice, selection.raw)?;
                if layout.format == "PE"
                    && let Some(bin_path) = path.as_deref()
                {
                    let pdb_path = bin_path.with_extension("pdb");
                    let _ = zeus_formats::debuginfo::apply_pdb_file(&mut layout, &pdb_path, false);
                }
                (layout, None)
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
        Ok(Self {
            title,
            path,
            sample,
            analysis,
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

    pub fn from_analysis(title: String, path: Option<PathBuf>, analysis: Analysis) -> Self {
        Self {
            title,
            path,
            sample: None,
            analysis,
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
        }
    }
}
