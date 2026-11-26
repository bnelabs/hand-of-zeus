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
        let document = match &project.binary {
            Some(binary) => Self::read_with(binary, selection, false, reuse, stage)?,
            None => Self::from_sample(
                project
                    .sample
                    .unwrap_or_else(|| Self::default_sample(selection)),
                selection,
                reuse,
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
        mut selection: Selection,
        recover_invalid_header: bool,
        reuse: Reuse<'_>,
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
            let error = match Self::build(
                title.clone(),
                Some(path.clone()),
                None,
                bytes.clone(),
                selection,
                Reuse::None,
                stage,
            ) {
                Ok(document) => return Ok(document),
                Err(error) => error,
            };
            selection.firmware = Some(Mapping::Image);
            let mut document = Self::build(
                title,
                Some(path),
                None,
                bytes,
                selection,
                Reuse::None,
                stage,
            )?;
            document.analysis.warnings.insert(
                0,
                format!("The native mapping failed. The file was scanned as an image. {error}"),
            );
            return Ok(document);
        }
        Self::build(title, Some(path), None, bytes, selection, reuse, stage)
    }

    pub fn builtin(
        selection: Selection,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::from_sample(
            Self::default_sample(selection),
            selection,
            Reuse::None,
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

    fn from_sample(
        sample: Sample,
        selection: Selection,
        reuse: Reuse<'_>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        stage("load_sample");
        let (title, bytes) = match sample {
            Sample::Firmware => ("sensor-controller.img", firmware::sample(DEMO)?),
            Sample::Executable => ("signal-survey", Arc::from(DEMO)),
        };
        Self::build(
            title.into(),
            None,
            Some(sample),
            bytes.into(),
            selection,
            reuse,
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
        let mapping = selection
            .firmware
            .or_else(|| (non_native && artifact.is_none()).then_some(Mapping::Image));
        stage("map_file");
        let (layout, firmware) = match mapping {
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
                let format = artifact.as_ref().expect("artifact was indexed").format;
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
            address,
            annotations,
        }
    }
}
