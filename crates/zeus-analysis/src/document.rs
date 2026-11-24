use crate::analysis::Analysis;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeus_core::{
    arch::RawOptions,
    project::{Annotation, Project, Sample},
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
        stage("read_project");
        let project = Project::load(path)?;
        let selection = Selection {
            slice: Some(project.slice),
            raw: project.raw,
            firmware: project.firmware,
        };
        let document = match &project.binary {
            Some(binary) => Self::read(binary, selection, false, stage)?,
            None => Self::from_sample(
                project
                    .sample
                    .unwrap_or_else(|| Self::default_sample(selection)),
                selection,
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
        mut selection: Selection,
        recover_invalid_header: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        stage("read_file");
        let path = std::fs::canonicalize(path)
            .map_err(|error| format!("Could not find {}. {error}", path.display()))?;
        let bytes = Analysis::read(&path)?;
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
                Arc::clone(&bytes),
                selection,
                None,
                stage,
            ) {
                Ok(document) => return Ok(document),
                Err(error) => error,
            };
            selection.firmware = Some(Mapping::Image);
            let mut document = Self::build(title, Some(path), None, bytes, selection, None, stage)?;
            document.analysis.warnings.insert(
                0,
                format!("The native mapping failed. The file was scanned as an image. {error}"),
            );
            return Ok(document);
        }
        Self::build(title, Some(path), None, bytes, selection, None, stage)
    }

    pub fn builtin(
        selection: Selection,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
        Self::from_sample(Self::default_sample(selection), selection, stage)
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
            bytes,
            selection,
            None,
            stage,
        )
    }

    fn build(
        title: String,
        path: Option<PathBuf>,
        sample: Option<Sample>,
        bytes: Arc<[u8]>,
        selection: Selection,
        cached: Option<&Self>,
        stage: &mut dyn FnMut(&'static str),
    ) -> Result<Self, String> {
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
                        Arc::new(Report::scan(&bytes))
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
                    if let Ok(pdb_bytes) = std::fs::read(&pdb_path) {
                        let _ =
                            zeus_formats::debuginfo::apply_pdb_to_layout(&mut layout, &pdb_bytes);
                    }
                }
                (layout, None)
            }
        };
        Ok(Self {
            title,
            path,
            sample,
            analysis: Analysis::with_layout(bytes, layout, stage),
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
            Arc::clone(&self.analysis.bytes),
            selection,
            Some(self),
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
