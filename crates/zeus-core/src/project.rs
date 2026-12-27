use crate::{
    arch::RawOptions,
    mapping::{Mapping, MemoryBank},
    patch::PatchLayer,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const MAX_PROJECT_BYTES: usize = 16 * 1024 * 1024;
pub const TYPE_LIBRARY_KEY: &str = "type_library";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Annotation {
    pub label: String,
    pub note: String,
    pub bookmarked: bool,
}

impl Annotation {
    pub fn is_empty(&self) -> bool {
        self.label.is_empty() && self.note.is_empty() && !self.bookmarked
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub version: u32,
    pub binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<Sample>,
    pub sha256: String,
    pub slice: usize,
    pub raw: Option<RawOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<Mapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banks: Vec<MemoryBank>,
    pub address: u64,
    pub annotations: BTreeMap<u64, Annotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_library: Option<String>,
    #[serde(default, skip_serializing_if = "PatchLayer::is_empty")]
    pub patches: PatchLayer,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Sample {
    Executable,
    Firmware,
}

pub fn is_json_project(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".zeus.json"))
}

pub fn is_zeusdb(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".zeusdb"))
}

pub fn is_project(path: &Path) -> bool {
    is_json_project(path) || is_zeusdb(path)
}

impl Project {
    pub fn load(path: &Path) -> Result<Self, String> {
        if is_zeusdb(path) {
            return crate::db::ZeusDb::open(path)?.export_project(Some(path));
        }
        let metadata =
            fs::metadata(path).map_err(|error| format!("Could not open the project. {error}"))?;
        if !metadata.is_file() || metadata.len() > MAX_PROJECT_BYTES as u64 {
            return Err("Select a project file under 16 MiB.".into());
        }
        let data =
            fs::read(path).map_err(|error| format!("Could not read the project. {error}"))?;
        let mut project: Self = serde_json::from_slice(&data)
            .map_err(|error| format!("Invalid project file. {error}"))?;
        if !(1..=2).contains(&project.version) {
            return Err(format!(
                "Project version {} is unsupported.",
                project.version
            ));
        }
        if let Some(binary) = &mut project.binary
            && binary.is_relative()
        {
            *binary = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&binary);
        }
        Ok(project)
    }
}

pub fn save(path: &Path, project: &Project) -> Result<(), String> {
    if is_zeusdb(path) {
        let db = crate::db::ZeusDb::open_or_create(path)?;
        return db.import_project(project);
    }
    save_project(path, project, true)
}

pub fn save_new(path: &Path, project: &Project) -> Result<(), String> {
    if is_zeusdb(path) {
        if path.exists() {
            return Err("Database file already exists.".into());
        }
        let db = crate::db::ZeusDb::create(path)?;
        return db.import_project(project);
    }
    save_project(path, project, false)
}

fn save_project(path: &Path, project: &Project, replace: bool) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(project).map_err(|error| error.to_string())?;
    if data.len() > MAX_PROJECT_BYTES {
        return Err("The project exceeds the 16 MiB project limit.".into());
    }
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .map_err(|error| format!("Could not create the project. {error}"))?;
    file.write_all(&data)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|error| format!("Could not write the project. {error}"))?;
    if replace {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .map_err(|error| format!("Could not save the project. {error}"))?;
    Ok(())
}
