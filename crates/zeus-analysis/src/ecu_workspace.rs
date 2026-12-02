#![forbid(unsafe_code)]

mod ipc;
mod ipc_trace;
pub(crate) mod ipc_values;

use crate::{
    Document,
    analysis::Analysis,
    workspace::{MountedImage, Workspace, layout_span},
};
pub use ipc::{IpcGraph, SharedRegion, SharedRegionKind};
pub use ipc_trace::IpcTraceReport;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use zeus_core::{
    arch::{Layout, ModeSpan, Section, Symbol},
    db::ZeusDb,
    mapping::MemoryBank,
    memory::{AddressSpace, Backing, Permissions, Segment},
    project::{Project, is_zeusdb},
    workspace::{CrossImageXref, CrossXrefKind, ImageOrigin, MountedImageMeta},
};
use zeus_formats::ecu_flash::{
    ASSEMBLED_FLASH_FORMAT, FlashCore, FlashDiagnostic, FlashDiagnosticKind, FlashSource,
    assemble_flash_core,
};

const ECU_PROJECT_KEY: &str = "ecu_soc_v1";
const ECU_LAYOUT_PREFIX: &str = "ecu_layout_v1/";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssemblyManifest {
    cores: Vec<FlashCore>,
    #[serde(default)]
    shared_regions: Vec<ipc::RegionSpec>,
    ipc_trace: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SocMetadata {
    pub diagnostics: Vec<FlashDiagnostic>,
    pub ipc: IpcGraph,
    #[serde(default)]
    pub sources: Vec<FlashSource>,
    #[serde(default)]
    pub trace: Option<IpcTraceReport>,
}

#[derive(Serialize)]
pub struct FlashAssemblyReport {
    pub project: Option<PathBuf>,
    pub diagnostics: Vec<FlashDiagnostic>,
    pub cores: Vec<MountedImageMeta>,
    pub source_count: usize,
}

#[derive(Serialize, Deserialize)]
struct StoredSection {
    group: String,
    name: String,
    address: u64,
    size: u64,
    offset: usize,
    file_size: usize,
    executable: bool,
    writable: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredLayout {
    image_base: Option<u64>,
    entry: Option<u64>,
    function_starts: Vec<u64>,
    symbols: Vec<Symbol>,
    sections: Vec<StoredSection>,
    mode_spans: Vec<ModeSpan>,
    banks: Vec<MemoryBank>,
}

impl StoredLayout {
    fn from_layout(layout: &Layout) -> Result<Self, String> {
        let sections = layout
            .sections
            .iter()
            .map(|sec| {
                if sec.data.is_some() {
                    return Err("ECU layout has an unpacked section.".to_owned());
                }
                Ok(StoredSection {
                    group: sec.group.clone(),
                    name: sec.name.clone(),
                    address: sec.address,
                    size: sec.size,
                    offset: sec.offset,
                    file_size: sec.file_size,
                    executable: sec.executable,
                    writable: sec.writable,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            image_base: layout.image_base,
            entry: layout.entry,
            function_starts: layout.function_starts.clone(),
            symbols: layout.symbols.clone(),
            sections,
            mode_spans: layout.mode_spans.clone(),
            banks: layout.banks.clone(),
        })
    }

    fn into_layout(self, meta: &MountedImageMeta, file_len: usize) -> Result<Layout, String> {
        let valid_extent = |address: u64, size: u64, offset: usize, file_size: usize| {
            size > 0
                && address.checked_add(size).is_some()
                && file_size as u64 <= size
                && offset
                    .checked_add(file_size)
                    .is_some_and(|end| end <= file_len)
        };
        if self
            .sections
            .iter()
            .any(|sec| !valid_extent(sec.address, sec.size, sec.offset, sec.file_size))
            || self
                .banks
                .iter()
                .any(|b| !valid_extent(b.virtual_base, b.size, b.file_offset, b.file_size))
        {
            return Err(format!("Corrupt stored flash extents for {}.", meta.name));
        }
        let mut layout = Layout::new(
            ASSEMBLED_FLASH_FORMAT,
            meta.architecture,
            meta.endian,
            meta.bits,
        );
        layout.image_base = self.image_base;
        layout.entry = self.entry;
        layout.function_starts = self.function_starts;
        layout.symbols = self.symbols;
        layout.sections = self
            .sections
            .into_iter()
            .map(|sec| Section {
                group: sec.group,
                name: sec.name,
                address: sec.address,
                size: sec.size,
                offset: sec.offset,
                file_size: sec.file_size,
                executable: sec.executable,
                writable: sec.writable,
                data: None,
            })
            .collect();
        layout.mode_spans = self.mode_spans;
        layout.banks = self.banks;
        layout.slice = 0..file_len;
        Ok(layout)
    }
}

pub(crate) fn read_flash_analysis(
    db: &ZeusDb,
    meta: &MountedImageMeta,
    stage: &mut dyn FnMut(&'static str),
) -> Result<Analysis, String> {
    stage("read_ecu_flash");
    let key = format!("{ECU_LAYOUT_PREFIX}{}", meta.id);
    let json = db
        .get_kv(&key)?
        .ok_or_else(|| format!("Missing ECU layout for {}.", meta.name))?;
    let stored: StoredLayout =
        serde_json::from_str(&json).map_err(|e| format!("Invalid ECU layout: {e}"))?;
    let bytes = db.read_ecu_flash(meta.id)?;
    let hash = bytes.sha256().map_err(|e| e.to_string())?;
    if hash != meta.sha256 {
        return Err(format!("Stored ECU flash hash mismatch for {}.", meta.name));
    }
    let layout = stored.into_layout(meta, bytes.len())?;
    Ok(Analysis::with_source_and_hash_skip_metadata(
        bytes, layout, hash, false, stage,
    ))
}

pub(crate) fn persist_ecu_state(db: &ZeusDb, workspace: &Workspace) -> Result<(), String> {
    if let Some(state) = &workspace.ecu {
        for image in workspace
            .images()
            .filter(|img| img.meta.origin == ImageOrigin::EcuFlash)
        {
            let id = image.meta.id;
            let layout = StoredLayout::from_layout(&image.analysis.layout)?;
            db.write_ecu_flash(id, &image.analysis.bytes)?;
            let json = serde_json::to_string(&layout).map_err(|e| e.to_string())?;
            db.set_kv(&format!("{ECU_LAYOUT_PREFIX}{id}"), Some(&json))?;
        }
        let json = serde_json::to_string(state).map_err(|e| e.to_string())?;
        db.set_kv(ECU_PROJECT_KEY, Some(&json))?;
    }
    Ok(())
}

pub(crate) fn read_ecu_state(db: &ZeusDb) -> Result<Option<SocMetadata>, String> {
    db.get_kv(ECU_PROJECT_KEY)?
        .map(|json| {
            serde_json::from_str(&json).map_err(|e| format!("Invalid ECU SoC metadata: {e}"))
        })
        .transpose()
}

/// Assemble a new, self-contained project from a manifest. Conflicting flash
/// extents are returned as diagnostics without creating the destination.
pub fn assemble_flash_project(
    manifest_path: &Path,
    project_path: &Path,
) -> Result<FlashAssemblyReport, String> {
    if !is_zeusdb(project_path) {
        return Err("The assembly destination must end in .zeusdb.".into());
    }
    if project_path.exists() {
        return Err(format!(
            "Project already exists: {}.",
            project_path.display()
        ));
    }
    let manifest_bytes = std::fs::read(manifest_path)
        .map_err(|e| format!("Could not read {}: {e}", manifest_path.display()))?;
    let manifest: AssemblyManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("Invalid ECU assembly manifest: {e}"))?;
    let manifest_dir = parent_dir(manifest_path);
    let mut names = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut images = Vec::new();
    let mut sources = Vec::new();
    for core in &manifest.cores {
        if core.name.trim().is_empty()
            || !names.insert(core.name.to_ascii_lowercase())
            || core.name.contains('!')
        {
            return Err(format!(
                "Invalid or duplicate ECU core name {:?}.",
                core.name
            ));
        }
        let flash = assemble_flash_core(core, manifest_dir)?;
        diagnostics.extend(flash.diagnostics);
        sources.extend(flash.sources);
        images.push((core.name.clone(), flash.bytes, flash.layout));
    }
    if diagnostics
        .iter()
        .any(|d| d.kind == FlashDiagnosticKind::Overlap)
    {
        return Ok(FlashAssemblyReport {
            project: None,
            diagnostics,
            cores: Vec::new(),
            source_count: sources.len(),
        });
    }
    let mut analyses = images
        .into_iter()
        .map(|(name, bytes, layout)| -> Result<_, String> {
            let hash = bytes.sha256().map_err(|e| e.to_string())?;
            Ok((
                name,
                Analysis::with_source_and_hash_skip_metadata(
                    bytes,
                    layout,
                    hash,
                    false,
                    &mut |_| {},
                ),
            ))
        });
    let (name, analysis) = analyses
        .next()
        .ok_or("The assembly needs at least one core.")??;
    let mut workspace = Workspace::from_analysis(name, None, ImageOrigin::EcuFlash, analysis);
    for item in analyses {
        let (name, analysis) = item?;
        let (base, _) = layout_span(&analysis.layout);
        workspace.mount_analysis(name, None, ImageOrigin::EcuFlash, base, 0, analysis)?;
    }
    let graph = ipc::build_graph(&workspace, &manifest.shared_regions)?;
    let trace = manifest
        .ipc_trace
        .as_ref()
        .map(|path| ipc_trace::correlate(&workspace, &graph, &manifest_dir.join(path)))
        .transpose()?;
    let source_count = sources.len();
    workspace.ecu = Some(SocMetadata {
        diagnostics: diagnostics.clone(),
        ipc: graph,
        sources,
        trace,
    });
    workspace.restore_ecu_ipc();
    let primary = workspace.primary();
    let doc = Document::from_analysis(primary.meta.name.clone(), None, primary.analysis.clone());
    workspace.save_ecu_project(
        project_path,
        &doc.project(doc.start_address(), BTreeMap::new()),
    )?;
    Ok(FlashAssemblyReport {
        project: Some(project_path.to_owned()),
        diagnostics,
        cores: workspace.images().map(|img| img.meta.clone()).collect(),
        source_count,
    })
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl Workspace {
    pub(crate) fn restore_ecu_ipc(&mut self) {
        let Some(state) = &self.ecu else { return };
        if state.ipc.analysis_revision != ipc::IPC_ANALYSIS_REVISION {
            let graph = ipc::analyze_regions(self, state.ipc.regions.clone());
            self.ecu.as_mut().expect("ECU metadata present").ipc = graph;
        }
        let graph = &self.ecu.as_ref().expect("ECU metadata present").ipc;
        let xrefs: Vec<_> = graph
            .edges
            .iter()
            .filter(|edge| {
                self.image(edge.writer.image_id).is_some()
                    && self.image(edge.reader.image_id).is_some()
            })
            .map(|edge| CrossImageXref {
                from_image: edge.writer.image_id,
                from_addr: edge.writer.function_address,
                to_image: edge.reader.image_id,
                to_addr: edge.reader.function_address,
                kind: CrossXrefKind::SocIpc,
                symbol: Some(edge.region.clone()),
            })
            .collect();
        for xref in xrefs {
            self.add_cross_xref(xref);
        }
    }

    pub fn save_ecu_project(&self, path: &Path, project: &Project) -> Result<(), String> {
        if !is_zeusdb(path) || self.ecu.is_none() || self.primary().meta.sha256 != project.sha256 {
            return Err("Save the assembled ECU workspace as a new .zeusdb with its original primary image.".into());
        }
        let staged = tempfile::NamedTempFile::new_in(parent_dir(path))
            .map_err(|e| format!("Could not stage the ECU project: {e}"))?;
        {
            let db = ZeusDb::create(staged.path())?;
            db.import_project(project)?;
            self.persist_to_zeusdb(&db)?;
        }
        staged
            .persist_noclobber(path)
            .map_err(|e| format!("Could not save the ECU project: {e}"))?;
        Ok(())
    }

    pub fn ecu_ipc_graph(&self) -> Option<&IpcGraph> {
        self.ecu.as_ref().map(|state| &state.ipc)
    }

    pub fn ecu_ipc_trace(&self) -> Option<&IpcTraceReport> {
        self.ecu.as_ref()?.trace.as_ref()
    }

    pub fn ecu_flash_sources(&self) -> &[FlashSource] {
        self.ecu
            .as_ref()
            .map_or(&[], |state| state.sources.as_slice())
    }

    pub fn ecu_flash_diagnostics(&self) -> Option<&[FlashDiagnostic]> {
        self.ecu.as_ref().map(|state| state.diagnostics.as_slice())
    }

    pub fn ecu_core(&self, core: Option<&str>) -> Result<&MountedImage, String> {
        let image = if let Some(name) = core {
            self.image_by_name(name)
                .ok_or_else(|| format!("Unknown ECU core '{name}'."))?
        } else {
            self.primary()
        };
        if image.meta.origin != ImageOrigin::EcuFlash {
            return Err("Open an assembled ECU .zeusdb project first.".into());
        }
        Ok(image)
    }

    pub fn ecu_address_space(&self, image_id: u32) -> Result<AddressSpace, String> {
        let image = self
            .image(image_id)
            .filter(|image| image.meta.origin == ImageOrigin::EcuFlash)
            .ok_or("Unknown ECU image.")?;
        let mut space =
            AddressSpace::from_source(image.analysis.bytes.clone(), &image.analysis.layout);
        if let Some(graph) = self.ecu_ipc_graph() {
            for region in graph.regions.iter().filter(|region| {
                !region.inferred && !matches!(region.kind, SharedRegionKind::Mailbox)
            }) {
                let Some(&base) = region.views.get(&image_id) else {
                    continue;
                };
                let end = base + region.size;
                if space
                    .segments()
                    .iter()
                    .any(|s| s.base < end && base < s.end())
                {
                    continue;
                }
                let candidates = region
                    .views
                    .iter()
                    .filter(|&(&id, _)| id != image_id)
                    .filter_map(|(&id, &src)| {
                        let peer = self.image(id)?;
                        let section = peer.analysis.layout.section(src)?;
                        (!section.executable
                            && section.contains_file_address(src + region.size - 1))
                        .then_some((peer, section, src))
                    });
                // A single full captured view supplies bytes for an otherwise
                // unmapped peer. Multiple snapshots may represent different times.
                let mut candidates = candidates.take(2);
                if let Some((peer, sec, src)) = candidates.next()
                    && candidates.next().is_none()
                {
                    space.add_overlay(Segment {
                        image_id: peer.meta.id,
                        name: region.name.clone(),
                        group: "SoC shared memory".into(),
                        base,
                        size: region.size,
                        permissions: if sec.writable {
                            Permissions::RW
                        } else {
                            Permissions::RO
                        },
                        backing: Backing::External {
                            source: peer.analysis.bytes.clone(),
                            file_offset: peer.analysis.layout.slice.start
                                + sec.offset
                                + (src - sec.address) as usize,
                            file_size: region.size as usize,
                        },
                    });
                }
            }
        }
        Ok(space)
    }
}
