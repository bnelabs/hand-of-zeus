//! Win64 guest images and local dependency discovery.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeus_analysis::analysis::Analysis;
use zeus_core::{
    MAX_FILE_BYTES,
    arch::{Layout, PeExportTarget},
    sha256_hex,
};
use zeus_formats::binary::{parse, pe64_mapped_range, rebase_pe64};

pub const MAX_WINDOWS_MODULES: usize = 32;
const RELOCATION_BASE: u64 = 0x2_0000_0000;
const LOAD_ALIGNMENT: u64 = 0x1_0000;

pub struct WindowsModule {
    name: String,
    sha256: String,
    preferred_base: u64,
    mapped: Range<u64>,
    analysis: Analysis,
    pub(super) initialize: bool,
}

impl WindowsModule {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn preferred_base(&self) -> u64 {
        self.preferred_base
    }

    pub fn mapped_range(&self) -> Range<u64> {
        self.mapped.clone()
    }

    pub fn analysis(&self) -> &Analysis {
        &self.analysis
    }
}

struct Input {
    name: String,
    bytes: Arc<[u8]>,
    layout: Layout,
    range: Range<u64>,
}

pub(super) fn forward_library(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    if std::path::Path::new(&name).extension().is_some() {
        name
    } else {
        format!("{name}.dll")
    }
}

fn dependency_names(layout: &Layout) -> impl Iterator<Item = String> + '_ {
    layout
        .libraries
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .chain(
            layout
                .pe_exports
                .iter()
                .filter_map(|export| match &export.target {
                    PeExportTarget::Forward { library, .. } => Some(forward_library(library)),
                    PeExportTarget::Address(_) => None,
                }),
        )
}

fn intersects(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

pub fn load_windows_modules(
    root: &Analysis,
    paths: &[PathBuf],
) -> Result<Vec<WindowsModule>, String> {
    load(root, paths, &[])
}

/// Discover dependencies in the selected image's directory and prepare guest attach.
pub fn load_windows_dependencies(
    root: &Analysis,
    image: &Path,
    paths: &[PathBuf],
) -> Result<Vec<WindowsModule>, String> {
    load_windows_dependencies_with_search(root, image, paths, &[])
}

/// Search the application directory first, then the caller's ordered directories.
pub fn load_windows_dependencies_with_search(
    root: &Analysis,
    image: &Path,
    paths: &[PathBuf],
    search_dirs: &[PathBuf],
) -> Result<Vec<WindowsModule>, String> {
    let parent = image
        .parent()
        .filter(|parent| parent.is_absolute())
        .ok_or("Win64 dependency discovery requires an absolute image path.")?;
    let directories: Vec<_> = std::iter::once(parent)
        .chain(search_dirs.iter().map(PathBuf::as_path))
        .collect();
    load(root, paths, &directories)
}

fn load(
    root: &Analysis,
    paths: &[PathBuf],
    directories: &[&Path],
) -> Result<Vec<WindowsModule>, String> {
    if paths.is_empty() && directories.is_empty() {
        return Ok(Vec::new());
    }
    let main = pe64_mapped_range(&root.layout).ok_or("Additional images require a Win64 PE.")?;
    if paths.len() > MAX_WINDOWS_MODULES {
        return Err(format!(
            "Select at most {MAX_WINDOWS_MODULES} Win64 companions."
        ));
    }

    let initialize = !directories.is_empty();
    let mut nearby = BTreeMap::<String, Option<PathBuf>>::new();
    for directory in directories {
        if !directory.is_absolute() {
            return Err(format!(
                "Win64 dependency directory must be absolute: {}.",
                directory.display()
            ));
        }
        let entries = std::fs::read_dir(directory).map_err(|error| {
            format!(
                "Could not read Win64 dependency directory {}: {error}.",
                directory.display()
            )
        })?;
        let mut candidates = BTreeMap::<String, Option<PathBuf>>::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| format!("Could not list a Win64 dependency: {error}."))?;
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".dll") && entry.file_type().is_ok_and(|kind| kind.is_file()) {
                candidates
                    .entry(name)
                    .and_modify(|path| *path = None)
                    .or_insert(Some(entry.path()));
            }
        }
        for (name, path) in candidates {
            nearby.entry(name).or_insert(path);
        }
    }
    let mut inputs = BTreeMap::<String, Input>::new();
    let mut pending = VecDeque::new();
    let mut requested = BTreeSet::new();
    let mut total_bytes = root.bytes.len();
    for path in paths {
        if !path.is_absolute() {
            return Err(format!(
                "Win64 module path must be absolute: {}.",
                path.display()
            ));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("Win64 module path is missing a UTF-8 file name.")?;
        let key = name.to_ascii_lowercase();
        if !requested.insert(key) {
            return Err(format!("Duplicate Win64 module name: {name}."));
        }
        pending.push_back((path.clone(), false));
    }
    let enqueue = |layout: &Layout, requested: &mut BTreeSet<String>, pending: &mut VecDeque<_>| {
        for key in dependency_names(layout) {
            if requested.insert(key.clone())
                && let Some(path) = nearby.get(&key)
            {
                let path = path
                    .as_ref()
                    .ok_or_else(|| format!("Ambiguous Win64 DLL name: {key}."))?;
                pending.push_back((path.clone(), true));
            }
        }
        Ok::<_, String>(())
    };
    enqueue(&root.layout, &mut requested, &mut pending)?;
    while let Some((path, discovered)) = pending.pop_front() {
        if inputs.len() >= MAX_WINDOWS_MODULES {
            return Err(format!(
                "Win64 dependencies exceed {MAX_WINDOWS_MODULES} companion images."
            ));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("Win64 module path is missing a UTF-8 file name.")?
            .to_owned();
        let bytes = Analysis::read(&path).map_err(|error| format!("{name}: {error}"))?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_FILE_BYTES {
            return Err("Win64 module set exceeds the 256 MiB input limit.".into());
        }
        let layout = parse(&bytes, None, None).map_err(|error| format!("{name}: {error}"))?;
        let range = pe64_mapped_range(&layout)
            .ok_or_else(|| format!("{name} has no valid Win64 image reservation."))?;
        if discovered && !layout.pe_is_dll {
            return Err(format!(
                "{name} was imported as a DLL but lacks the PE DLL characteristic."
            ));
        }
        enqueue(&layout, &mut requested, &mut pending)?;
        inputs.insert(
            name.to_ascii_lowercase(),
            Input {
                name,
                bytes,
                layout,
                range,
            },
        );
    }

    // Keep available preferred bases before allocating address space to colliding images.
    let mut occupied = vec![main];
    let mut pending = Vec::new();
    let mut modules = Vec::new();
    let mut inputs: Vec<_> = inputs.into_values().collect();
    inputs.sort_by_key(|input| input.layout.pe_base_relocations.is_some());
    for input in inputs {
        let Input {
            name,
            bytes,
            layout,
            range,
        } = input;
        if occupied.iter().any(|other| intersects(other, &range)) {
            pending.push(Input {
                name,
                bytes,
                layout,
                range,
            });
        } else {
            let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});
            occupied.push(range.clone());
            modules.push(WindowsModule {
                name,
                sha256: analysis.hash.clone(),
                preferred_base: range.start,
                mapped: range,
                analysis,
                initialize,
            });
        }
    }

    let mut base = RELOCATION_BASE;
    for Input {
        name,
        bytes,
        layout,
        range: preferred,
    } in pending
    {
        let size = preferred.end - preferred.start;
        let mapped = loop {
            let end = base
                .checked_add(size)
                .ok_or("Win64 module address overflow.")?;
            let candidate = base..end;
            let Some(overlap) = occupied.iter().find(|other| intersects(other, &candidate)) else {
                break candidate;
            };
            base = overlap.end.next_multiple_of(LOAD_ALIGNMENT);
        };
        let sha256 = sha256_hex(&bytes);
        let relocated = rebase_pe64(&bytes, &layout, base)
            .map_err(|error| format!("Could not relocate {name}: {error}"))?;
        let analysis = Analysis::analyze(relocated.into(), None, None)
            .map_err(|error| format!("{name}: {error}"))?;
        occupied.push(mapped.clone());
        modules.push(WindowsModule {
            name,
            sha256,
            preferred_base: preferred.start,
            mapped,
            analysis,
            initialize,
        });
    }
    Ok(modules)
}

pub(super) fn initialization_order(modules: &[WindowsModule]) -> Vec<&WindowsModule> {
    let by_name: BTreeMap<_, _> = modules
        .iter()
        .filter(|module| module.initialize)
        .map(|module| (module.name.to_ascii_lowercase(), module))
        .collect();
    fn visit<'a>(
        module: &'a WindowsModule,
        by_name: &BTreeMap<String, &'a WindowsModule>,
        visited: &mut BTreeSet<u64>,
        order: &mut Vec<&'a WindowsModule>,
    ) {
        if visited.insert(module.mapped.start) {
            for name in dependency_names(&module.analysis.layout) {
                if let Some(child) = by_name.get(&name) {
                    visit(child, by_name, visited, order);
                }
            }
            order.push(module);
        }
    }
    let mut order = Vec::new();
    let mut visited = BTreeSet::new();
    for module in by_name.values() {
        visit(module, &by_name, &mut visited, &mut order);
    }
    order
}
