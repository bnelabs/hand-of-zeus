//! External runtime pack auto-discovery and lazy loading for `.ztil` (type libraries)
//! and `.zsigpack` / `.warp` (function signature packs).
//!
//! Zero bytes of pack data are embedded in the binary; all packs live on disk under
//! `--packs DIR`, `ZEUS_PACKS_DIR`, or `$XDG_DATA_HOME/zeus/packs` (`~/.local/share/zeus/packs`).

use std::path::{Path, PathBuf};
use zeus_analysis::{analysis::Analysis, warp};
use zeus_core::arch::Layout;
use zeus_types::{
    TypeLibrary,
    pack::{self, PackTarget},
};

const MAX_PACK_FILES: usize = 256;

#[derive(Debug, Default, Clone)]
pub struct DiscoveredPacks {
    pub dir: PathBuf,
    pub ztil_paths: Vec<PathBuf>,
    pub zsigpack_paths: Vec<PathBuf>,
}

/// Resolve the active packs directory in priority order:
/// 1. Explicit `--packs DIR` / MCP `packs_dir`
/// 2. `ZEUS_PACKS_DIR` environment variable
/// 3. `$XDG_DATA_HOME/zeus/packs` or `$HOME/.local/share/zeus/packs`
pub fn resolve_packs_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return dir.is_dir().then(|| dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os("ZEUS_PACKS_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_dir);
        return p.is_dir().then_some(p);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg).join("zeus").join("packs");
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("zeus")
            .join("packs");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn collect_pack_candidates(dir: &Path, out: &mut Vec<PathBuf>, depth: u8) {
    if depth > 1 || out.len() >= MAX_PACK_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if out.len() >= MAX_PACK_FILES {
            break;
        }
        if path.is_dir() {
            if depth == 0 {
                collect_pack_candidates(&path, out, depth + 1);
            }
            continue;
        }
        if path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
            e.eq_ignore_ascii_case("ztil")
                || e.eq_ignore_ascii_case("zsigpack")
                || e.eq_ignore_ascii_case("warp")
        }) {
            out.push(path);
        }
    }
}

/// Discover all `.ztil` (and optionally `.zsigpack`/`.warp`) packs in `dir` whose header
/// metadata matches `layout`. Non-matching packs are filtered via header-only peeks without
/// decompressing payloads.
pub fn discover_matching_packs(dir: &Path, layout: &Layout) -> DiscoveredPacks {
    discover_matching_packs_filtered(dir, layout, true)
}

/// Like [`discover_matching_packs`], but lets cold default decompile skip `.zsigpack`/`.warp`
/// `redb` database header opens when no explicit `--packs DIR` was provided.
pub fn discover_matching_packs_filtered(
    dir: &Path,
    layout: &Layout,
    include_sigpacks: bool,
) -> DiscoveredPacks {
    let mut candidates = Vec::new();
    collect_pack_candidates(dir, &mut candidates, 0);
    let image_target = PackTarget::from_layout(layout);
    let mut discovered = DiscoveredPacks {
        dir: dir.to_path_buf(),
        ..Default::default()
    };
    for path in candidates {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("ztil") {
            if pack::peek_target(&path).is_some_and(|t| t.matches(&image_target)) {
                discovered.ztil_paths.push(path);
            }
        } else if include_sigpacks
            && (ext.eq_ignore_ascii_case("zsigpack") || ext.eq_ignore_ascii_case("warp"))
            && warp::peek_warp_pack_target(&path)
                .is_some_and(|arch| warp::arch_matches_warp_target(layout, &arch))
        {
            discovered.zsigpack_paths.push(path);
        }
    }
    discovered
}

/// List all pack files present in `dir` with their header metadata.
pub fn list_packs(dir: &Path) -> Vec<serde_json::Value> {
    let mut candidates = Vec::new();
    collect_pack_candidates(dir, &mut candidates, 0);
    let mut items = Vec::new();
    for path in candidates {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("ztil") {
            if let Some(m) = pack::peek_ztil_manifest(&path) {
                let bytes = std::fs::metadata(&path).map(|md| md.len()).unwrap_or(0);
                items.push(serde_json::json!({
                    "kind": "ztil",
                    "name": m.name,
                    "path": path,
                    "bytes": bytes,
                    "schema_version": m.schema_version,
                    "target": m.target,
                    "type_count": m.type_count,
                    "prototype_count": m.prototype_count,
                    "fingerprint_count": m.fingerprint_count,
                }));
            }
        } else if (ext.eq_ignore_ascii_case("zsigpack") || ext.eq_ignore_ascii_case("warp"))
            && let Some(arch) = warp::peek_warp_pack_target(&path)
        {
            let bytes = std::fs::metadata(&path).map(|md| md.len()).unwrap_or(0);
            items.push(serde_json::json!({
                "kind": if ext.eq_ignore_ascii_case("warp") { "warp" } else { "zsigpack" },
                "path": path,
                "bytes": bytes,
                "architecture": arch,
            }));
        }
    }
    items
}

/// Load all matching `.ztil` type library packs from `discovered` into `types`.
/// Returns `(packs_loaded, items_added)`.
pub fn load_til_packs(
    discovered: &DiscoveredPacks,
    layout: &Layout,
    types: &mut TypeLibrary,
) -> (usize, usize) {
    let target = PackTarget::from_layout(layout);
    let mut packs_loaded = 0usize;
    let mut items_added = 0usize;
    for path in &discovered.ztil_paths {
        if let Ok((_, incoming)) = pack::open_with_revision(path, &target) {
            items_added += pack::merge_permissive(types, incoming);
            packs_loaded += 1;
        }
    }
    (packs_loaded, items_added)
}

/// Match and apply all matching `.zsigpack` signature packs onto `analysis` and `types`.
/// Returns `(packs_applied, symbols_renamed, protos_imported)`.
pub fn apply_sig_packs(
    discovered: &DiscoveredPacks,
    analysis: &mut Analysis,
    types: &mut TypeLibrary,
    min_confidence: f64,
) -> (usize, usize, usize) {
    let mut packs_applied = 0usize;
    let mut renamed = 0usize;
    let mut protos = 0usize;
    for path in &discovered.zsigpack_paths {
        if let Ok(report) = warp::match_warp_pack(analysis, path, min_confidence) {
            let applied = warp::apply_warp_matches(analysis, types, &report, min_confidence);
            renamed += applied.renamed_count;
            protos += applied.prototypes_imported;
            packs_applied += 1;
        }
    }
    (packs_applied, renamed, protos)
}

/// Check whether an analysis has unnamed functions that could benefit from signature matching.
pub fn has_unnamed_functions(analysis: &Analysis) -> bool {
    analysis.functions.iter().any(|f| {
        f.name.starts_with("sub_")
            || f.name.starts_with("fn_")
            || f.name.starts_with("func_")
            || f.name.starts_with("FUN_")
    })
}

/// Parse a CLI `--arch` string into a `zeus_core::arch::Architecture`.
pub fn parse_pack_arch(name: &str) -> Result<zeus_core::arch::Architecture, String> {
    use zeus_core::arch::Architecture as A;
    match name.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "x86-64" | "amd64" | "x64" => Ok(A::X86_64),
        "x86" | "i386" | "i686" | "ia32" => Ok(A::X86),
        "arm64" | "aarch64" => Ok(A::Arm64),
        "arm" | "armv7" | "armv7l" | "arm32" => Ok(A::Arm),
        "thumb" => Ok(A::Thumb),
        "mips" | "mips32" | "mipsel" => Ok(A::Mips32),
        "mips64" | "mips64el" => Ok(A::Mips64),
        "riscv32" | "rv32" => Ok(A::RiscV32),
        "riscv64" | "rv64" => Ok(A::RiscV64),
        "xtensa" | "esp32" => Ok(A::Xtensa),
        other => Err(format!("Unknown pack architecture '{other}'.")),
    }
}

/// Parse a CLI `--convention` string into a `CallingConvention`.
pub fn parse_pack_convention(name: &str) -> Result<zeus_types::CallingConvention, String> {
    use zeus_types::CallingConvention as C;
    match name.trim().to_ascii_lowercase().as_str() {
        "sysv" | "sysvamd64" | "sysv_amd64" => Ok(C::SysVAmd64),
        "win64" | "ms64" => Ok(C::Win64),
        "aapcs64" => Ok(C::Aapcs64),
        "aapcs32" | "aapcs" => Ok(C::Aapcs32),
        "cdecl" => Ok(C::Cdecl),
        "stdcall" => Ok(C::Stdcall),
        "fastcall" => Ok(C::Fastcall),
        "riscv" | "riscvlp64" => Ok(C::RiscVLp64),
        "mipso32" | "o32" => Ok(C::MipsO32),
        "mipsn64" | "n64" => Ok(C::MipsN64),
        "any" | "unknown" | "*" => Ok(C::Unknown),
        other => Err(format!("Unknown calling convention '{other}'.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian};

    #[test]
    fn discovers_only_matching_ztil_packs() {
        let dir = tempfile::tempdir().unwrap();
        let mut lib = TypeLibrary::default();
        lib.load_c_header("int ping(void);").unwrap();
        let x64_tgt = PackTarget::from_layout(&Layout::new(
            "ELF",
            Architecture::X86_64,
            Endian::Little,
            64,
        ));
        let arm_tgt =
            PackTarget::from_layout(&Layout::new("ELF", Architecture::Arm64, Endian::Little, 64));
        pack::save_ztil(&dir.path().join("x64.ztil"), "x64", x64_tgt, &lib, true).unwrap();
        pack::save_ztil(&dir.path().join("arm.ztil"), "arm", arm_tgt, &lib, true).unwrap();

        let elf_x64 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        let found = discover_matching_packs(dir.path(), &elf_x64);
        assert_eq!(found.ztil_paths.len(), 1);
        assert!(found.ztil_paths[0].ends_with("x64.ztil"));
        let mut dst = TypeLibrary::default();
        let (loaded, added) = load_til_packs(&found, &elf_x64, &mut dst);
        assert_eq!(loaded, 1);
        assert_eq!(added, 1);
        assert!(dst.functions.contains_key("ping"));
    }
}
