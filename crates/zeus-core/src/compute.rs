#![forbid(unsafe_code)]
//! Host CPU/RAM detection and adaptive concurrency & cache sizing for Hand of Zeus.

use std::path::Path;

const GIB: u64 = 1024 * 1024 * 1024;
const DEFAULT_RAM_BYTES: u64 = 16 * GIB;
const MAX_WORKERS: usize = 256;

/// Adaptive concurrency and memory-budget profile derived from the current host's
/// logical CPU count and physical RAM capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostComputeProfile {
    pub logical_cpus: usize,
    pub total_ram_bytes: u64,
    pub default_workers: usize,
    pub max_cached_decompilations: usize,
    pub max_cached_expressions: usize,
    pub max_cached_ssa_json_bytes: usize,
    pub http_worker_threads: usize,
}

impl HostComputeProfile {
    /// Detect the current host's compute resources and honor `ZEUS_WORKERS` if set.
    #[must_use]
    pub fn detect() -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let total_ram_bytes = detect_total_ram_bytes().unwrap_or(DEFAULT_RAM_BYTES);
        let env_override = std::env::var("ZEUS_WORKERS")
            .ok()
            .and_then(|raw| parse_worker_spec(&raw, logical_cpus).ok());
        Self::from_specs(logical_cpus, total_ram_bytes, env_override)
    }

    /// Construct a compute profile from explicit host specifications and an optional worker override.
    #[must_use]
    pub fn from_specs(
        logical_cpus: usize,
        total_ram_bytes: u64,
        workers_override: Option<usize>,
    ) -> Self {
        let cpus = logical_cpus.max(1);
        let ram = total_ram_bytes.max(1);
        let default_workers = workers_override
            .map(|n| n.clamp(1, MAX_WORKERS))
            .unwrap_or_else(|| cpus.saturating_sub(1).max(1));

        let (max_cached_decompilations, max_cached_expressions, max_cached_ssa_json_bytes) =
            if ram <= 8 * GIB {
                (8, 8_192, 256 * 1024)
            } else if ram <= 16 * GIB {
                (32, 8_192, 256 * 1024)
            } else if ram <= 32 * GIB {
                (128, 32_768, 1024 * 1024)
            } else {
                (256, 32_768, 1024 * 1024)
            };

        let http_worker_threads = default_workers.clamp(2, 32);

        Self {
            logical_cpus: cpus,
            total_ram_bytes: ram,
            default_workers,
            max_cached_decompilations,
            max_cached_expressions,
            max_cached_ssa_json_bytes,
            http_worker_threads,
        }
    }

    /// Resolve a CLI or environment `--workers <auto|N>` specification against this profile.
    pub fn resolve_workers(&self, spec: Option<&str>) -> Result<usize, String> {
        match spec {
            None => Ok(self.default_workers),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("auto") {
                    Ok(self.default_workers)
                } else {
                    parse_worker_spec(trimmed, self.logical_cpus)
                }
            }
        }
    }
}

fn parse_worker_spec(raw: &str, logical_cpus: usize) -> Result<usize, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(logical_cpus.max(1).saturating_sub(1).max(1));
    }
    let parsed = trimmed.parse::<usize>().map_err(|_| {
        format!("Invalid worker count '{trimmed}': expected 'auto' or 1..={MAX_WORKERS}.")
    })?;
    if !(1..=MAX_WORKERS).contains(&parsed) {
        return Err(format!(
            "Invalid worker count '{trimmed}': expected 'auto' or 1..={MAX_WORKERS}."
        ));
    }
    Ok(parsed)
}

#[cfg(target_os = "linux")]
fn detect_total_ram_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string(Path::new("/proc/meminfo")).ok()?;
    parse_proc_meminfo_bytes(&meminfo)
}

#[cfg(target_os = "macos")]
fn detect_total_ram_bytes() -> Option<u64> {
    let output = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().parse::<u64>().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_total_ram_bytes() -> Option<u64> {
    let _ = Path::new("");
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_meminfo_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kib_str = rest.split_whitespace().next()?;
            let kib = kib_str.parse::<u64>().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_returns_sane_profile() {
        let profile = HostComputeProfile::detect();
        assert!(profile.logical_cpus >= 1);
        assert!(profile.total_ram_bytes >= GIB);
        assert!(profile.default_workers >= 1);
        assert!(profile.http_worker_threads >= 2);
        assert!(profile.max_cached_decompilations >= 8);
    }

    #[test]
    fn from_specs_scales_cache_tiers_by_ram() {
        let p8 = HostComputeProfile::from_specs(4, 8 * GIB, None);
        assert_eq!(p8.default_workers, 3);
        assert_eq!(p8.max_cached_decompilations, 8);
        assert_eq!(p8.max_cached_expressions, 8_192);
        assert_eq!(p8.max_cached_ssa_json_bytes, 256 * 1024);
        assert_eq!(p8.http_worker_threads, 3);

        let p16 = HostComputeProfile::from_specs(8, 16 * GIB, None);
        assert_eq!(p16.default_workers, 7);
        assert_eq!(p16.max_cached_decompilations, 32);
        assert_eq!(p16.max_cached_expressions, 8_192);
        assert_eq!(p16.max_cached_ssa_json_bytes, 256 * 1024);

        let p32 = HostComputeProfile::from_specs(16, 32 * GIB, None);
        assert_eq!(p32.default_workers, 15);
        assert_eq!(p32.max_cached_decompilations, 128);
        assert_eq!(p32.max_cached_expressions, 32_768);
        assert_eq!(p32.max_cached_ssa_json_bytes, 1024 * 1024);

        let p64 = HostComputeProfile::from_specs(24, 64 * GIB, None);
        assert_eq!(p64.default_workers, 23);
        assert_eq!(p64.max_cached_decompilations, 256);
        assert_eq!(p64.max_cached_expressions, 32_768);
        assert_eq!(p64.max_cached_ssa_json_bytes, 1024 * 1024);
        assert_eq!(p64.http_worker_threads, 23);
    }

    #[test]
    fn resolve_workers_handles_auto_numeric_and_invalid() {
        let p = HostComputeProfile::from_specs(24, 64 * GIB, None);
        assert_eq!(p.resolve_workers(None).unwrap(), 23);
        assert_eq!(p.resolve_workers(Some("auto")).unwrap(), 23);
        assert_eq!(p.resolve_workers(Some("AUTO")).unwrap(), 23);
        assert_eq!(p.resolve_workers(Some("1")).unwrap(), 1);
        assert_eq!(p.resolve_workers(Some("16")).unwrap(), 16);
        assert!(p.resolve_workers(Some("0")).is_err());
        assert!(p.resolve_workers(Some("999")).is_err());
        assert!(p.resolve_workers(Some("abc")).is_err());
    }

    #[test]
    fn parse_meminfo_extracts_bytes() {
        let sample = "MemTotal:       65892412 kB\nMemFree:        123456 kB\n";
        assert_eq!(parse_proc_meminfo_bytes(sample), Some(65892412 * 1024));
    }
}
