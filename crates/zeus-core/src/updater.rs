#![forbid(unsafe_code)]
//! Opt-in release checking and SHA-256-verified updates for Hand of Zeus.
//!
//! No network call is made unless explicitly triggered by the user via CLI or GUI.

use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fmt,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
};

pub const GITHUB_LATEST_API_URL: &str =
    "https://api.github.com/repos/bnelabs/hand-of-zeus/releases/latest";
pub const GITLAB_LATEST_API_URL: &str =
    "https://gitlab.com/api/v4/projects/bnelabs%2Fhand-of-zeus/releases/permalink/latest";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/bnelabs/hand-of-zeus/releases/latest";
pub const GITLAB_RELEASES_PAGE: &str = "https://gitlab.com/bnelabs/hand-of-zeus/-/releases";

const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 512 * 1024 * 1024;
const COMPANION_BINARIES: [&str; 4] = ["zeus", "zeus-headless", "zeus-stub", "zeus-sync"];

#[derive(Clone, Debug)]
pub struct ReleaseVersion {
    pub numbers: Vec<u64>,
    pub prerelease: Option<String>,
}

impl ReleaseVersion {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        if stripped.is_empty() {
            return Err("Empty version string.".into());
        }
        let (core, prerelease) = match stripped.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_owned())),
            Some((c, _)) => (c, None),
            None => (stripped, None),
        };
        let mut numbers = Vec::new();
        for part in core.split(['.', '+']) {
            if part.is_empty() {
                return Err(format!("Invalid version '{raw}'."));
            }
            let num = part
                .parse::<u64>()
                .map_err(|_| format!("Invalid numeric component '{part}' in version '{raw}'."))?;
            numbers.push(num);
        }
        if numbers.is_empty() {
            return Err(format!("Invalid version '{raw}'."));
        }
        Ok(Self {
            numbers,
            prerelease,
        })
    }

    pub fn display_dotted(&self) -> String {
        let mut out = self
            .numbers
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        if let Some(pre) = &self.prerelease {
            out.push('-');
            out.push_str(pre);
        }
        out
    }
}

impl PartialEq for ReleaseVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for ReleaseVersion {}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.numbers.len().max(other.numbers.len());
        for i in 0..max_len {
            let a = self.numbers.get(i).copied().unwrap_or(0);
            let b = other.numbers.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        match (&self.prerelease, &other.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_dotted())
    }
}

pub fn current_version() -> ReleaseVersion {
    ReleaseVersion::parse(env!("CARGO_PKG_VERSION")).unwrap_or(ReleaseVersion {
        numbers: vec![0, 0, 0],
        prerelease: None,
    })
}

pub fn display_version(raw: &str) -> String {
    ReleaseVersion::parse(raw)
        .map(|v| v.display_dotted())
        .unwrap_or_else(|_| raw.trim_start_matches(['v', 'V']).to_owned())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateSource {
    #[default]
    Auto,
    GitHub,
    GitLab,
}

impl UpdateSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (GitHub, then GitLab)",
            Self::GitHub => "GitHub",
            Self::GitLab => "GitLab",
        }
    }
}

impl FromStr for UpdateSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "github" | "gh" => Ok(Self::GitHub),
            "gitlab" | "gl" => Ok(Self::GitLab),
            other => Err(format!(
                "Unknown update source '{other}'. Use auto, github, or gitlab."
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallKind {
    MacOsAppBundle,
    WindowsInstaller,
    PortableTarGz,
    PortableTarXz,
    PortableZip,
    LinuxDeb,
    LinuxRpm,
    LinuxArchPkg,
    FreeBsdPkg,
}

impl InstallKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MacOsAppBundle => "macOS app bundle (.dmg)",
            Self::WindowsInstaller => "Windows installer (-setup.exe)",
            Self::PortableTarGz => "Portable archive (.tar.gz)",
            Self::PortableTarXz => "Portable archive (.tar.xz)",
            Self::PortableZip => "Portable archive (.zip)",
            Self::LinuxDeb => "Debian / Ubuntu package (.deb)",
            Self::LinuxRpm => "Fedora / RHEL package (.rpm)",
            Self::LinuxArchPkg => "Arch Linux package (.pkg.tar.zst)",
            Self::FreeBsdPkg => "FreeBSD package (.pkg)",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlatformTarget {
    pub os: &'static str,
    pub arch: &'static str,
}

pub fn current_platform() -> PlatformTarget {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "freebsd") {
        "freebsd"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        std::env::consts::ARCH
    };
    PlatformTarget { os, arch }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub release_url: String,
    pub notes: String,
    pub published_at: Option<String>,
    pub source: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub source: String,
    pub release_url: String,
    pub notes: String,
    pub install_kind: InstallKind,
    pub selected_asset: Option<ReleaseAsset>,
    pub checksum_asset: Option<ReleaseAsset>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplyOutcome {
    ReplacedInPlace {
        updated_binaries: Vec<String>,
        target_dir: PathBuf,
        sha256: String,
        restart_required: bool,
    },
    LaunchedInstaller {
        path: PathBuf,
        sha256: String,
        message: String,
    },
    OpenedInstaller {
        path: PathBuf,
        sha256: String,
        message: String,
    },
    DownloadedPackage {
        path: PathBuf,
        sha256: String,
        install_command: String,
    },
}

pub fn validate_https_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("Refusing invalid update URL.".into());
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!("Refusing non-HTTPS update URL: '{trimmed}'."));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "Refusing update URL with invalid authority: '{trimmed}'."
        ));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "api.github.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "gitlab.com"
    ) || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
        || host.ends_with(".gitlab.com");
    if !allowed {
        return Err(format!("Refusing untrusted update host '{host}'."));
    }
    Ok(())
}

pub fn parse_github_release_json(raw: &[u8]) -> Result<ReleaseInfo, String> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "GitHub release JSON is missing tag_name.".to_owned())?
        .to_owned();
    let version = display_version(&tag);
    let release_url = value
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("https://github.com/bnelabs/hand-of-zeus/releases/tag/{tag}"));
    let notes = value
        .get("body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let published_at = value
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut assets = Vec::new();
    if let Some(items) = value.get("assets").and_then(serde_json::Value::as_array) {
        for item in items {
            let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(url) = item
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let size = item.get("size").and_then(serde_json::Value::as_u64);
            assets.push(ReleaseAsset {
                name: name.to_owned(),
                url: url.to_owned(),
                size,
            });
        }
    }
    Ok(ReleaseInfo {
        tag,
        version,
        release_url,
        notes,
        published_at,
        source: "github".into(),
        assets,
    })
}

pub fn parse_gitlab_release_json(raw: &[u8]) -> Result<ReleaseInfo, String> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("Invalid GitLab release JSON: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "GitLab release JSON is missing tag_name.".to_owned())?
        .to_owned();
    let version = display_version(&tag);
    let release_url = value
        .get("_links")
        .and_then(|l| l.get("self"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("https://gitlab.com/bnelabs/hand-of-zeus/-/releases/{tag}"));
    let notes = value
        .get("description")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let published_at = value
        .get("released_at")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut assets = Vec::new();
    if let Some(items) = value
        .get("assets")
        .and_then(|a| a.get("links"))
        .and_then(serde_json::Value::as_array)
    {
        for item in items {
            let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(url) = item
                .get("direct_asset_url")
                .or_else(|| item.get("url"))
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            assets.push(ReleaseAsset {
                name: name.to_owned(),
                url: url.to_owned(),
                size: None,
            });
        }
    }
    Ok(ReleaseInfo {
        tag,
        version,
        release_url,
        notes,
        published_at,
        source: "gitlab".into(),
        assets,
    })
}

pub fn parse_sha256sums(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let hash_lower = hash.to_ascii_lowercase();
        if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = raw_name.trim_start_matches('*');
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if !base.is_empty() {
            map.insert(base.to_owned(), hash_lower);
        }
    }
    map
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid expected SHA-256 digest '{expected_hex}'."));
    }
    let file = File::open(path).map_err(|e| format!("Could not open downloaded file: {e}"))?;
    let actual =
        crate::sha256_reader(file).map_err(|e| format!("Could not hash downloaded file: {e}"))?;
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch: expected {expected}, got {actual}."
        ));
    }
    Ok(actual)
}

pub fn detect_install_kind(exe_path: &Path) -> InstallKind {
    let platform = current_platform();
    let dir_writable = exe_path.parent().is_some_and(is_directory_writable);
    let pkg_hint = if platform.os == "linux" {
        detect_linux_system_pkg_hint(exe_path)
    } else {
        None
    };
    detect_install_kind_for(exe_path, platform, dir_writable, pkg_hint)
}

fn detect_install_kind_for(
    exe_path: &Path,
    platform: PlatformTarget,
    dir_writable: bool,
    linux_pkg_hint: Option<InstallKind>,
) -> InstallKind {
    match platform.os {
        "macos" => {
            let text = exe_path.to_string_lossy();
            if text.contains(".app/Contents/MacOS/") {
                InstallKind::MacOsAppBundle
            } else {
                InstallKind::PortableTarGz
            }
        }
        "windows" => {
            let lower = exe_path.to_string_lossy().to_ascii_lowercase();
            let has_uninstaller = exe_path
                .parent()
                .is_some_and(|dir| dir.join("Uninstall.exe").is_file());
            if has_uninstaller
                || lower.contains("\\program files\\")
                || lower.contains("/program files/")
            {
                InstallKind::WindowsInstaller
            } else {
                InstallKind::PortableZip
            }
        }
        "freebsd" => {
            let in_system_bin = exe_path
                .parent()
                .is_some_and(|d| d == Path::new("/usr/local/bin") || d == Path::new("/usr/bin"));
            if in_system_bin && !dir_writable {
                InstallKind::FreeBsdPkg
            } else {
                InstallKind::PortableTarXz
            }
        }
        _ => {
            let in_system_bin = exe_path
                .parent()
                .is_some_and(|d| d == Path::new("/usr/bin") || d == Path::new("/usr/local/bin"));
            if in_system_bin && !dir_writable {
                linux_pkg_hint.unwrap_or(InstallKind::LinuxDeb)
            } else if let Some(hint) = linux_pkg_hint
                && in_system_bin
            {
                hint
            } else {
                InstallKind::PortableTarGz
            }
        }
    }
}

fn detect_linux_system_pkg_hint(exe_path: &Path) -> Option<InstallKind> {
    if cfg!(not(target_os = "linux")) {
        return None;
    }
    let path_str = exe_path.to_str()?;
    if Command::new("dpkg")
        .args(["-S", path_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(InstallKind::LinuxDeb);
    }
    if Command::new("rpm")
        .args(["-qf", path_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(InstallKind::LinuxRpm);
    }
    if Command::new("pacman")
        .args(["-Qo", path_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(InstallKind::LinuxArchPkg);
    }
    if let Ok(os_release) = fs::read_to_string("/etc/os-release") {
        let lower = os_release.to_ascii_lowercase();
        if lower.contains("debian") || lower.contains("ubuntu") || lower.contains("mint") {
            return Some(InstallKind::LinuxDeb);
        }
        if lower.contains("fedora") || lower.contains("rhel") || lower.contains("centos") {
            return Some(InstallKind::LinuxRpm);
        }
        if lower.contains("arch") || lower.contains("manjaro") || lower.contains("endeavour") {
            return Some(InstallKind::LinuxArchPkg);
        }
    }
    None
}

fn is_directory_writable(dir: &Path) -> bool {
    tempfile::Builder::new()
        .prefix(".zeus-write-probe-")
        .tempfile_in(dir)
        .is_ok()
}

pub fn select_asset(
    assets: &[ReleaseAsset],
    version: &str,
    platform: PlatformTarget,
    kind: InstallKind,
) -> Option<ReleaseAsset> {
    let ver = version.trim_start_matches(['v', 'V']);
    let win_arch = match platform.arch {
        "aarch64" | "arm64" => "arm64",
        _ => "x86_64",
    };
    let mac_arch = match platform.arch {
        "aarch64" | "arm64" => "arm64",
        _ => "x86_64",
    };
    let deb_arch = match platform.arch {
        "aarch64" | "arm64" => "arm64",
        _ => "amd64",
    };
    let linux_arch = match platform.arch {
        "aarch64" | "arm64" => "aarch64",
        _ => "x86_64",
    };
    let (exact, fallback_suffix) = match (kind, platform.os) {
        (InstallKind::MacOsAppBundle, _) => (
            format!("Hand-of-Zeus-{ver}-macos-{mac_arch}.dmg"),
            format!("-macos-{mac_arch}.dmg"),
        ),
        (InstallKind::WindowsInstaller, _) => (
            format!("Hand-of-Zeus-{ver}-windows-{win_arch}-setup.exe"),
            format!("-windows-{win_arch}-setup.exe"),
        ),
        (InstallKind::PortableZip, _) => (
            format!("hand-of-zeus-{ver}-windows-{win_arch}.zip"),
            format!("-windows-{win_arch}.zip"),
        ),
        (InstallKind::PortableTarGz, "macos") => (
            format!("hand-of-zeus-{ver}-macos-{mac_arch}.tar.gz"),
            format!("-macos-{mac_arch}.tar.gz"),
        ),
        (InstallKind::PortableTarGz, _) => (
            format!("hand-of-zeus-{ver}-linux-{linux_arch}.tar.gz"),
            format!("-linux-{linux_arch}.tar.gz"),
        ),
        (InstallKind::LinuxDeb, _) => (
            format!("hand-of-zeus_{ver}_{deb_arch}.deb"),
            format!("_{deb_arch}.deb"),
        ),
        (InstallKind::LinuxRpm, _) => (
            format!("hand-of-zeus-{ver}-1.{linux_arch}.rpm"),
            format!(".{linux_arch}.rpm"),
        ),
        (InstallKind::LinuxArchPkg, _) => (
            format!("hand-of-zeus-{ver}-1-{linux_arch}.pkg.tar.zst"),
            format!("-{linux_arch}.pkg.tar.zst"),
        ),
        (InstallKind::FreeBsdPkg, _) => (
            format!("hand-of-zeus-{ver}-freebsd-amd64.pkg"),
            "-freebsd-amd64.pkg".to_owned(),
        ),
        (InstallKind::PortableTarXz, _) => (
            format!("hand-of-zeus-{ver}-freebsd-amd64.tar.xz"),
            "-freebsd-amd64.tar.xz".to_owned(),
        ),
    };
    assets
        .iter()
        .find(|a| a.name == exact)
        .or_else(|| assets.iter().find(|a| a.name.ends_with(&fallback_suffix)))
        .cloned()
}

pub fn check_for_updates(source: UpdateSource) -> Result<UpdateCheck, String> {
    let release = fetch_latest_release(source)?;
    let current = current_version();
    let latest =
        ReleaseVersion::parse(&release.tag).or_else(|_| ReleaseVersion::parse(&release.version))?;
    let update_available = latest > current;
    let exe_path = std::env::current_exe().ok();
    let install_kind = exe_path
        .as_deref()
        .map(detect_install_kind)
        .unwrap_or_else(|| default_install_kind_for(current_platform()));
    let platform = current_platform();
    let selected_asset = select_asset(
        &release.assets,
        &latest.display_dotted(),
        platform,
        install_kind,
    );
    let checksum_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .cloned();
    Ok(UpdateCheck {
        current_version: current.display_dotted(),
        latest_version: latest.display_dotted(),
        latest_tag: release.tag,
        update_available,
        source: release.source,
        release_url: release.release_url,
        notes: release.notes,
        install_kind,
        selected_asset,
        checksum_asset,
    })
}

fn default_install_kind_for(platform: PlatformTarget) -> InstallKind {
    match platform.os {
        "macos" => InstallKind::MacOsAppBundle,
        "windows" => InstallKind::PortableZip,
        "freebsd" => InstallKind::PortableTarXz,
        _ => InstallKind::PortableTarGz,
    }
}

fn fetch_latest_release(source: UpdateSource) -> Result<ReleaseInfo, String> {
    match source {
        UpdateSource::GitHub => fetch_github_release(),
        UpdateSource::GitLab => fetch_gitlab_release(),
        UpdateSource::Auto => match fetch_github_release() {
            Ok(info) => Ok(info),
            Err(gh_err) => fetch_gitlab_release().map_err(|gl_err| {
                format!("Could not reach GitHub ({gh_err}) or GitLab ({gl_err}).")
            }),
        },
    }
}

fn fetch_github_release() -> Result<ReleaseInfo, String> {
    let bytes = fetch_bytes(GITHUB_LATEST_API_URL, MAX_JSON_BYTES)?;
    parse_github_release_json(&bytes)
}

fn fetch_gitlab_release() -> Result<ReleaseInfo, String> {
    let bytes = fetch_bytes(GITLAB_LATEST_API_URL, MAX_JSON_BYTES)?;
    parse_gitlab_release_json(&bytes)
}

pub fn apply_update(check: &UpdateCheck, exe_path: Option<&Path>) -> Result<ApplyOutcome, String> {
    let asset = check
        .selected_asset
        .as_ref()
        .ok_or_else(|| "No matching release package was found for this platform.".to_owned())?;
    let checksum_asset = check.checksum_asset.as_ref().ok_or_else(|| {
        "Release is missing SHA256SUMS.txt; aborting unverified update.".to_owned()
    })?;
    validate_https_url(&asset.url)?;
    validate_https_url(&checksum_asset.url)?;

    let sums_bytes = fetch_bytes(&checksum_asset.url, MAX_CHECKSUM_BYTES)?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8.".to_owned())?;
    let sums = parse_sha256sums(&sums_text);
    let expected_sha256 = sums
        .get(&asset.name)
        .ok_or_else(|| format!("SHA256SUMS.txt has no entry for '{}'.", asset.name))?;

    let stage_dir =
        tempfile::tempdir().map_err(|e| format!("Could not create temp directory: {e}"))?;
    let staged_asset = stage_dir.path().join(&asset.name);
    download_to_file(&asset.url, &staged_asset, MAX_ARTIFACT_BYTES)?;
    let verified_sha = match verify_file_sha256(&staged_asset, expected_sha256) {
        Ok(sha) => sha,
        Err(err) => {
            let _ = fs::remove_file(&staged_asset);
            return Err(err);
        }
    };

    let current_exe = match exe_path {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe()
            .map_err(|e| format!("Could not locate the running executable: {e}"))?,
    };
    let target_dir = current_exe
        .parent()
        .ok_or_else(|| "Could not determine executable directory.".to_owned())?;
    let current_bin_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zeus");

    match check.install_kind {
        InstallKind::PortableTarGz => {
            let updated =
                apply_portable_tar_archive(&staged_asset, target_dir, current_bin_name, false)?;
            Ok(ApplyOutcome::ReplacedInPlace {
                updated_binaries: updated,
                target_dir: target_dir.to_path_buf(),
                sha256: verified_sha,
                restart_required: true,
            })
        }
        InstallKind::PortableTarXz => {
            let updated =
                apply_portable_tar_archive(&staged_asset, target_dir, current_bin_name, true)?;
            Ok(ApplyOutcome::ReplacedInPlace {
                updated_binaries: updated,
                target_dir: target_dir.to_path_buf(),
                sha256: verified_sha,
                restart_required: true,
            })
        }
        InstallKind::PortableZip => {
            let updated = apply_portable_zip_archive(&staged_asset, target_dir, current_bin_name)?;
            Ok(ApplyOutcome::ReplacedInPlace {
                updated_binaries: updated,
                target_dir: target_dir.to_path_buf(),
                sha256: verified_sha,
                restart_required: true,
            })
        }
        InstallKind::WindowsInstaller => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            spawn_detached_windows_installer(&dest)?;
            Ok(ApplyOutcome::LaunchedInstaller {
                message: format!("Verified and launched installer {}.", dest.display()),
                path: dest,
                sha256: verified_sha,
            })
        }
        InstallKind::MacOsAppBundle => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            open_macos_dmg(&dest)?;
            Ok(ApplyOutcome::OpenedInstaller {
                message: format!(
                    "Verified and opened {}. Drag Hand of Zeus (HoZ).app into Applications to finish updating.",
                    dest.display()
                ),
                path: dest,
                sha256: verified_sha,
            })
        }
        InstallKind::LinuxDeb => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            let cmd = format!("sudo apt install '{}'", dest.display());
            Ok(ApplyOutcome::DownloadedPackage {
                path: dest,
                sha256: verified_sha,
                install_command: cmd,
            })
        }
        InstallKind::LinuxRpm => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            let cmd = format!("sudo dnf upgrade '{}'", dest.display());
            Ok(ApplyOutcome::DownloadedPackage {
                path: dest,
                sha256: verified_sha,
                install_command: cmd,
            })
        }
        InstallKind::LinuxArchPkg => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            let cmd = format!("sudo pacman -U '{}'", dest.display());
            Ok(ApplyOutcome::DownloadedPackage {
                path: dest,
                sha256: verified_sha,
                install_command: cmd,
            })
        }
        InstallKind::FreeBsdPkg => {
            let dest = persist_downloaded_file(&staged_asset, &asset.name)?;
            let cmd = format!("sudo pkg add -f '{}'", dest.display());
            Ok(ApplyOutcome::DownloadedPackage {
                path: dest,
                sha256: verified_sha,
                install_command: cmd,
            })
        }
    }
}

pub fn apply_portable_tar_archive(
    archive_path: &Path,
    target_dir: &Path,
    current_bin_name: &str,
    use_xz: bool,
) -> Result<Vec<String>, String> {
    let extract_dir =
        tempfile::tempdir().map_err(|e| format!("Could not create extract directory: {e}"))?;
    let flags = if use_xz { "-xJf" } else { "-xzf" };
    let output = Command::new("tar")
        .arg(flags)
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir.path())
        .output()
        .map_err(|e| format!("Could not run tar to extract archive: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tar extraction failed: {}", stderr.trim()));
    }
    install_binaries_from_dir(extract_dir.path(), target_dir, current_bin_name)
}

fn apply_portable_zip_archive(
    archive_path: &Path,
    target_dir: &Path,
    current_bin_name: &str,
) -> Result<Vec<String>, String> {
    let extract_dir =
        tempfile::tempdir().map_err(|e| format!("Could not create extract directory: {e}"))?;
    let tar_ok = Command::new(if cfg!(windows) { "tar.exe" } else { "tar" })
        .arg("-xf")
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir.path())
        .output()
        .is_ok_and(|o| o.status.success());
    if !tar_ok {
        if cfg!(windows) {
            let output = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Expand-Archive -LiteralPath $env:ZEUS_UPDATE_ZIP -DestinationPath $env:ZEUS_UPDATE_DEST -Force",
                ])
                .env("ZEUS_UPDATE_ZIP", archive_path)
                .env("ZEUS_UPDATE_DEST", extract_dir.path())
                .output()
                .map_err(|e| format!("Could not extract zip archive: {e}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Zip extraction failed: {}", stderr.trim()));
            }
        } else {
            return Err("Could not extract zip archive with tar.".into());
        }
    }
    install_binaries_from_dir(extract_dir.path(), target_dir, current_bin_name)
}

pub fn install_binaries_from_dir(
    extracted_root: &Path,
    target_dir: &Path,
    current_bin_name: &str,
) -> Result<Vec<String>, String> {
    let found = find_companion_binaries(extracted_root);
    if found.is_empty() {
        return Err("Update archive did not contain any Hand of Zeus executables.".into());
    }
    let mut updated = Vec::new();
    for (file_name, src_path) in found {
        let dest_path = target_dir.join(&file_name);
        let should_install = dest_path.exists() || file_name == current_bin_name;
        if !should_install {
            continue;
        }
        replace_executable_atomic(&src_path, &dest_path)?;
        updated.push(file_name);
    }
    if updated.is_empty() {
        return Err(format!(
            "Update archive did not contain executable '{current_bin_name}'."
        ));
    }
    Ok(updated)
}

fn find_companion_binaries(root: &Path) -> BTreeMap<String, PathBuf> {
    let mut found = BTreeMap::new();
    scan_dir_for_binaries(root, 0, &mut found);
    found
}

fn scan_dir_for_binaries(dir: &Path, depth: usize, found: &mut BTreeMap<String, PathBuf>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            scan_dir_for_binaries(&path, depth + 1, found);
        } else if file_type.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            let stem = name.strip_suffix(".exe").unwrap_or(name);
            if COMPANION_BINARIES.contains(&stem) {
                found.entry(name.to_owned()).or_insert(path);
            }
        }
    }
}

fn replace_executable_atomic(src: &Path, dest: &Path) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| "Target executable has no parent directory.".to_owned())?;
    let mut temp = tempfile::Builder::new()
        .prefix(".zeus-update-")
        .tempfile_in(parent)
        .map_err(|e| format!("Could not stage update in {}: {e}", parent.display()))?;
    let mut src_file = File::open(src).map_err(|e| format!("Could not open new binary: {e}"))?;
    std::io::copy(&mut src_file, temp.as_file_mut())
        .map_err(|e| format!("Could not copy new binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        temp.as_file()
            .set_permissions(perms)
            .map_err(|e| format!("Could not mark updated binary executable: {e}"))?;
    }
    let staged_path = temp.into_temp_path();
    if cfg!(windows) {
        let backup = dest.with_extension("exe.old");
        let _ = fs::remove_file(&backup);
        let had_existing = dest.exists();
        if had_existing {
            fs::rename(dest, &backup)
                .map_err(|e| format!("Could not move aside {}: {e}", dest.display()))?;
        }
        if let Err(err) = staged_path.persist(dest) {
            if had_existing {
                let _ = fs::rename(&backup, dest);
            }
            return Err(format!("Could not install {}: {err}", dest.display()));
        }
    } else {
        staged_path
            .persist(dest)
            .map_err(|e| format!("Could not replace {}: {e}", dest.display()))?;
    }
    Ok(())
}

fn persist_downloaded_file(staged: &Path, file_name: &str) -> Result<PathBuf, String> {
    let safe_name = file_name
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| format!("Invalid asset file name '{file_name}'."))?;
    let dest_dir = preferred_download_dir().unwrap_or_else(std::env::temp_dir);
    let _ = fs::create_dir_all(&dest_dir);
    let dest = dest_dir.join(safe_name);
    if fs::rename(staged, &dest).is_err() {
        fs::copy(staged, &dest)
            .map_err(|e| format!("Could not save package to {}: {e}", dest.display()))?;
    }
    Ok(dest)
}

fn preferred_download_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let downloads = home.join("Downloads");
    if downloads.is_dir() {
        Some(downloads)
    } else {
        None
    }
}

fn spawn_detached_windows_installer(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        Command::new(path)
            .spawn()
            .map_err(|e| format!("Could not launch installer {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "Windows installer {} cannot be executed on this platform.",
            path.display()
        ))
    }
}

fn open_macos_dmg(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .arg(path)
            .status()
            .map_err(|e| format!("Could not open {}: {e}", path.display()))?;
        if !status.success() {
            return Err(format!("open exited with {status} for {}.", path.display()));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(format!(
            "macOS disk image {} cannot be opened on this platform.",
            path.display()
        ))
    }
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    validate_https_url(url)?;
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .arg(url)
            .status()
            .map_err(|e| format!("Could not open browser: {e}"))?;
        if !status.success() {
            return Err(format!("open exited with {status}."));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let status = Command::new("cmd")
            .args(["/C", "start", "", url])
            .status()
            .map_err(|e| format!("Could not open browser: {e}"))?;
        if !status.success() {
            return Err(format!("start exited with {status}."));
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let status = Command::new("xdg-open")
            .arg(url)
            .status()
            .map_err(|e| format!("Could not open browser: {e}"))?;
        if !status.success() {
            return Err(format!("xdg-open exited with {status}."));
        }
        Ok(())
    }
}

fn fetch_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    validate_https_url(url)?;
    let temp =
        tempfile::NamedTempFile::new().map_err(|e| format!("Could not create temp file: {e}"))?;
    let path = temp.path().to_path_buf();
    download_to_file(url, &path, max_bytes)?;
    let file = File::open(&path).map_err(|e| format!("Could not read downloaded response: {e}"))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read downloaded response: {e}"))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "Downloaded response exceeded {max_bytes}-byte limit."
        ));
    }
    Ok(bytes)
}

fn download_to_file(url: &str, dest: &Path, max_bytes: usize) -> Result<u64, String> {
    validate_https_url(url)?;
    let ua = format!("hand-of-zeus/{}", current_version());
    let timeout_secs = if max_bytes > MAX_JSON_BYTES {
        "300"
    } else {
        "30"
    };
    let mut errors = Vec::new();

    #[cfg(unix)]
    {
        match Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                timeout_secs,
                "-A",
                &ua,
                "-o",
            ])
            .arg(dest)
            .arg(url)
            .output()
        {
            Ok(out) if out.status.success() => return finalize_download(dest, max_bytes),
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("curl: {msg}"));
            }
            Err(e) => errors.push(format!("curl unavailable ({e})")),
        }

        match Command::new("fetch")
            .args(["-q", "-T", timeout_secs, "-o"])
            .arg(dest)
            .arg(url)
            .output()
        {
            Ok(out) if out.status.success() => return finalize_download(dest, max_bytes),
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("fetch: {msg}"));
            }
            Err(_) => {}
        }

        match Command::new("wget")
            .args([
                "-q",
                "--https-only",
                "--timeout",
                timeout_secs,
                "-U",
                &ua,
                "-O",
            ])
            .arg(dest)
            .arg(url)
            .output()
        {
            Ok(out) if out.status.success() => return finalize_download(dest, max_bytes),
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("wget: {msg}"));
            }
            Err(e) => errors.push(format!("wget unavailable ({e})")),
        }
    }

    #[cfg(windows)]
    {
        match Command::new("curl.exe")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                timeout_secs,
                "-A",
                &ua,
                "-o",
            ])
            .arg(dest)
            .arg(url)
            .output()
        {
            Ok(out) if out.status.success() => return finalize_download(dest, max_bytes),
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("curl.exe: {msg}"));
            }
            Err(e) => errors.push(format!("curl.exe unavailable ({e})")),
        }

        match Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri $env:ZEUS_UPDATE_URL -OutFile $env:ZEUS_UPDATE_OUT -TimeoutSec $env:ZEUS_UPDATE_TIMEOUT -UserAgent $env:ZEUS_UPDATE_UA",
            ])
            .env("ZEUS_UPDATE_URL", url)
            .env("ZEUS_UPDATE_OUT", dest)
            .env("ZEUS_UPDATE_TIMEOUT", timeout_secs)
            .env("ZEUS_UPDATE_UA", &ua)
            .output()
        {
            Ok(out) if out.status.success() => return finalize_download(dest, max_bytes),
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("powershell: {msg}"));
            }
            Err(e) => errors.push(format!("powershell unavailable ({e})")),
        }
    }

    let _ = fs::remove_file(dest);
    Err(format!("Failed to download {url}: {}", errors.join("; ")))
}

fn finalize_download(dest: &Path, max_bytes: usize) -> Result<u64, String> {
    let meta = fs::metadata(dest).map_err(|e| format!("Download missing output file: {e}"))?;
    let len = meta.len();
    if len == 0 {
        let _ = fs::remove_file(dest);
        return Err("Downloaded file was empty.".into());
    }
    if len > max_bytes as u64 {
        let _ = fs::remove_file(dest);
        return Err(format!("Downloaded file exceeded {max_bytes}-byte limit."));
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn version_comparison_handles_cargo_plus_and_four_part_tags() {
        let v054 = ReleaseVersion::parse("0.5.4").unwrap();
        let v054_plus = ReleaseVersion::parse("0.5.4+1").unwrap();
        let v0541_tag = ReleaseVersion::parse("v0.5.4.1").unwrap();
        let v055_rc = ReleaseVersion::parse("v0.5.5-rc.1").unwrap();
        let v055 = ReleaseVersion::parse("v0.5.5").unwrap();

        assert!(v054 < v054_plus);
        assert_eq!(v054_plus.cmp(&v0541_tag), Ordering::Equal);
        assert_eq!(v054_plus.display_dotted(), "0.5.4.1");
        assert!(v0541_tag < v055_rc);
        assert!(v055_rc < v055);
        assert!(ReleaseVersion::parse("0.5.4.0").unwrap() == v054);
        assert!(ReleaseVersion::parse("").is_err());
        assert!(ReleaseVersion::parse("v0.abc.1").is_err());
    }

    #[test]
    fn parse_github_and_gitlab_release_json() {
        let gh = br#"{
            "tag_name": "v0.5.4.1",
            "html_url": "https://github.com/bnelabs/hand-of-zeus/releases/tag/v0.5.4.1",
            "body": "Patch release notes",
            "published_at": "2026-12-27T18:00:00Z",
            "assets": [
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/bnelabs/hand-of-zeus/releases/download/v0.5.4.1/SHA256SUMS.txt", "size": 1024},
                {"name": "hand-of-zeus-0.5.4.1-linux-x86_64.tar.gz", "browser_download_url": "https://github.com/bnelabs/hand-of-zeus/releases/download/v0.5.4.1/hand-of-zeus-0.5.4.1-linux-x86_64.tar.gz", "size": 50000}
            ]
        }"#;
        let gh_info = parse_github_release_json(gh).unwrap();
        assert_eq!(gh_info.tag, "v0.5.4.1");
        assert_eq!(gh_info.version, "0.5.4.1");
        assert_eq!(gh_info.source, "github");
        assert_eq!(gh_info.assets.len(), 2);
        assert_eq!(gh_info.assets[1].size, Some(50000));

        let gl = br#"{
            "tag_name": "v0.5.4.1",
            "description": "GitLab mirror notes",
            "released_at": "2026-12-27T18:05:00Z",
            "_links": {"self": "https://gitlab.com/bnelabs/hand-of-zeus/-/releases/v0.5.4.1"},
            "assets": {
                "links": [
                    {"name": "SHA256SUMS.txt", "direct_asset_url": "https://gitlab.com/api/v4/projects/90788297/packages/generic/hand-of-zeus/0.5.4.1/SHA256SUMS.txt"},
                    {"name": "Hand-of-Zeus-0.5.4.1-macos-arm64.dmg", "url": "https://gitlab.com/api/v4/projects/90788297/packages/generic/hand-of-zeus/0.5.4.1/Hand-of-Zeus-0.5.4.1-macos-arm64.dmg"}
                ]
            }
        }"#;
        let gl_info = parse_gitlab_release_json(gl).unwrap();
        assert_eq!(gl_info.tag, "v0.5.4.1");
        assert_eq!(gl_info.source, "gitlab");
        assert_eq!(gl_info.assets.len(), 2);
        assert!(gl_info.assets[0].url.contains("SHA256SUMS.txt"));
        assert!(gl_info.assets[1].name.ends_with(".dmg"));
    }

    #[test]
    fn parse_sha256sums_and_verify_file() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"hello update").unwrap();
        let digest = crate::sha256_hex(b"hello update");
        let text = format!(
            "# comment\n{digest}  dist/hand-of-zeus-0.5.4.1-linux-x86_64.tar.gz\n{digest} *other.bin\n"
        );
        let map = parse_sha256sums(&text);
        assert_eq!(
            map.get("hand-of-zeus-0.5.4.1-linux-x86_64.tar.gz")
                .map(String::as_str),
            Some(digest.as_str())
        );
        assert_eq!(
            map.get("other.bin").map(String::as_str),
            Some(digest.as_str())
        );
        assert_eq!(verify_file_sha256(tmp.path(), &digest).unwrap(), digest);
        let wrong = "0".repeat(64);
        assert!(verify_file_sha256(tmp.path(), &wrong).is_err());
    }

    #[test]
    fn select_asset_for_all_platforms_and_install_kinds() {
        let names = [
            "Hand-of-Zeus-0.5.5-macos-arm64.dmg",
            "hand-of-zeus-0.5.5-macos-x86_64.tar.gz",
            "Hand-of-Zeus-0.5.5-windows-x86_64-setup.exe",
            "hand-of-zeus-0.5.5-windows-arm64.zip",
            "hand-of-zeus-0.5.5-linux-x86_64.tar.gz",
            "hand-of-zeus_0.5.5_amd64.deb",
            "hand-of-zeus-0.5.5-1.aarch64.rpm",
            "hand-of-zeus-0.5.5-1-x86_64.pkg.tar.zst",
            "hand-of-zeus-0.5.5-freebsd-amd64.pkg",
            "hand-of-zeus-0.5.5-freebsd-amd64.tar.xz",
        ];
        let assets: Vec<ReleaseAsset> = names
            .iter()
            .map(|n| ReleaseAsset {
                name: (*n).into(),
                url: format!(
                    "https://github.com/bnelabs/hand-of-zeus/releases/download/v0.5.5/{n}"
                ),
                size: None,
            })
            .collect();

        let cases = [
            (
                PlatformTarget {
                    os: "macos",
                    arch: "aarch64",
                },
                InstallKind::MacOsAppBundle,
                "Hand-of-Zeus-0.5.5-macos-arm64.dmg",
            ),
            (
                PlatformTarget {
                    os: "macos",
                    arch: "x86_64",
                },
                InstallKind::PortableTarGz,
                "hand-of-zeus-0.5.5-macos-x86_64.tar.gz",
            ),
            (
                PlatformTarget {
                    os: "windows",
                    arch: "x86_64",
                },
                InstallKind::WindowsInstaller,
                "Hand-of-Zeus-0.5.5-windows-x86_64-setup.exe",
            ),
            (
                PlatformTarget {
                    os: "windows",
                    arch: "aarch64",
                },
                InstallKind::PortableZip,
                "hand-of-zeus-0.5.5-windows-arm64.zip",
            ),
            (
                PlatformTarget {
                    os: "linux",
                    arch: "x86_64",
                },
                InstallKind::PortableTarGz,
                "hand-of-zeus-0.5.5-linux-x86_64.tar.gz",
            ),
            (
                PlatformTarget {
                    os: "linux",
                    arch: "x86_64",
                },
                InstallKind::LinuxDeb,
                "hand-of-zeus_0.5.5_amd64.deb",
            ),
            (
                PlatformTarget {
                    os: "linux",
                    arch: "aarch64",
                },
                InstallKind::LinuxRpm,
                "hand-of-zeus-0.5.5-1.aarch64.rpm",
            ),
            (
                PlatformTarget {
                    os: "linux",
                    arch: "x86_64",
                },
                InstallKind::LinuxArchPkg,
                "hand-of-zeus-0.5.5-1-x86_64.pkg.tar.zst",
            ),
            (
                PlatformTarget {
                    os: "freebsd",
                    arch: "x86_64",
                },
                InstallKind::FreeBsdPkg,
                "hand-of-zeus-0.5.5-freebsd-amd64.pkg",
            ),
            (
                PlatformTarget {
                    os: "freebsd",
                    arch: "x86_64",
                },
                InstallKind::PortableTarXz,
                "hand-of-zeus-0.5.5-freebsd-amd64.tar.xz",
            ),
        ];
        for (platform, kind, expected) in cases {
            let picked = select_asset(&assets, "0.5.5", platform, kind).unwrap();
            assert_eq!(picked.name, expected);
        }

        assert_eq!(
            detect_install_kind_for(
                Path::new("/Applications/Hand of Zeus (HoZ).app/Contents/MacOS/zeus"),
                PlatformTarget {
                    os: "macos",
                    arch: "aarch64"
                },
                true,
                None,
            ),
            InstallKind::MacOsAppBundle
        );
        assert_eq!(
            detect_install_kind_for(
                Path::new("/usr/bin/zeus"),
                PlatformTarget {
                    os: "linux",
                    arch: "x86_64"
                },
                false,
                Some(InstallKind::LinuxDeb),
            ),
            InstallKind::LinuxDeb
        );
        assert_eq!(
            detect_install_kind_for(
                Path::new("/home/user/.local/bin/zeus"),
                PlatformTarget {
                    os: "linux",
                    arch: "x86_64"
                },
                true,
                Some(InstallKind::LinuxDeb),
            ),
            InstallKind::PortableTarGz
        );
    }

    #[test]
    fn https_url_validation_rejects_untrusted_schemes_and_hosts() {
        assert!(validate_https_url(GITHUB_LATEST_API_URL).is_ok());
        assert!(validate_https_url(GITLAB_LATEST_API_URL).is_ok());
        assert!(
            validate_https_url("https://objects.githubusercontent.com/some/asset.tar.gz").is_ok()
        );
        assert!(validate_https_url("http://github.com/bnelabs/hand-of-zeus").is_err());
        assert!(validate_https_url("https://evil.example/payload").is_err());
        assert!(validate_https_url("https://github.com@evil.example/payload").is_err());
        assert!(validate_https_url("https://github.com/a b").is_err());
    }

    #[test]
    fn apply_portable_tar_gz_replaces_binaries_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("bin");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("zeus"), b"old-zeus").unwrap();
        fs::write(target_dir.join("zeus-headless"), b"old-headless").unwrap();

        let src_root = dir.path().join("pkg");
        let src_bin = src_root.join("hand-of-zeus-0.5.5-linux-x86_64/bin");
        fs::create_dir_all(&src_bin).unwrap();
        fs::write(src_bin.join("zeus"), b"new-zeus").unwrap();
        fs::write(src_bin.join("zeus-headless"), b"new-headless").unwrap();
        fs::write(src_bin.join("zeus-stub"), b"new-stub").unwrap();

        let archive = dir.path().join("update.tar.gz");
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&src_root)
            .arg("hand-of-zeus-0.5.5-linux-x86_64")
            .status()
            .expect("tar available");
        assert!(status.success());

        let updated = apply_portable_tar_archive(&archive, &target_dir, "zeus", false).unwrap();
        assert_eq!(updated, vec!["zeus", "zeus-headless"]);
        assert_eq!(fs::read(target_dir.join("zeus")).unwrap(), b"new-zeus");
        assert_eq!(
            fs::read(target_dir.join("zeus-headless")).unwrap(),
            b"new-headless"
        );
        assert!(!target_dir.join("zeus-stub").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(target_dir.join("zeus"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111);
        }
    }
}
