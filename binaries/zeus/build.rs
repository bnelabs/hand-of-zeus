use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../assets/hand-of-zeus.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let ico_path = manifest_dir.join("../../assets/hand-of-zeus.ico");
    let Ok(ico_abs) = fs::canonicalize(&ico_path) else {
        println!(
            "cargo:warning=Missing Windows icon at {}; skipping resource embedding",
            ico_path.display()
        );
        return;
    };

    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    let rc_path = out_dir.join("zeus.rc");
    let res_path = out_dir.join("zeus.res");

    // Strip extended-length \\?\ prefix if canonicalize added it so rc.exe handles the path cleanly.
    let ico_str = ico_abs.to_string_lossy();
    let ico_clean = ico_str.strip_prefix(r"\\?\").unwrap_or(&ico_str);
    let escaped = ico_clean.replace('\\', "\\\\");
    let rc_body = format!("1 ICON \"{escaped}\"\n");
    if fs::write(&rc_path, rc_body).is_err() {
        return;
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if compile_resource(&rc_path, &res_path, &target_arch) && res_path.exists() {
        println!("cargo:rustc-link-arg-bin=zeus={}", res_path.display());
    } else {
        println!(
            "cargo:warning=No Windows resource compiler (rc.exe/llvm-rc/windres) found; zeus.exe will not embed icon"
        );
    }
}

fn compile_resource(rc_path: &Path, res_path: &Path, target_arch: &str) -> bool {
    if let Some(rc_exe) = find_windows_kit_rc(target_arch)
        && Command::new(rc_exe)
            .args(["/nologo", "/fo"])
            .arg(res_path)
            .arg(rc_path)
            .status()
            .is_ok_and(|s| s.success())
    {
        return true;
    }

    for candidate in ["rc.exe", "rc", "llvm-rc"] {
        if Command::new(candidate)
            .arg("/fo")
            .arg(res_path)
            .arg(rc_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            return true;
        }
    }

    let windres = match target_arch {
        "aarch64" => "aarch64-w64-mingw32-windres",
        _ => "x86_64-w64-mingw32-windres",
    };
    for candidate in [windres, "windres"] {
        if Command::new(candidate)
            .arg(rc_path)
            .args(["-O", "coff", "-o"])
            .arg(res_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            return true;
        }
    }

    false
}

fn find_windows_kit_rc(target_arch: &str) -> Option<PathBuf> {
    let arch_dir = if target_arch == "aarch64" {
        "arm64"
    } else {
        "x64"
    };
    for root in [
        env::var_os("WindowsSdkDir"),
        env::var_os("ProgramFiles(x86)").map(|p| PathBuf::from(p).join("Windows Kits/10").into()),
        env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join("Windows Kits/10").into()),
    ]
    .into_iter()
    .flatten()
    {
        let bin_root = PathBuf::from(root).join("bin");
        let Ok(entries) = fs::read_dir(&bin_root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let candidate = ver.join(arch_dir).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let fallback = bin_root.join(arch_dir).join("rc.exe");
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    None
}
