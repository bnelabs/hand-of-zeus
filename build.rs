use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=CAPSTONE_LIB_DIR");
    let pkg_config = Command::new("pkg-config")
        .args(["--variable=libdir", "capstone"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()));
    let library_dirs = [
        env::var_os("CAPSTONE_LIB_DIR").map(PathBuf::from),
        pkg_config,
        Some(PathBuf::from("/opt/homebrew/opt/capstone/lib")),
        Some(PathBuf::from("/usr/local/opt/capstone/lib")),
    ];
    let archive = library_dirs
        .into_iter()
        .flatten()
        .flat_map(|dir| [dir.join("libcapstone.a"), dir.join("capstone.lib")])
        .find(|file| file.is_file());
    if let Some(archive) = archive {
        // Pass the archive itself so a shared library beside it cannot take precedence.
        println!("cargo:rerun-if-changed={}", archive.display());
        println!("cargo:rustc-link-arg={}", archive.display());
        return;
    }
    panic!(
        "Install the Capstone 5 development library or set CAPSTONE_LIB_DIR to its static library folder."
    );
}
