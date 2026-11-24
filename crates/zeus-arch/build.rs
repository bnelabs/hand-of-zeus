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
    let found = library_dirs.into_iter().flatten().find_map(|dir| {
        [dir.join("libcapstone.a"), dir.join("capstone.lib")]
            .into_iter()
            .find(|file| file.is_file())
            .map(|archive| (dir, archive))
    });
    if let Some((dir, archive)) = found {
        println!("cargo:rerun-if-changed={}", archive.display());
        println!("cargo:rustc-link-search=native={}", dir.display());
        println!("cargo:rustc-link-lib=static=capstone");
        return;
    }
    panic!(
        "Install the Capstone 5 development library or set CAPSTONE_LIB_DIR to its static library folder."
    );
}
