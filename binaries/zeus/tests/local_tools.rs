use serde_json::Value;
use std::{ffi::OsStr, fs, process::Command};
mod support;

fn run(args: &[&OsStr]) -> Value {
    let result = Command::new(support::ZEUS_CLI)
        .env_clear()
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn wasm_exports_use_original_file_offsets_without_an_external_engine() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("sample.wasm");
    let bytes = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x02\x0d\x01\x03env\x05print\0\0\x07\x07\x01\x03run\0\0";
    fs::write(&path, bytes).unwrap();
    let summary = run(&[OsStr::new("inspect"), path.as_os_str()]);
    assert_eq!(summary["format"], "WebAssembly");
    assert_eq!(summary["contents"]["indexed_entries"], 5);
    assert_eq!(summary["artifact"]["mapping"]["mode"], "contents");
    assert!(summary["firmware"].is_null());
    let page = run(&[
        OsStr::new("tool"),
        OsStr::new("zeus_artifact"),
        OsStr::new("--args"),
        OsStr::new(r#"{"query":"run"}"#),
        path.as_os_str(),
    ]);
    assert_eq!(page["artifact"]["sha256"], summary["artifact"]["sha256"]);
    assert_eq!(page["items"][0]["name"], "run");
    assert_eq!(page["items"][0]["kind"], "Export");
    let offset = page["items"][0]["file_offset"].as_u64().unwrap() as usize;
    assert_eq!(&bytes[offset..offset + 4], b"\x03run");
}

#[test]
fn comparison_preserves_changed_ranges_and_file_tails() {
    let folder = tempfile::tempdir().unwrap();
    let before = folder.path().join("before.bin");
    let after = folder.path().join("after.bin");
    fs::write(&before, b"AAAAzzA").unwrap();
    fs::write(&after, b"ABAAzzBcc").unwrap();
    let result = run(&[OsStr::new("compare"), before.as_os_str(), after.as_os_str()]);
    assert_eq!(result["changed_positions"], 4);
    assert_eq!(
        result["ranges"],
        serde_json::json!([
            {"offset": 1, "before_size": 1, "after_size": 1},
            {"offset": 6, "before_size": 1, "after_size": 3}
        ])
    );
    assert_ne!(result["before"]["sha256"], result["after"]["sha256"]);
}
