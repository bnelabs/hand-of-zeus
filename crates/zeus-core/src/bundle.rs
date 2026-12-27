#![forbid(unsafe_code)]
//! macOS bundle directory resolver (`.app`, `.framework`, `.kext`, `.xpc`, `.appex`, `.bundle`, etc.).
//!
//! Resolves bundle directories transparently to their inner Mach-O executable by reading
//! `Info.plist` (`CFBundleExecutable`, supporting both XML and `bplist00` binary plists) with
//! safe fallback scanning in `Contents/MacOS/` and `Versions/Current/`.

use std::{
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
};

const BUNDLE_EXTENSIONS: &[&str] = &[
    "app",
    "framework",
    "kext",
    "xpc",
    "appex",
    "bundle",
    "plugin",
    "saver",
    "qlgenerator",
    "prefpane",
    "driver",
    "dext",
    "systemextension",
];

const INFO_PLIST_CANDIDATES: &[&str] = &[
    "Contents/Info.plist",
    "Versions/Current/Resources/Info.plist",
    "Resources/Info.plist",
    "Info.plist",
];

const MAX_PLIST_BYTES: u64 = 4 * 1024 * 1024;

/// Returns `true` if `path` looks like a macOS bundle directory based on its extension.
pub fn is_bundle_dir(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    BUNDLE_EXTENSIONS.contains(&lower.as_str())
        && fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Resolve a macOS bundle directory to its inner executable regular file.
///
/// Returns `None` if `path` is not a bundle directory or no valid inner executable is found.
pub fn resolve_bundle_executable(path: &Path) -> Option<PathBuf> {
    if !is_bundle_dir(path) {
        return None;
    }

    // 1. Try Info.plist -> CFBundleExecutable
    for rel in INFO_PLIST_CANDIDATES {
        let plist_path = path.join(rel);
        if let Some(exec_name) = read_plist_bundle_executable(&plist_path)
            && is_safe_exec_name(&exec_name)
        {
            for cand in [
                path.join("Contents/MacOS").join(&exec_name),
                path.join("Versions/Current").join(&exec_name),
                path.join(&exec_name),
            ] {
                if fs::metadata(&cand).is_ok_and(|m| m.is_file()) {
                    return Some(cand);
                }
            }
        }
    }

    // 2. Fallback to bundle stem match
    if let Some(stem) = path.file_stem() {
        for cand in [
            path.join("Contents/MacOS").join(stem),
            path.join("Versions/Current").join(stem),
            path.join(stem),
        ] {
            if fs::metadata(&cand).is_ok_and(|m| m.is_file()) {
                return Some(cand);
            }
        }
    }

    // 3. Fallback scan for Mach-O files in Contents/MacOS and Versions/Current
    let stem_str = path.file_stem().and_then(|s| s.to_str());
    let mut best: Option<(bool, u64, PathBuf)> = None;
    for dir_rel in ["Contents/MacOS", "Versions/Current"] {
        let dir = path.join(dir_rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = fs::metadata(&entry_path) else {
                continue;
            };
            if !meta.is_file() || !starts_with_macho_magic(&entry_path) {
                continue;
            }
            let stem_match = stem_str.is_some_and(|s| {
                entry_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == s)
            });
            let candidate = (stem_match, meta.len(), entry_path);
            let replace = match &best {
                None => true,
                Some((best_match, best_len, _)) => {
                    (candidate.0 && !*best_match)
                        || (candidate.0 == *best_match && candidate.1 > *best_len)
                }
            };
            if replace {
                best = Some(candidate);
            }
        }
    }
    best.map(|(_, _, p)| p)
}

/// Resolve an input path to a regular file, transparently unwrapping macOS bundle directories.
pub fn resolve_input_path(path: &Path) -> Result<PathBuf, String> {
    let meta =
        fs::metadata(path).map_err(|error| format!("Could not read file information. {error}"))?;
    if meta.is_file() {
        return Ok(path.to_path_buf());
    }
    if meta.is_dir() && is_bundle_dir(path) {
        return resolve_bundle_executable(path).ok_or_else(|| {
            format!(
                "Could not locate an executable inside bundle {}.",
                path.display()
            )
        });
    }
    Err(
        "Select a regular file or macOS bundle (.app, .framework, .kext, .xpc, .appex, .bundle)."
            .into(),
    )
}

fn is_safe_exec_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return false;
    }
    let mut comps = Path::new(trimmed).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn starts_with_macho_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    )
}

fn read_plist_bundle_executable(plist_path: &Path) -> Option<String> {
    let meta = fs::metadata(plist_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PLIST_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::open(plist_path)
        .ok()?
        .take(MAX_PLIST_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.starts_with(b"bplist00") {
        parse_bplist_string_key(&bytes, "CFBundleExecutable")
    } else {
        let text = std::str::from_utf8(&bytes).ok()?;
        parse_xml_plist_string_key(text, "CFBundleExecutable")
    }
}

fn parse_xml_plist_string_key(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = xml.find(&needle)? + needle.len();
    let rest = xml.get(start..)?.trim_start();
    let after_open = rest.strip_prefix("<string>")?;
    let end = after_open.find("</string>")?;
    let raw = after_open.get(..end)?.trim();
    Some(unescape_xml(raw))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Minimal bounds-checked parser for `bplist00` root dictionary string entries.
fn parse_bplist_string_key(data: &[u8], target_key: &str) -> Option<String> {
    if data.len() < 40 || !data.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &data[data.len() - 32..];
    let offset_int_size = usize::from(trailer[6]);
    let object_ref_size = usize::from(trailer[7]);
    let num_objects = usize::try_from(read_be_u64(&trailer[8..16])?).ok()?;
    let top_object = usize::try_from(read_be_u64(&trailer[16..24])?).ok()?;
    let offset_table_offset = usize::try_from(read_be_u64(&trailer[24..32])?).ok()?;

    if offset_int_size == 0
        || offset_int_size > 8
        || object_ref_size == 0
        || object_ref_size > 8
        || num_objects == 0
        || top_object >= num_objects
    {
        return None;
    }
    let table_len = num_objects.checked_mul(offset_int_size)?;
    let table_end = offset_table_offset.checked_add(table_len)?;
    if table_end > data.len() - 32 {
        return None;
    }

    let get_offset = |idx: usize| -> Option<usize> {
        if idx >= num_objects {
            return None;
        }
        let pos = offset_table_offset.checked_add(idx.checked_mul(offset_int_size)?)?;
        let end = pos.checked_add(offset_int_size)?;
        let val = read_be_uint(data.get(pos..end)?)?;
        let off = usize::try_from(val).ok()?;
        (off < offset_table_offset).then_some(off)
    };

    let read_string = |idx: usize| -> Option<String> {
        let off = get_offset(idx)?;
        let marker = *data.get(off)?;
        let kind = marker >> 4;
        if kind != 0x5 && kind != 0x6 {
            return None;
        }
        let (count, payload_off) = read_bplist_length(data, off, offset_table_offset)?;
        if kind == 0x5 {
            let end = payload_off.checked_add(count)?;
            let slice = data.get(payload_off..end)?;
            if end > offset_table_offset {
                return None;
            }
            std::str::from_utf8(slice).ok().map(str::to_owned)
        } else {
            let byte_len = count.checked_mul(2)?;
            let end = payload_off.checked_add(byte_len)?;
            if end > offset_table_offset {
                return None;
            }
            let slice = data.get(payload_off..end)?;
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16(&units).ok()
        }
    };

    let root_off = get_offset(top_object)?;
    let root_marker = *data.get(root_off)?;
    if (root_marker >> 4) != 0xD {
        return None;
    }
    let (count, entries_off) = read_bplist_length(data, root_off, offset_table_offset)?;
    let keys_bytes = count.checked_mul(object_ref_size)?;
    let vals_off = entries_off.checked_add(keys_bytes)?;
    let vals_end = vals_off.checked_add(keys_bytes)?;
    if vals_end > offset_table_offset {
        return None;
    }

    for i in 0..count {
        let k_pos = entries_off.checked_add(i.checked_mul(object_ref_size)?)?;
        let v_pos = vals_off.checked_add(i.checked_mul(object_ref_size)?)?;
        let k_ref =
            usize::try_from(read_be_uint(data.get(k_pos..k_pos + object_ref_size)?)?).ok()?;
        let v_ref =
            usize::try_from(read_be_uint(data.get(v_pos..v_pos + object_ref_size)?)?).ok()?;
        if read_string(k_ref).as_deref() == Some(target_key) {
            return read_string(v_ref);
        }
    }
    None
}

fn read_bplist_length(data: &[u8], off: usize, limit: usize) -> Option<(usize, usize)> {
    let marker = *data.get(off)?;
    let low = marker & 0x0F;
    if low != 0x0F {
        return Some((usize::from(low), off.checked_add(1)?));
    }
    let int_off = off.checked_add(1)?;
    let int_marker = *data.get(int_off)?;
    if (int_marker >> 4) != 0x1 {
        return None;
    }
    let int_bytes = 1usize.checked_shl(u32::from(int_marker & 0x0F))?;
    if int_bytes > 8 {
        return None;
    }
    let start = int_off.checked_add(1)?;
    let end = start.checked_add(int_bytes)?;
    if end > limit {
        return None;
    }
    let val = usize::try_from(read_be_uint(data.get(start..end)?)?).ok()?;
    Some((val, end))
}

fn read_be_u64(slice: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn read_be_uint(slice: &[u8]) -> Option<u64> {
    if slice.is_empty() || slice.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_bplist_dict(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Vec::from(*b"bplist00");
        let mut offsets = Vec::new();
        let n_entries = entries.len();
        let n_objs = 1 + n_entries * 2;
        offsets.push(buf.len());
        buf.push(0xD0 | (n_entries as u8));
        for i in 0..n_entries {
            buf.push((1 + i * 2) as u8);
        }
        for i in 0..n_entries {
            buf.push((2 + i * 2) as u8);
        }
        for (k, v) in entries {
            for s in [k, v] {
                offsets.push(buf.len());
                buf.push(0x50 | (s.len() as u8));
                buf.extend_from_slice(s.as_bytes());
            }
        }
        let table_off = buf.len() as u64;
        for off in &offsets {
            buf.push(*off as u8);
        }
        assert_eq!(offsets.len(), n_objs);
        buf.extend_from_slice(&[0u8; 6]);
        buf.push(1); // offset_int_size
        buf.push(1); // object_ref_size
        buf.extend_from_slice(&(n_objs as u64).to_be_bytes());
        buf.extend_from_slice(&0u64.to_be_bytes()); // top_object
        buf.extend_from_slice(&table_off.to_be_bytes());
        buf
    }

    #[test]
    fn resolves_xml_plist_app_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Hush.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key>
  <string>HushHelper</string>
</dict></plist>"#,
        )
        .unwrap();
        let bin = app.join("Contents/MacOS/HushHelper");
        fs::write(&bin, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();
        assert_eq!(resolve_bundle_executable(&app), Some(bin.clone()));
        assert_eq!(resolve_input_path(&app).unwrap(), bin);
    }

    #[test]
    fn resolves_bplist00_app_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Sample.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        let plist = build_bplist_dict(&[
            ("CFBundleIdentifier", "com.example.sample"),
            ("CFBundleExecutable", "SampleBin"),
        ]);
        fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        let bin = app.join("Contents/MacOS/SampleBin");
        fs::write(&bin, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();
        assert_eq!(resolve_bundle_executable(&app), Some(bin));
    }

    #[test]
    fn resolves_framework_bundle_with_versions_current() {
        let dir = tempfile::tempdir().unwrap();
        let fw = dir.path().join("CoreDemo.framework");
        fs::create_dir_all(fw.join("Versions/Current/Resources")).unwrap();
        fs::write(
            fw.join("Versions/Current/Resources/Info.plist"),
            "<dict><key>CFBundleExecutable</key><string>CoreDemo</string></dict>",
        )
        .unwrap();
        let bin = fw.join("Versions/Current/CoreDemo");
        fs::write(&bin, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();
        assert_eq!(resolve_bundle_executable(&fw), Some(bin));
    }

    #[test]
    fn fallback_scans_macho_when_plist_missing() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Fallback.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(app.join("Contents/MacOS/readme.txt"), b"not macho").unwrap();
        let bin = app.join("Contents/MacOS/ActualMachO");
        fs::write(&bin, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).unwrap();
        assert_eq!(resolve_bundle_executable(&app), Some(bin));
    }

    #[test]
    fn rejects_traversal_and_plain_directories() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("secret");
        fs::write(&outside, b"nope").unwrap();

        let app = dir.path().join("Evil.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            "<dict><key>CFBundleExecutable</key><string>../../../secret</string></dict>",
        )
        .unwrap();
        assert_eq!(resolve_bundle_executable(&app), None);

        let plain_dir = dir.path().join("not-a-bundle");
        fs::create_dir_all(&plain_dir).unwrap();
        assert_eq!(resolve_bundle_executable(&plain_dir), None);
        assert!(resolve_input_path(&plain_dir).is_err());
    }
}
