//! Recursive multi-layer firmware extraction engine (pure Rust)
//! with SHA-256 cycle detection and zip-bomb budget guards.

use crate::{
    Kind, Report,
    decompress::{self, Compression},
    fs,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeus_core::sha256_hex;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionNode {
    pub path: String,
    pub kind: String,
    pub source_offset: usize,
    pub size: usize,
    pub sha256: String,
    pub depth: usize,
    pub children: Vec<ExtractionNode>,
    #[serde(skip)]
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionTree {
    pub root: ExtractionNode,
    pub total_nodes: usize,
    pub total_extracted_bytes: usize,
    pub budget_reached: bool,
}

/// Recursively scan and unpack nested firmware containers (U-Boot, gzip/zlib/xz/zstd/bzip2/lz4,
/// CPIO, TAR, SquashFS, embedded ELF/PE/Mach-O) into an in-memory Virtual Extraction Tree.
pub fn extract_recursive(
    root_name: impl Into<String>,
    bytes: &[u8],
    max_depth: usize,
    max_total_bytes: usize,
) -> ExtractionTree {
    let mut seen_hashes = BTreeSet::new();
    let root_hash = sha256_hex(bytes);
    seen_hashes.insert(root_hash.clone());
    let mut state = Budget {
        max_depth: max_depth.min(8),
        max_total_bytes,
        used_bytes: 0,
        total_nodes: 1,
        budget_reached: false,
        seen_hashes,
    };

    let mut root = ExtractionNode {
        path: root_name.into(),
        kind: "Firmware image".into(),
        source_offset: 0,
        size: bytes.len(),
        sha256: root_hash,
        depth: 0,
        children: Vec::new(),
        payload: Vec::new(),
    };
    expand_into(&mut root, bytes, &mut state);

    ExtractionTree {
        root,
        total_nodes: state.total_nodes,
        total_extracted_bytes: state.used_bytes,
        budget_reached: state.budget_reached,
    }
}

struct Budget {
    max_depth: usize,
    max_total_bytes: usize,
    used_bytes: usize,
    total_nodes: usize,
    budget_reached: bool,
    seen_hashes: BTreeSet<String>,
}

impl Budget {
    fn remaining(&self) -> usize {
        self.max_total_bytes.saturating_sub(self.used_bytes)
    }

    fn claim(&mut self, len: usize) -> bool {
        if self.used_bytes.saturating_add(len) > self.max_total_bytes {
            self.budget_reached = true;
            return false;
        }
        self.used_bytes += len;
        self.total_nodes += 1;
        true
    }
}

fn expand_into(parent: &mut ExtractionNode, bytes: &[u8], budget: &mut Budget) {
    if parent.depth >= budget.max_depth || budget.budget_reached || bytes.is_empty() {
        return;
    }

    // 1. Direct compressed stream at offset 0
    if let Some(codec) = Compression::detect(bytes)
        && let Ok(expanded) =
            decompress::decompress(codec, bytes, budget.remaining().min(32 * 1024 * 1024))
        && !expanded.is_empty()
    {
        add_child(
            parent,
            format!("{}/payload.{}", parent.path, codec.label()),
            format!("Decompressed {}", codec.label()),
            0,
            expanded,
            budget,
        );
        return;
    }

    // 2. Direct archive / filesystem at offset 0 (CPIO, TAR, SquashFS)
    if let Ok(entries) = fs::parse_cpio_newc(bytes, 512, budget.remaining()) {
        attach_fs_entries(parent, "CPIO", entries, budget);
        return;
    }
    if let Ok(entries) = fs::parse_tar(bytes, 512, budget.remaining()) {
        attach_fs_entries(parent, "TAR", entries, budget);
        return;
    }
    if (bytes.starts_with(b"hsqs") || bytes.starts_with(b"sqsh"))
        && let Ok(entries) = fs::parse_squashfs(bytes, 512, budget.remaining())
    {
        attach_fs_entries(parent, "SquashFS", entries, budget);
        return;
    }
    if let Ok(entries) = fs::parse_fat(bytes, 512, budget.remaining()) {
        attach_fs_entries(parent, "FAT", entries, budget);
        return;
    }
    if let Ok(entries) = fs::parse_ext(bytes, 512, budget.remaining()) {
        attach_fs_entries(parent, "EXT", entries, budget);
        return;
    }
    if let Ok(entries) = fs::parse_uefi_ffs(bytes, 512, budget.remaining()) {
        attach_fs_entries(parent, "UEFI FFS", entries, budget);
        return;
    }
    if bytes.starts_with(b"-rom1fs-")
        && let Ok(entries) = fs::parse_romfs(bytes, 512, budget.remaining())
    {
        attach_fs_entries(parent, "RomFS", entries, budget);
        return;
    }
    if bytes.starts_with(b"ANDROID!")
        && let Ok(entries) = fs::parse_android_bootimg(bytes, budget.remaining())
    {
        attach_fs_entries(parent, "Android bootimg", entries, budget);
        return;
    }
    if bytes.starts_with(b"\x3a\xff\x26\xed")
        && let Ok(unsparsed) =
            fs::parse_android_sparse(bytes, budget.remaining().min(32 * 1024 * 1024))
        && !unsparsed.is_empty()
    {
        add_child(
            parent,
            format!("{}/raw_image.img", parent.path),
            "Unsparsed Android image".into(),
            0,
            unsparsed,
            budget,
        );
        return;
    }
    if (bytes.starts_with(b"\x45\x3d\xcd\x28") || bytes.starts_with(b"\x28\xcd\x3d\x45"))
        && let Ok(entries) = fs::parse_cramfs(bytes, 512, budget.remaining())
    {
        attach_fs_entries(parent, "CramFS", entries, budget);
        return;
    }
    if (bytes.starts_with(b"\x85\x19") || bytes.starts_with(b"\x19\x85"))
        && let Ok(entries) = fs::parse_jffs2(bytes, 512, budget.remaining())
        && !entries.is_empty()
    {
        attach_fs_entries(parent, "JFFS2", entries, budget);
        return;
    }
    if (bytes.starts_with(b"\xeb\x7e\xff\x00") || bytes.starts_with(b"imagefs\0"))
        && let Ok(entries) = fs::parse_qnx_ifs_entries(bytes, 512, budget.remaining())
        && !entries.is_empty()
    {
        attach_fs_entries(parent, "QNX IFS", entries, budget);
        return;
    }
    if let Ok(entries) = fs::parse_qnx6fs_entries(bytes, 512, budget.remaining())
        && !entries.is_empty()
    {
        attach_fs_entries(parent, "QNX6FS", entries, budget);
        return;
    }
    if bytes.len() >= 1152
        && bytes[1024..1028] == [0xE2, 0xE1, 0xF5, 0xE0]
        && let Ok(entries) = fs::parse_erofs_entries(bytes, 512, budget.remaining())
        && !entries.is_empty()
    {
        attach_fs_entries(parent, "EROFS", entries, budget);
        return;
    }

    // 3. Scan for embedded regions inside container/image
    let report = Report::scan(bytes);
    for (idx, region) in report.regions.iter().enumerate() {
        if budget.budget_reached {
            break;
        }
        match region.kind {
            Kind::UBoot => {
                if let Some(range) = region.sized_range()
                    && range.len() > 64
                {
                    let payload = bytes[range.start + 64..range.end].to_vec();
                    add_child(
                        parent,
                        format!("{}/uboot_{idx}_0x{:x}", parent.path, region.offset),
                        "U-Boot payload".into(),
                        region.offset + 64,
                        payload,
                        budget,
                    );
                }
            }
            Kind::Gzip => {
                let src = report.gzip_source(region.offset);
                if let Ok(expanded) = decompress::decompress(
                    Compression::Gzip,
                    &bytes[src],
                    budget.remaining().min(32 * 1024 * 1024),
                ) && !expanded.is_empty()
                {
                    add_child(
                        parent,
                        format!("{}/gzip_{idx}_0x{:x}", parent.path, region.offset),
                        "Decompressed gzip".into(),
                        region.offset,
                        expanded,
                        budget,
                    );
                }
            }
            Kind::SquashFs => {
                if let Some(range) = region.sized_range()
                    && let Ok(entries) =
                        fs::parse_squashfs(&bytes[range.clone()], 512, budget.remaining())
                {
                    let mut container = ExtractionNode {
                        path: format!("{}/squashfs_{idx}_0x{:x}", parent.path, region.offset),
                        kind: "SquashFS filesystem".into(),
                        source_offset: region.offset,
                        size: range.len(),
                        sha256: sha256_hex(&bytes[range]),
                        depth: parent.depth + 1,
                        children: Vec::new(),
                        payload: Vec::new(),
                    };
                    budget.total_nodes += 1;
                    attach_fs_entries(&mut container, "SquashFS", entries, budget);
                    parent.children.push(container);
                }
            }
            Kind::Uefi => {
                if let Some(range) = region.sized_range()
                    && let Ok(entries) =
                        fs::parse_uefi_ffs(&bytes[range.clone()], 512, budget.remaining())
                {
                    let mut container = ExtractionNode {
                        path: format!("{}/uefi_{idx}_0x{:x}", parent.path, region.offset),
                        kind: "UEFI Firmware Volume".into(),
                        source_offset: region.offset,
                        size: range.len(),
                        sha256: sha256_hex(&bytes[range]),
                        depth: parent.depth + 1,
                        children: Vec::new(),
                        payload: Vec::new(),
                    };
                    budget.total_nodes += 1;
                    attach_fs_entries(&mut container, "UEFI FFS", entries, budget);
                    parent.children.push(container);
                }
            }
            Kind::Executable(fmt) => {
                if let Some(range) = region.sized_range() {
                    add_child(
                        parent,
                        format!(
                            "{}/exec_{idx}_0x{:x}.{}",
                            parent.path,
                            region.offset,
                            fmt.extension()
                        ),
                        fmt.label().into(),
                        region.offset,
                        bytes[range].to_vec(),
                        budget,
                    );
                }
            }
            Kind::Filesystem(fs_kind) => {
                let tail = &bytes[region.offset..];
                let container_path = format!("{}/fs_{idx}_0x{:x}", parent.path, region.offset);
                let mut extracted = None;
                match fs_kind {
                    "RomFS filesystem" => {
                        if let Ok(entries) = fs::parse_romfs(tail, 512, budget.remaining()) {
                            extracted = Some(("RomFS", entries));
                        }
                    }
                    "Android boot image" => {
                        if let Ok(entries) = fs::parse_android_bootimg(tail, budget.remaining()) {
                            extracted = Some(("Android bootimg", entries));
                        }
                    }
                    "CramFS filesystem" => {
                        if let Ok(entries) = fs::parse_cramfs(tail, 512, budget.remaining()) {
                            extracted = Some(("CramFS", entries));
                        }
                    }
                    "JFFS2 filesystem" => {
                        if let Ok(entries) = fs::parse_jffs2(tail, 512, budget.remaining()) {
                            extracted = Some(("JFFS2", entries));
                        }
                    }
                    "Android sparse image" => {
                        if let Ok(raw) =
                            fs::parse_android_sparse(tail, budget.remaining().min(32 * 1024 * 1024))
                            && !raw.is_empty()
                        {
                            add_child(
                                parent,
                                format!("{container_path}.raw"),
                                "Unsparsed Android image".into(),
                                region.offset,
                                raw,
                                budget,
                            );
                        }
                    }
                    "QNX IFS image" => {
                        if let Ok(entries) =
                            fs::parse_qnx_ifs_entries(tail, 512, budget.remaining())
                        {
                            extracted = Some(("QNX IFS", entries));
                        }
                    }
                    "QNX6FS filesystem" => {
                        if let Ok(entries) = fs::parse_qnx6fs_entries(tail, 512, budget.remaining())
                        {
                            extracted = Some(("QNX6FS", entries));
                        }
                    }
                    "EROFS filesystem" => {
                        if let Ok(entries) = fs::parse_erofs_entries(tail, 512, budget.remaining())
                        {
                            extracted = Some(("EROFS", entries));
                        }
                    }
                    _ => {}
                }
                if let Some((label, entries)) = extracted {
                    let mut container = ExtractionNode {
                        path: container_path,
                        kind: fs_kind.into(),
                        source_offset: region.offset,
                        size: region.length.unwrap_or(tail.len()),
                        sha256: sha256_hex(
                            &tail[..region.length.unwrap_or(tail.len()).min(tail.len())],
                        ),
                        depth: parent.depth + 1,
                        children: Vec::new(),
                        payload: Vec::new(),
                    };
                    budget.total_nodes += 1;
                    attach_fs_entries(&mut container, label, entries, budget);
                    parent.children.push(container);
                }
            }
            _ => {}
        }
    }
}

fn attach_fs_entries(
    parent: &mut ExtractionNode,
    fs_label: &str,
    entries: Vec<fs::FsEntry>,
    budget: &mut Budget,
) {
    for entry in entries {
        if entry.is_dir || entry.data.is_empty() {
            continue;
        }
        add_child(
            parent,
            format!("{}/{}", parent.path, entry.path.trim_start_matches('/')),
            format!("{fs_label} file"),
            0,
            entry.data,
            budget,
        );
    }
}

fn add_child(
    parent: &mut ExtractionNode,
    path: String,
    kind: String,
    source_offset: usize,
    payload: Vec<u8>,
    budget: &mut Budget,
) {
    let hash = sha256_hex(&payload);
    if !budget.seen_hashes.insert(hash.clone()) {
        return; // Cycle / duplicate guard
    }
    if !budget.claim(payload.len()) {
        return;
    }
    let mut node = ExtractionNode {
        path,
        kind,
        source_offset,
        size: payload.len(),
        sha256: hash,
        depth: parent.depth + 1,
        children: Vec::new(),
        payload,
    };
    let next_bytes = node.payload.clone();
    expand_into(&mut node, &next_bytes, budget);
    parent.children.push(node);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression as FlateLevel, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn matryoshka_extracts_nested_gzip_cpio_firmware_image() {
        // Construct CPIO containing `etc/shadow`, gzip-compress it, wrap with padding bytes
        let mut cpio = Vec::new();
        let name = b"etc/config.ini\0";
        let body = b"admin_url=https://device.local/api\n";
        let hdr = format!(
            "07070100000001{:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{:08x}00000000",
            0o100644u32,
            body.len(),
            name.len()
        );
        cpio.extend_from_slice(hdr.as_bytes());
        cpio.extend_from_slice(name);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
        cpio.extend_from_slice(body);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
        let trailer = b"TRAILER!!!\0";
        let thdr = format!(
            "070701000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000{:08x}00000000",
            trailer.len()
        );
        cpio.extend_from_slice(thdr.as_bytes());
        cpio.extend_from_slice(trailer);

        let mut gz = GzEncoder::new(Vec::new(), FlateLevel::default());
        gz.write_all(&cpio).unwrap();
        let mut firmware = vec![0xffu8; 128];
        firmware.extend_from_slice(&gz.finish().unwrap());

        let tree = extract_recursive("router.bin", &firmware, 4, 4 * 1024 * 1024);
        assert_eq!(tree.root.children.len(), 1);
        assert_eq!(tree.root.children[0].kind, "Decompressed gzip");
        assert_eq!(tree.root.children[0].children.len(), 1);
        assert!(
            tree.root.children[0].children[0]
                .path
                .ends_with("etc/config.ini")
        );
        assert_eq!(tree.root.children[0].children[0].payload, body);
    }
}
