#![forbid(unsafe_code)]
//! Pure-Rust Objective-C `Block_literal_1` / `Block_descriptor_1` / `Block_byref` parser
//! for global blocks (`_NSConcreteGlobalBlock`) and stack/heap blocks (`_NSConcreteStackBlock`).

use super::{
    MetadataMemory, RuntimeMetadata, read_cstr_mem, read_u32_at, read_word_at, read_word_mem,
};
use serde::{Deserialize, Serialize};
use zeus_core::arch::Layout;

pub const BLOCK_HAS_COPY_DISPOSE: u32 = 1 << 25;
pub const BLOCK_HAS_CTOR: u32 = 1 << 26;
pub const BLOCK_IS_GLOBAL: u32 = 1 << 28;
pub const BLOCK_HAS_STRET: u32 = 1 << 29;
pub const BLOCK_HAS_SIGNATURE: u32 = 1 << 30;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcBlockCapture {
    pub offset: u64,
    pub size: u64,
    pub name: String,
    #[serde(default)]
    pub is_byref: bool,
    pub c_type: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcBlockInfo {
    pub literal_address: u64,
    pub descriptor_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoke_address: Option<u64>,
    pub size: u64,
    pub kind: String,
    #[serde(default)]
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_helper: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispose_helper: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_function: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_site: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captures: Vec<ObjcBlockCapture>,
}

#[derive(Clone, Debug)]
pub struct ParsedBlockDescriptor {
    pub size: u64,
    pub copy_helper: Option<u64>,
    pub dispose_helper: Option<u64>,
    pub signature: Option<String>,
}

fn looks_like_objc_block_signature(sig: &str) -> bool {
    let s = sig.trim();
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    let first = s.as_bytes()[0];
    let valid_start = matches!(
        first,
        b'v' | b'B'
            | b'c'
            | b'C'
            | b's'
            | b'S'
            | b'i'
            | b'I'
            | b'l'
            | b'L'
            | b'q'
            | b'Q'
            | b'f'
            | b'd'
            | b'D'
            | b'@'
            | b'#'
            | b':'
            | b'*'
            | b'^'
            | b'{'
            | b'('
            | b'r'
            | b'n'
            | b'N'
            | b'o'
            | b'O'
            | b'R'
            | b'V'
    );
    valid_start && (s.contains("@?") || s.contains("@0"))
}

/// Validate and parse a `Block_descriptor_1` (plus optional copy/dispose helpers and signature)
/// at `desc_va`. When `flags_hint` is `Some(0)` (e.g. a stack block whose `flags` register
/// wasn't statically folded), probes both copy/dispose (+0x20) and plain (+0x10) signature slots.
pub fn parse_block_descriptor(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    desc_va: u64,
    flags_hint: Option<u32>,
) -> Option<ParsedBlockDescriptor> {
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    if ptr_size != 8 {
        return None;
    }
    let reserved = read_word_mem(mem, desc_va, 8, layout.endian)?;
    let size = read_word_mem(mem, desc_va + 8, 8, layout.endian)?;
    if reserved != 0 || !(32..=4096).contains(&size) {
        return None;
    }

    let flags = flags_hint.unwrap_or(0);
    let has_copy_dispose = (flags & BLOCK_HAS_COPY_DISPOSE) != 0;
    let has_sig = (flags & BLOCK_HAS_SIGNATURE) != 0;

    let read_exec = |slot: u64| -> Option<u64> {
        let raw = read_word_mem(mem, slot, 8, layout.endian)?;
        mem.decode_pointer(raw, slot)
            .filter(|&va| mem.is_executable(va))
    };
    let read_sig = |slot: u64| -> Option<String> {
        let raw = read_word_mem(mem, slot, 8, layout.endian)?;
        let va = mem.decode_pointer(raw, slot)?;
        read_cstr_mem(mem, va, 256).filter(|s| looks_like_objc_block_signature(s))
    };

    let (copy_helper, dispose_helper, signature) = if has_copy_dispose {
        let copy = read_exec(desc_va + 16);
        let dispose = read_exec(desc_va + 24);
        let sig = if has_sig || flags_hint.is_none() {
            read_sig(desc_va + 32)
        } else {
            None
        };
        (copy, dispose, sig)
    } else if flags_hint.is_some_and(|f| f != 0) {
        let sig = if has_sig {
            read_sig(desc_va + 16)
        } else {
            None
        };
        (None, None, sig)
    } else {
        // Probe: either copy/dispose helpers exist at +0x10/+0x18 (signature at +0x20),
        // or signature is directly at +0x10.
        let copy = read_exec(desc_va + 16);
        let dispose = read_exec(desc_va + 24);
        if copy.is_some() || dispose.is_some() {
            let sig = read_sig(desc_va + 32);
            (copy, dispose, sig)
        } else {
            let sig = read_sig(desc_va + 16);
            (None, None, sig)
        }
    };

    Some(ParsedBlockDescriptor {
        size,
        copy_helper,
        dispose_helper,
        signature,
    })
}

pub fn synthesize_default_captures(size: u64, ptr_size: u64) -> Vec<ObjcBlockCapture> {
    let header_end = ptr_size.saturating_mul(4); // 32 bytes on 64-bit
    let mut captures = Vec::new();
    let mut off = header_end;
    let step = ptr_size.max(4);
    let mut idx = 0usize;
    while off + 4 <= size && captures.len() < 64 {
        let cap_sz = if off + step <= size { step } else { 4 };
        let c_type = if cap_sz == 8 {
            "uint64_t".to_owned()
        } else {
            "uint32_t".to_owned()
        };
        captures.push(ObjcBlockCapture {
            offset: off,
            size: cap_sz,
            name: format!("capture_{idx}"),
            is_byref: false,
            c_type,
        });
        off += cap_sz;
        idx += 1;
    }
    captures
}

pub(super) fn extract_global_blocks(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    meta: &mut RuntimeMetadata,
) {
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    if ptr_size != 8 || layout.format != "Mach-O" {
        return;
    }
    for sec in layout
        .sections
        .iter()
        .filter(|s| (s.group == "__DATA" || s.group == "__DATA_CONST") && !s.executable)
    {
        let scan_len = sec.backed_size().min(128 * 1024);
        if scan_len < 32 {
            continue;
        }
        let Some(sec_bytes) = mem.read_va(sec.address, scan_len) else {
            continue;
        };
        for off in (0..=scan_len - 32).step_by(8) {
            let lit_va = sec.address + off as u64;
            let flags = read_u32_at(&sec_bytes, off + 8, layout.endian).unwrap_or(0);
            let reserved = read_u32_at(&sec_bytes, off + 12, layout.endian).unwrap_or(1);
            if reserved != 0 || (flags & BLOCK_IS_GLOBAL) == 0 {
                continue;
            }
            let Some(invoke_raw) = read_word_at(&sec_bytes, off + 16, 8, layout.endian) else {
                continue;
            };
            let Some(invoke_va) = mem.decode_pointer(invoke_raw, lit_va + 16) else {
                continue;
            };
            if !mem.is_executable(invoke_va) {
                continue;
            }
            let Some(desc_raw) = read_word_at(&sec_bytes, off + 24, 8, layout.endian) else {
                continue;
            };
            let Some(desc_va) = mem.decode_pointer(desc_raw, lit_va + 24) else {
                continue;
            };
            if let Some(desc) = parse_block_descriptor(mem, layout, desc_va, Some(flags)) {
                let captures = synthesize_default_captures(desc.size, 8);
                meta.objc_blocks.push(ObjcBlockInfo {
                    literal_address: lit_va,
                    descriptor_address: desc_va,
                    invoke_address: Some(invoke_va),
                    size: desc.size,
                    kind: "global_block".into(),
                    flags,
                    copy_helper: desc.copy_helper,
                    dispose_helper: desc.dispose_helper,
                    signature: desc.signature,
                    caller_function: None,
                    caller_site: None,
                    captures,
                });
                if meta.objc_blocks.len() >= 256 {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::extract_runtime_metadata;
    use zeus_core::arch::{Architecture, Endian, Section};

    #[test]
    fn extracts_global_block_with_signature_and_descriptor() {
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_1000,
                size: 0x100,
                offset: 0x0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__cstring".into(),
                address: 0x1_0000_2000,
                size: 0x100,
                offset: 0x100,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__const".into(),
                address: 0x1_0000_3000,
                size: 0x100,
                offset: 0x200,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
        ];

        blob[0x100..0x10C].copy_from_slice(b"q24@?0q8q16\0");
        // Global block literal at 0x1_0000_3000 (file 0x200): flags = BLOCK_IS_GLOBAL | BLOCK_HAS_SIGNATURE
        let flags = BLOCK_IS_GLOBAL | BLOCK_HAS_SIGNATURE;
        blob[0x208..0x20C].copy_from_slice(&flags.to_le_bytes());
        blob[0x210..0x218].copy_from_slice(&0x1_0000_1040_u64.to_le_bytes()); // invoke
        blob[0x218..0x220].copy_from_slice(&0x1_0000_3040_u64.to_le_bytes()); // descriptor
        // Descriptor at 0x1_0000_3040 (file 0x240): reserved=0, size=32, signature=0x1_0000_2000
        blob[0x248..0x250].copy_from_slice(&32_u64.to_le_bytes());
        blob[0x250..0x258].copy_from_slice(&0x1_0000_2000_u64.to_le_bytes());

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.objc_blocks.len(), 1);
        let blk = &meta.objc_blocks[0];
        assert_eq!(blk.kind, "global_block");
        assert_eq!(blk.invoke_address, Some(0x1_0000_1040));
        assert_eq!(blk.signature.as_deref(), Some("q24@?0q8q16"));
    }
}
