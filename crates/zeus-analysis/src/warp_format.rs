#![forbid(unsafe_code)]
//! Pure-Rust HoZ native binary signature pack codec (`.zsigpack` flatbuffer-style container)
//! and RFC 4122 UUIDv5 generator.
//!
//! Note: This is Hand of Zeus's native signature pack format and is **not** wire-compatible
//! with external `.warp` files.
//!
//! Wire layout:
//! - File header: `b"WARP"` (4 B) | `version: u16` (1) | `flags: u16` (0)
//! - One or more chunks: `b"WRCK"` (4 B) | `version: u16` (1) | `chunk_type: u8` (`0` Signature, `1` Type)
//!   | `compression: u8` (`0` None, `1` Zlib, `2` Zstd raw-block framing) | `payload_len: u32` LE | `[payload bytes]`
//! - Each chunk payload (after optional decompression) is a little-endian FlatBuffers-style
//!   root `Chunk` table containing `Target { architecture, platform }` and
//!   `functions: [SignatureFunction { guid[16], symbol_name, demangled_name, prototype, block_guids, constraints }]`.

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

const WARP_MAGIC: &[u8; 4] = b"WARP";
const CHUNK_MAGIC: &[u8; 4] = b"WRCK";
const WARP_VERSION: u16 = 1;
const WARP_VERSION_V0: u16 = 0;
const CHUNK_VERSION: u16 = 1;
const MAX_CHUNK_BYTES: usize = 64 * 1024 * 1024;

/// HoZ UUIDv5 namespace for basic-block byte signatures (`0192a179-61ac-7cef-88ed-012296e9492f`).
pub const WARP_BB_NAMESPACE: [u8; 16] = [
    0x01, 0x92, 0xa1, 0x79, 0x61, 0xac, 0x7c, 0xef, 0x88, 0xed, 0x01, 0x22, 0x96, 0xe9, 0x49, 0x2f,
];

/// HoZ UUIDv5 namespace for function GUIDs (`0192a178-7a5f-7936-8653-3cbaa7d6afe7`).
pub const WARP_FN_NAMESPACE: [u8; 16] = [
    0x01, 0x92, 0xa1, 0x78, 0x7a, 0x5f, 0x79, 0x36, 0x86, 0x53, 0x3c, 0xba, 0xa7, 0xd6, 0xaf, 0xe7,
];

/// HoZ UUIDv5 namespace for constraint GUIDs (`0192a179-c238-747d-a5f4-d6502d4c236e`).
pub const WARP_CONSTRAINT_NAMESPACE: [u8; 16] = [
    0x01, 0x92, 0xa1, 0x79, 0xc2, 0x38, 0x74, 0x7d, 0xa5, 0xf4, 0xd6, 0x50, 0x2d, 0x4c, 0x23, 0x6e,
];

/// HoZ UUIDv5 namespace for tag GUIDs (`01950f50-563e-796e-b68f-1c4f01606024`).
pub const WARP_TAG_NAMESPACE: [u8; 16] = [
    0x01, 0x95, 0x0f, 0x50, 0x56, 0x3e, 0x79, 0x6e, 0xb6, 0x8f, 0x1c, 0x4f, 0x01, 0x60, 0x60, 0x24,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WarpChunkKind {
    Signature = 0,
    Type = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WarpCompression {
    None = 0,
    /// Genuine Zlib deflate compression via `flate2`.
    Zlib = 1,
    /// Note: Encoding emits RFC 8878 uncompressed raw-block Zstd frames (for `ruzstd` decode interop);
    /// decoding accepts any valid Zstd stream via `ruzstd`. Use `Zlib` for actual compression.
    Zstd = 2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpTarget {
    pub architecture: String,
    pub platform: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpConstraint {
    pub guid: [u8; 16],
    pub offset: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpSignatureFunction {
    pub guid: [u8; 16],
    pub symbol_name: String,
    pub demangled_name: String,
    pub prototype: String,
    pub block_guids: Vec<[u8; 16]>,
    pub constraints: Vec<WarpConstraint>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpChunk {
    pub kind: WarpChunkKind,
    pub compression: WarpCompression,
    pub target: WarpTarget,
    pub functions: Vec<WarpSignatureFunction>,
    pub types_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WarpFile {
    pub version: u16,
    pub flags: u16,
    pub chunks: Vec<WarpChunk>,
}

/// Pure-Rust RFC 3174 SHA-1 digest used exclusively for RFC 4122 UUIDv5 WARP GUID derivation.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (slot, word_bytes) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute an RFC 4122 Version 5 (SHA-1) UUID from a 16-byte namespace and payload bytes.
pub fn uuid_v5(namespace: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(16 + data.len());
    buf.extend_from_slice(namespace);
    buf.extend_from_slice(data);
    let hash = sha1_digest(&buf);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&hash[..16]);
    uuid[6] = (uuid[6] & 0x0F) | 0x50; // Version 5
    uuid[8] = (uuid[8] & 0x3F) | 0x80; // RFC 4122 variant
    uuid
}

/// Format a 16-byte UUID as lowercase canonical hyphenated string.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Pure-Rust backward-growing little-endian FlatBuffers builder (standard forward `uoffset`s).
struct FlatBufBuilder {
    buf: Vec<u8>,
    head: usize,
}

impl FlatBufBuilder {
    fn new() -> Self {
        let cap = 4096;
        Self {
            buf: vec![0u8; cap],
            head: cap,
        }
    }

    #[inline]
    fn offset(&self) -> u32 {
        (self.buf.len() - self.head) as u32
    }

    fn ensure_space(&mut self, needed: usize) {
        if self.head < needed {
            let old_len = self.buf.len();
            let used = old_len - self.head;
            let grow = (old_len.max(needed)).next_power_of_two();
            let new_len = old_len + grow;
            let mut next = vec![0u8; new_len];
            next[new_len - used..].copy_from_slice(&self.buf[self.head..]);
            self.head = new_len - used;
            self.buf = next;
        }
    }

    fn prep(&mut self, align: usize, additional: usize) {
        let cur = (self.buf.len() - self.head) + additional;
        let pad = (align - (cur % align)) % align;
        self.ensure_space(additional + pad);
        self.head -= pad;
        for b in &mut self.buf[self.head..self.head + pad] {
            *b = 0;
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        self.ensure_space(data.len());
        self.head -= data.len();
        self.buf[self.head..self.head + data.len()].copy_from_slice(data);
    }

    fn create_string(&mut self, s: &str) -> u32 {
        self.prep(4, 4 + s.len() + 1);
        self.push_bytes(&[0]);
        self.push_bytes(s.as_bytes());
        self.push_bytes(&(s.len() as u32).to_le_bytes());
        self.offset()
    }

    fn create_bytes(&mut self, bytes: &[u8]) -> u32 {
        self.prep(4, 4 + bytes.len());
        self.push_bytes(bytes);
        self.push_bytes(&(bytes.len() as u32).to_le_bytes());
        self.offset()
    }

    fn create_uoffset_vector(&mut self, targets: &[u32]) -> u32 {
        self.prep(4, 4 + targets.len() * 4);
        for &t in targets.iter().rev() {
            let slot_off = self.offset() + 4;
            let rel = slot_off - t;
            self.push_bytes(&rel.to_le_bytes());
        }
        self.push_bytes(&(targets.len() as u32).to_le_bytes());
        self.offset()
    }

    /// Write a FlatBuffers table (first its inline fields, then `soffset`, then vtable)
    /// and return its offset from buffer end.
    fn finish_table(
        &mut self,
        align: usize,
        field_offsets: &[Option<u16>],
        body_writer: impl FnOnce(&mut Self, u32),
    ) -> u32 {
        // Align whole table object so fields + 4B soffset sit neatly.
        // We compute body size via offset delta after writing body right-to-left.
        self.prep(align, 4);
        let obj_end = self.offset();
        body_writer(self, obj_end);
        let body_len = self.offset() - obj_end;
        self.push_bytes(&[0u8; 4]); // placeholder for soffset
        let table_off = self.offset();

        // Build vtable: [vtable_bytes: u16, object_size: u16, slot0..slotN]
        let vtable_bytes = ((2 + field_offsets.len()) * 2) as u16;
        let obj_size = (4 + body_len) as u16;
        self.prep(2, usize::from(vtable_bytes));
        for &foff in field_offsets.iter().rev() {
            self.push_bytes(&foff.unwrap_or(0).to_le_bytes());
        }
        self.push_bytes(&obj_size.to_le_bytes());
        self.push_bytes(&vtable_bytes.to_le_bytes());
        let vtable_off = self.offset();

        // Patch soffset at table start: in finalized slice, table_pos > vtable_pos,
        // so `table_pos - vtable_pos = vtable_off - table_off > 0`.
        let table_idx = self.buf.len() - (table_off as usize);
        let soff = (vtable_off - table_off) as i32;
        self.buf[table_idx..table_idx + 4].copy_from_slice(&soff.to_le_bytes());
        table_off
    }

    fn push_rel_uoffset(&mut self, child_off: u32) {
        let slot_off = self.offset() + 4;
        let rel = slot_off - child_off;
        self.push_bytes(&rel.to_le_bytes());
    }

    fn finish_root(mut self, root_off: u32) -> Vec<u8> {
        self.prep(4, 4);
        let slot_off = self.offset() + 4;
        let rel = slot_off - root_off;
        self.push_bytes(&rel.to_le_bytes());
        self.buf[self.head..].to_vec()
    }
}

struct FlatBufReader<'a> {
    buf: &'a [u8],
}

impl<'a> FlatBufReader<'a> {
    fn new(buf: &'a [u8]) -> Result<Self, String> {
        if buf.len() < 8 {
            return Err("Truncated FlatBuffers payload.".into());
        }
        Ok(Self { buf })
    }

    fn u32_at(&self, pos: usize) -> Result<u32, String> {
        let slice = self
            .buf
            .get(pos..pos + 4)
            .ok_or_else(|| format!("FlatBuffers OOB u32 read at 0x{pos:X}"))?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn i32_at(&self, pos: usize) -> Result<i32, String> {
        let slice = self
            .buf
            .get(pos..pos + 4)
            .ok_or_else(|| format!("FlatBuffers OOB i32 read at 0x{pos:X}"))?;
        Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn u16_at(&self, pos: usize) -> Result<u16, String> {
        let slice = self
            .buf
            .get(pos..pos + 2)
            .ok_or_else(|| format!("FlatBuffers OOB u16 read at 0x{pos:X}"))?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn i64_at(&self, pos: usize) -> Result<i64, String> {
        let slice = self
            .buf
            .get(pos..pos + 8)
            .ok_or_else(|| format!("FlatBuffers OOB i64 read at 0x{pos:X}"))?;
        Ok(i64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    fn u8_at(&self, pos: usize) -> Result<u8, String> {
        self.buf
            .get(pos)
            .copied()
            .ok_or_else(|| format!("FlatBuffers OOB u8 read at 0x{pos:X}"))
    }

    fn root_table(&self) -> Result<usize, String> {
        let off = self.u32_at(0)? as usize;
        if off + 4 > self.buf.len() {
            return Err("Invalid FlatBuffers root table offset.".into());
        }
        Ok(off)
    }

    fn field_pos(&self, table: usize, field_idx: usize) -> Result<Option<usize>, String> {
        let vtable_rel = self.i32_at(table)?;
        let vtable = (table as isize - vtable_rel as isize) as usize;
        let vtable_len = usize::from(self.u16_at(vtable)?);
        let slot_off = 4 + field_idx * 2;
        if slot_off + 2 > vtable_len {
            return Ok(None);
        }
        let field_off = usize::from(self.u16_at(vtable + slot_off)?);
        if field_off == 0 {
            return Ok(None);
        }
        let abs = table + field_off;
        if abs >= self.buf.len() {
            return Err("FlatBuffers field points past buffer.".into());
        }
        Ok(Some(abs))
    }

    fn read_uoffset(&self, pos: usize) -> Result<usize, String> {
        let rel = self.u32_at(pos)? as usize;
        let abs = pos
            .checked_add(rel)
            .filter(|&p| p < self.buf.len())
            .ok_or_else(|| "FlatBuffers uoffset out of range.".to_string())?;
        Ok(abs)
    }

    fn read_string_field(&self, table: usize, field_idx: usize) -> Result<String, String> {
        let Some(fpos) = self.field_pos(table, field_idx)? else {
            return Ok(String::new());
        };
        let str_off = self.read_uoffset(fpos)?;
        let len = self.u32_at(str_off)? as usize;
        let bytes = self
            .buf
            .get(str_off + 4..str_off + 4 + len)
            .ok_or_else(|| "Truncated FlatBuffers string.".to_string())?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "Non-UTF8 FlatBuffers string.".into())
    }

    fn read_bytes_field(&self, table: usize, field_idx: usize) -> Result<&'a [u8], String> {
        let Some(fpos) = self.field_pos(table, field_idx)? else {
            return Ok(&[]);
        };
        let vec_off = self.read_uoffset(fpos)?;
        let len = self.u32_at(vec_off)? as usize;
        self.buf
            .get(vec_off + 4..vec_off + 4 + len)
            .ok_or_else(|| "Truncated FlatBuffers byte vector.".into())
    }

    fn read_table_vec(&self, table: usize, field_idx: usize) -> Result<Vec<usize>, String> {
        let Some(fpos) = self.field_pos(table, field_idx)? else {
            return Ok(Vec::new());
        };
        let vec_off = self.read_uoffset(fpos)?;
        let count = self.u32_at(vec_off)? as usize;
        if count > 1_000_000 {
            return Err("FlatBuffers vector count exceeds cap.".into());
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push(self.read_uoffset(vec_off + 4 + i * 4)?);
        }
        Ok(out)
    }
}

fn encode_chunk_flatbuf(chunk: &WarpChunk) -> Vec<u8> {
    let mut fb = FlatBufBuilder::new();
    let arch_off = fb.create_string(&chunk.target.architecture);
    let plat_off = fb.create_string(&chunk.target.platform);
    // Target table: slot 0 @ +4 (architecture), slot 1 @ +8 (platform)
    let target_table_off = fb.finish_table(4, &[Some(4), Some(8)], |b, _| {
        b.push_rel_uoffset(plat_off);
        b.push_rel_uoffset(arch_off);
    });

    let mut func_tables = Vec::with_capacity(chunk.functions.len());
    for f in &chunk.functions {
        let guid_off = fb.create_bytes(&f.guid);
        let sym_off = fb.create_string(&f.symbol_name);
        let dem_off = fb.create_string(&f.demangled_name);
        let proto_off = fb.create_string(&f.prototype);
        let mut bb_flat = Vec::with_capacity(f.block_guids.len() * 16);
        for bg in &f.block_guids {
            bb_flat.extend_from_slice(bg);
        }
        let bb_off = fb.create_bytes(&bb_flat);

        let mut con_tables = Vec::with_capacity(f.constraints.len());
        for c in &f.constraints {
            let cguid_off = fb.create_bytes(&c.guid);
            // Constraint table: slot 0 @ +4 (guid uoffset, 4B), slot 1 @ +8 (offset i64, 8B)
            let ctbl = fb.finish_table(8, &[Some(4), Some(8)], |b, _| {
                b.push_bytes(&c.offset.to_le_bytes());
                b.push_rel_uoffset(cguid_off);
            });
            con_tables.push(ctbl);
        }
        let cons_vec_off = fb.create_uoffset_vector(&con_tables);

        // SignatureFunction table: slots 0..6 @ +4,+8,+12,+16,+20,+24
        let ftbl = fb.finish_table(
            4,
            &[Some(4), Some(8), Some(12), Some(16), Some(20), Some(24)],
            |b, _| {
                b.push_rel_uoffset(cons_vec_off);
                b.push_rel_uoffset(bb_off);
                b.push_rel_uoffset(proto_off);
                b.push_rel_uoffset(dem_off);
                b.push_rel_uoffset(sym_off);
                b.push_rel_uoffset(guid_off);
            },
        );
        func_tables.push(ftbl);
    }
    let funcs_vec_off = fb.create_uoffset_vector(&func_tables);
    let types_off = fb.create_string(&chunk.types_json);

    // Root Chunk table: slot 0 @ +4 (kind u8 + 3B pad), slot 1 @ +8 (target),
    // slot 2 @ +12 (functions), slot 3 @ +16 (types_json)
    let kind_byte = chunk.kind as u8;
    let root = fb.finish_table(4, &[Some(4), Some(8), Some(12), Some(16)], |b, _| {
        b.push_rel_uoffset(types_off);
        b.push_rel_uoffset(funcs_vec_off);
        b.push_rel_uoffset(target_table_off);
        b.push_bytes(&[kind_byte, 0, 0, 0]);
    });
    fb.finish_root(root)
}

fn decode_chunk_flatbuf(
    payload: &[u8],
    kind: WarpChunkKind,
    compression: WarpCompression,
) -> Result<WarpChunk, String> {
    let reader = FlatBufReader::new(payload)?;
    let root = reader.root_table()?;
    let target_tbl = reader
        .field_pos(root, 1)?
        .map(|p| reader.read_uoffset(p))
        .transpose()?;
    let (architecture, platform) = if let Some(tt) = target_tbl {
        (
            reader.read_string_field(tt, 0)?,
            reader.read_string_field(tt, 1)?,
        )
    } else {
        (String::new(), String::new())
    };

    let func_tbls = reader.read_table_vec(root, 2)?;
    let mut functions = Vec::with_capacity(func_tbls.len());
    for ft in func_tbls {
        let gbytes = reader.read_bytes_field(ft, 0)?;
        if gbytes.len() != 16 {
            return Err("Invalid 16-byte GUID inside WARP FlatBuffers function entry.".into());
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(gbytes);
        let symbol_name = reader.read_string_field(ft, 1)?;
        let demangled_name = reader.read_string_field(ft, 2)?;
        let prototype = reader.read_string_field(ft, 3)?;
        let bb_raw = reader.read_bytes_field(ft, 4)?;
        let block_guids: Vec<[u8; 16]> = bb_raw.as_chunks::<16>().0.to_vec();

        let con_tbls = reader.read_table_vec(ft, 5)?;
        let mut constraints = Vec::with_capacity(con_tbls.len());
        for ct in con_tbls {
            let cbytes = reader.read_bytes_field(ct, 0)?;
            if cbytes.len() != 16 {
                return Err("Invalid 16-byte constraint GUID.".into());
            }
            let mut cguid = [0u8; 16];
            cguid.copy_from_slice(cbytes);
            let offset = reader
                .field_pos(ct, 1)?
                .map(|p| reader.i64_at(p))
                .transpose()?
                .unwrap_or(0);
            constraints.push(WarpConstraint {
                guid: cguid,
                offset,
            });
        }

        functions.push(WarpSignatureFunction {
            guid,
            symbol_name,
            demangled_name,
            prototype,
            block_guids,
            constraints,
        });
    }

    let types_json = reader.read_string_field(root, 3)?;
    let _ = reader.field_pos(root, 0)?.map(|p| reader.u8_at(p));

    Ok(WarpChunk {
        kind,
        compression,
        target: WarpTarget {
            architecture,
            platform,
        },
        functions,
        types_json,
    })
}

/// Encode raw uncompressed payload into a valid RFC 8878 Zstd raw-block frame (readable by `ruzstd`).
fn encode_zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes()); // Zstd magic
    // FHD = 0xA0: Single_Segment_Flag=1, Frame_Content_Size_Flag=2 (4-byte LE FCS)
    out.push(0xA0);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    if data.is_empty() {
        // Empty last raw block: size=0, type=0 (Raw), last=1
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }
    let chunks: Vec<&[u8]> = data.chunks(128 * 1024).collect();
    for (idx, block) in chunks.iter().enumerate() {
        let last = u32::from(idx + 1 == chunks.len());
        let hdr = ((block.len() as u32) << 3) | last; // Block_Type = 0 (Raw)
        out.push((hdr & 0xFF) as u8);
        out.push(((hdr >> 8) & 0xFF) as u8);
        out.push(((hdr >> 16) & 0xFF) as u8);
        out.extend_from_slice(block);
    }
    out
}

fn decode_zstd_payload(raw_payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = StreamingDecoder::new(raw_payload)
        .map_err(|e| format!("WARP zstd header decode failed: {e}"))?;
    let mut buf = Vec::new();
    dec.by_ref()
        .take((MAX_CHUNK_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("WARP zstd decode failed: {e}"))?;
    if buf.len() > MAX_CHUNK_BYTES {
        return Err("Decompressed WARP zstd chunk exceeds 64 MiB cap.".into());
    }
    Ok(buf)
}

/// Encode a HoZ native binary signature pack container (v0 w/ Zstd raw-block framing or v1 `WRCK` + Zlib).
pub fn encode_warp_file(file: &WarpFile) -> Result<Vec<u8>, String> {
    let version = if file.version == WARP_VERSION_V0 {
        WARP_VERSION_V0
    } else {
        WARP_VERSION
    };
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(WARP_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&file.flags.to_le_bytes());

    for chunk in &file.chunks {
        let fb = encode_chunk_flatbuf(chunk);
        if version == WARP_VERSION_V0 {
            let (comp_code, payload) = match chunk.compression {
                WarpCompression::None => (0u8, fb),
                WarpCompression::Zstd => (1u8, encode_zstd_raw_frame(&fb)),
                WarpCompression::Zlib => (0u8, fb),
            };
            let len_u32 = u32::try_from(payload.len())
                .map_err(|_| "WARP chunk exceeds 4 GiB wire limit.".to_string())?;
            out.push(chunk.kind as u8);
            out.push(comp_code);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&len_u32.to_le_bytes());
            out.extend_from_slice(&payload);
        } else {
            let (comp_code, payload) = match chunk.compression {
                WarpCompression::None => (0u8, fb),
                WarpCompression::Zlib => {
                    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
                    enc.write_all(&fb)
                        .map_err(|e| format!("WARP zlib encode failed: {e}"))?;
                    let z = enc
                        .finish()
                        .map_err(|e| format!("WARP zlib finish failed: {e}"))?;
                    (1u8, z)
                }
                WarpCompression::Zstd => (2u8, encode_zstd_raw_frame(&fb)),
            };
            let len_u32 = u32::try_from(payload.len())
                .map_err(|_| "WARP chunk exceeds 4 GiB wire limit.".to_string())?;
            out.extend_from_slice(CHUNK_MAGIC);
            out.extend_from_slice(&CHUNK_VERSION.to_le_bytes());
            out.push(chunk.kind as u8);
            out.push(comp_code);
            out.extend_from_slice(&len_u32.to_le_bytes());
            out.extend_from_slice(&payload);
        }
    }

    Ok(out)
}

/// Decode and validate a HoZ native binary signature pack container (v0 or v1 `WRCK`).
pub fn decode_warp_file(bytes: &[u8]) -> Result<WarpFile, String> {
    if bytes.len() < 8 || &bytes[0..4] != WARP_MAGIC {
        return Err("Not a valid `.warp` file (missing `WARP` header).".into());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != WARP_VERSION && version != WARP_VERSION_V0 {
        return Err(format!("Unsupported `.warp` version {version}."));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);

    let mut pos = 8usize;
    let mut chunks = Vec::new();
    while pos < bytes.len() {
        let (kind, compression, start, payload_len) =
            if version == WARP_VERSION_V0 && bytes.get(pos..pos + 4) != Some(CHUNK_MAGIC) {
                let hdr = bytes
                    .get(pos..pos + 8)
                    .ok_or_else(|| "Truncated WARP v0 chunk header.".to_string())?;
                let kind = match hdr[0] {
                    0 => WarpChunkKind::Signature,
                    1 => WarpChunkKind::Type,
                    other => return Err(format!("Unknown WARP v0 chunk type {other}.")),
                };
                let compression = match hdr[1] {
                    0 => WarpCompression::None,
                    1 => WarpCompression::Zstd,
                    other => return Err(format!("Unknown WARP v0 chunk compression {other}.")),
                };
                let plen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                (kind, compression, pos + 8, plen)
            } else {
                let hdr = bytes
                    .get(pos..pos + 12)
                    .ok_or_else(|| "Truncated WARP chunk header.".to_string())?;
                if &hdr[0..4] != CHUNK_MAGIC {
                    return Err(format!("Invalid WARP chunk magic at offset 0x{pos:X}."));
                }
                let cver = u16::from_le_bytes([hdr[4], hdr[5]]);
                if cver != CHUNK_VERSION {
                    return Err(format!("Unsupported WARP chunk version {cver}."));
                }
                let kind = match hdr[6] {
                    0 => WarpChunkKind::Signature,
                    1 => WarpChunkKind::Type,
                    other => return Err(format!("Unknown WARP chunk type {other}.")),
                };
                let compression = match hdr[7] {
                    0 => WarpCompression::None,
                    1 => WarpCompression::Zlib,
                    2 => WarpCompression::Zstd,
                    other => return Err(format!("Unknown WARP chunk compression {other}.")),
                };
                let plen = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                (kind, compression, pos + 12, plen)
            };

        if payload_len > MAX_CHUNK_BYTES {
            return Err("WARP chunk payload exceeds 64 MiB limit.".into());
        }
        let end = start
            .checked_add(payload_len)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| "Truncated WARP chunk payload.".to_string())?;
        let raw_payload = &bytes[start..end];

        let decoded_payload = match compression {
            WarpCompression::None => raw_payload.to_vec(),
            WarpCompression::Zlib => {
                let mut dec = ZlibDecoder::new(raw_payload);
                let mut buf = Vec::new();
                dec.by_ref()
                    .take((MAX_CHUNK_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("WARP zlib decode failed: {e}"))?;
                if buf.len() > MAX_CHUNK_BYTES {
                    return Err("Decompressed WARP chunk exceeds 64 MiB cap.".into());
                }
                buf
            }
            WarpCompression::Zstd => decode_zstd_payload(raw_payload)?,
        };

        chunks.push(decode_chunk_flatbuf(&decoded_payload, kind, compression)?);
        pos = end;
    }

    Ok(WarpFile {
        version,
        flags,
        chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_uuidv5_match_rfc_vectors() {
        let digest = sha1_digest(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

        let g1 = uuid_v5(&WARP_FN_NAMESPACE, b"crc32_block");
        let g2 = uuid_v5(&WARP_FN_NAMESPACE, b"crc32_block");
        assert_eq!(g1, g2);
        assert_eq!((g1[6] >> 4), 5);
        assert_eq!((g1[8] >> 6), 2);
        assert_eq!(
            format_uuid(&WARP_BB_NAMESPACE),
            "0192a179-61ac-7cef-88ed-012296e9492f"
        );
        assert_eq!(
            format_uuid(&WARP_FN_NAMESPACE),
            "0192a178-7a5f-7936-8653-3cbaa7d6afe7"
        );
        assert_eq!(
            format_uuid(&WARP_CONSTRAINT_NAMESPACE),
            "0192a179-c238-747d-a5f4-d6502d4c236e"
        );
        assert_eq!(
            format_uuid(&WARP_TAG_NAMESPACE),
            "01950f50-563e-796e-b68f-1c4f01606024"
        );
    }

    #[test]
    fn warp_v0_zstd_flatbuffers_roundtrips_via_ruzstd() {
        let wf = WarpFile {
            version: 0,
            flags: 0,
            chunks: vec![WarpChunk {
                kind: WarpChunkKind::Signature,
                compression: WarpCompression::Zstd,
                target: WarpTarget {
                    architecture: "aarch64".into(),
                    platform: "linux".into(),
                },
                functions: vec![WarpSignatureFunction {
                    guid: uuid_v5(&WARP_FN_NAMESPACE, b"zstd_fn"),
                    symbol_name: "zstd_fn".into(),
                    demangled_name: "zstd_fn()".into(),
                    prototype: "void zstd_fn(void);".into(),
                    block_guids: vec![uuid_v5(&WARP_BB_NAMESPACE, b"\xc0\x03\x5f\xd6")],
                    constraints: Vec::new(),
                }],
                types_json: "{}".into(),
            }],
        };
        let encoded = encode_warp_file(&wf).expect("encode .warp v0 zstd");
        assert_eq!(&encoded[0..6], b"WARP\x00\x00");
        let decoded = decode_warp_file(&encoded).expect("decode .warp v0 zstd via ruzstd");
        assert_eq!(decoded, wf);
    }

    #[test]
    fn warp_flatbuffers_roundtrips_zlib_and_rejects_corrupt_header() {
        let wf = WarpFile {
            version: 1,
            flags: 0,
            chunks: vec![WarpChunk {
                kind: WarpChunkKind::Signature,
                compression: WarpCompression::Zlib,
                target: WarpTarget {
                    architecture: "X86_64".into(),
                    platform: "linux".into(),
                },
                functions: vec![WarpSignatureFunction {
                    guid: uuid_v5(&WARP_FN_NAMESPACE, b"demo_fn"),
                    symbol_name: "demo_fn".into(),
                    demangled_name: "demo_fn(int)".into(),
                    prototype: "uint32_t demo_fn(uint32_t x);".into(),
                    block_guids: vec![uuid_v5(&WARP_BB_NAMESPACE, b"\x55\x48\x89\xe5")],
                    constraints: vec![WarpConstraint {
                        guid: uuid_v5(&WARP_FN_NAMESPACE, b"helper"),
                        offset: 12,
                    }],
                }],
                types_json: "{}".into(),
            }],
        };
        let encoded = encode_warp_file(&wf).expect("encode .warp");
        assert_eq!(&encoded[0..4], b"WARP");
        let decoded = decode_warp_file(&encoded).expect("decode .warp");
        assert_eq!(decoded, wf);
        assert!(decode_warp_file(b"BAD!").is_err());
    }
}
