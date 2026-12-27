mod archive;
mod bytecode;
mod compare;
mod managed;

pub use archive::read_zip_members_matching;
pub use compare::Comparison;

use serde::Serialize;
use std::borrow::Cow;

const MAX_ENTRIES: usize = 8_192;
const MAX_NAME_BYTES: usize = 1_024;
const MAX_MEMBER_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize)]
pub struct Report {
    pub format: &'static str,
    pub entries: Vec<Entry>,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct Entry {
    pub name: String,
    pub kind: &'static str,
    pub file_offset: Option<usize>,
    pub size: Option<u64>,
    pub detail: String,
    #[serde(skip)]
    payload: Option<archive::Payload>,
}

impl Report {
    fn new(format: &'static str) -> Self {
        Self {
            format,
            entries: Vec::new(),
            warnings: Vec::new(),
            truncated: false,
        }
    }

    fn add(&mut self, entry: Entry) {
        if self.entries.len() < MAX_ENTRIES {
            self.entries.push(entry);
        } else {
            self.truncated = true;
        }
    }

    pub fn matching(&self, query: &str) -> impl Iterator<Item = &Entry> {
        let query = query.trim().to_lowercase();
        self.entries.iter().filter(move |entry| {
            query.is_empty()
                || entry.name.to_lowercase().contains(&query)
                || entry.kind.to_lowercase().contains(&query)
                || entry.detail.to_lowercase().contains(&query)
        })
    }
}

impl Entry {
    fn new(
        name: impl AsRef<str>,
        kind: &'static str,
        file_offset: Option<usize>,
        size: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        let name = name.as_ref();
        let name = name[..name.floor_char_boundary(MAX_NAME_BYTES)].to_owned();
        Self {
            name,
            kind,
            file_offset,
            size,
            detail: detail.into(),
            payload: None,
        }
    }

    pub fn can_save(&self) -> bool {
        self.payload.is_some()
    }

    pub fn contents<'a>(&self, bytes: &'a [u8]) -> Result<Cow<'a, [u8]>, String> {
        self.payload
            .ok_or("This entry has no supported stored payload.")?
            .read(bytes)
    }
}

pub fn inspect(bytes: &[u8]) -> Option<Report> {
    if bytes.starts_with(b"\0asm") {
        return Some(bytecode::wasm(bytes));
    }
    if bytes.starts_with(b"dex\n") {
        return Some(bytecode::dex(bytes));
    }
    if bytes.starts_with(b"MZ") {
        return managed::inspect(bytes);
    }
    archive::inspect(bytes)
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(length)?)
}

fn array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    slice(bytes, offset, N)?.try_into().ok()
}

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(array(bytes, offset)?))
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(array(bytes, offset)?))
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(array(bytes, offset)?))
}

fn nul_string(bytes: &[u8], offset: usize, limit: usize) -> Option<&[u8]> {
    let tail = bytes.get(offset..)?;
    let bounded = &tail[..tail.len().min(limit)];
    let end = memchr::memchr(0, bounded)?;
    Some(&bounded[..end])
}
