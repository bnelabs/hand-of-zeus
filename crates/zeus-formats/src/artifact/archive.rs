use super::*;
use flate2::read::DeflateDecoder;
use serde_json::Value;
use std::{io::Read, ops::Range};

const ZIP_END: &[u8] = b"PK\x05\x06";
const ZIP_CENTRAL: &[u8] = b"PK\x01\x02";
const ZIP_LOCAL: &[u8] = b"PK\x03\x04";
const MAX_ASAR_HEADER: usize = 8 * 1024 * 1024;
const MAX_NESTED_DEX: usize = 8;
const MAX_NESTED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Payload {
    Stored {
        offset: usize,
        size: usize,
    },
    Zip {
        offset: usize,
        packed: usize,
        size: usize,
        crc: u32,
        method: u16,
    },
}

impl Payload {
    pub(super) fn read<'a>(self, bytes: &'a [u8]) -> Result<Cow<'a, [u8]>, String> {
        let missing = "The stored member extends beyond the file.";
        let Self::Zip {
            offset,
            packed,
            size,
            crc,
            method,
        } = self
        else {
            let Self::Stored { offset, size } = self else {
                unreachable!()
            };
            return slice(bytes, offset, size)
                .map(Cow::Borrowed)
                .ok_or_else(|| missing.into());
        };
        if size > MAX_MEMBER_BYTES {
            return Err("Members over 32 MiB cannot be expanded here.".into());
        }
        let data = slice(bytes, offset, packed).ok_or(missing)?;
        let content = match method {
            0 => Cow::Borrowed(data),
            8 => {
                let mut decoder = DeflateDecoder::new(data);
                let mut output = Vec::new();
                decoder
                    .by_ref()
                    .take(size as u64 + 1)
                    .read_to_end(&mut output)
                    .map_err(|error| format!("Could not expand the member. {error}"))?;
                if decoder.total_in() != packed as u64 {
                    return Err("ZIP compressed length does not match the payload.".into());
                }
                Cow::Owned(output)
            }
            _ => return Err("This ZIP compression method is unsupported.".into()),
        };
        if content.len() != size || crc32fast::hash(&content) != crc {
            return Err("The expanded size or ZIP checksum does not match.".into());
        }
        Ok(content)
    }
}

pub(super) fn inspect(bytes: &[u8]) -> Option<Report> {
    if bytes.starts_with(ZIP_LOCAL) || bytes.starts_with(ZIP_END) {
        let mut report = Report::new("ZIP archive");
        if zip(bytes, &mut report).is_none() {
            report
                .warnings
                .push("The ZIP directory is missing, unsupported, or damaged.".into());
        }
        return Some(report);
    }
    asar(bytes)
}

fn zip_directory(bytes: &[u8]) -> Option<(Range<usize>, usize)> {
    // The end record can be followed by up to 65,535 comment bytes.
    let earliest = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let latest = bytes.len().checked_sub(22)?;
    let footer = (earliest..=latest).rev().find(|&offset| {
        bytes[offset..].starts_with(ZIP_END)
            && le16(bytes, offset + 20)
                .is_some_and(|comment| offset + 22 + comment as usize == bytes.len())
    })?;
    if le32(bytes, footer + 4)? != 0 {
        return None; // Split ZIP archives require all volumes.
    }
    let count = le16(bytes, footer + 10)?;
    if le16(bytes, footer + 8)? != count {
        return None;
    }
    let length = le32(bytes, footer + 12)?;
    let offset = le32(bytes, footer + 16)?;
    let (offset, length, count, before) =
        if count == u16::MAX || length == u32::MAX || offset == u32::MAX {
            let locator = footer.checked_sub(20)?;
            if slice(bytes, locator, 4)? != b"PK\x06\x07"
                || le32(bytes, locator + 4)? != 0
                || le32(bytes, locator + 16)? != 1
            {
                return None;
            }
            let end = usize::try_from(le64(bytes, locator + 8)?).ok()?;
            let record = slice(bytes, end, 56)?;
            let count = le64(record, 32)?;
            if !record.starts_with(b"PK\x06\x06")
                || le64(record, 4)? < 44
                || le64(record, 16)? != 0
                || le64(record, 24)? != count
                || end
                    .checked_add(12)?
                    .checked_add(usize::try_from(le64(record, 4)?).ok()?)?
                    != locator
            {
                return None;
            }
            (le64(record, 48)?, le64(record, 40)?, count, end)
        } else {
            (offset.into(), length.into(), count.into(), footer)
        };
    let start = usize::try_from(offset).ok()?;
    let length = usize::try_from(length).ok()?;
    let count = usize::try_from(count).ok()?;
    let end = start.checked_add(length)?;
    (end <= before && count <= length / 46).then_some((start..end, count))
}

fn zip(bytes: &[u8], report: &mut Report) -> Option<()> {
    let (directory, count) = zip_directory(bytes)?;
    let data = bytes.get(directory.clone())?;
    let mut cursor = 0;
    let mut dex_members = Vec::new();
    let mut apk = false;
    let mut bundle = false;
    let mut ipa = false;
    for _ in 0..count.min(MAX_ENTRIES) {
        let header = slice(data, cursor, 46)?;
        if !header.starts_with(ZIP_CENTRAL) {
            return None;
        }
        let lengths = [
            le16(header, 28)? as usize,
            le16(header, 30)? as usize,
            le16(header, 32)? as usize,
        ];
        let name_offset = cursor + 46;
        let name_bytes = slice(data, name_offset, lengths[0])?;
        let extra = slice(data, name_offset + lengths[0], lengths[1])?;
        cursor = name_offset + lengths.iter().sum::<usize>();
        if cursor > data.len() {
            return None;
        }
        let name = String::from_utf8_lossy(name_bytes);
        let folder = name.ends_with('/');
        apk |= name == "AndroidManifest.xml";
        bundle |= name == "BundleConfig.pb";
        ipa |= name.starts_with("Payload/") && name.ends_with(".app/Info.plist");
        let (size, packed, local, disk) = zip_member_sizes(header, extra)?;
        let flags = le16(header, 8)?;
        let method = le16(header, 10)?;
        let payload_offset = (disk == 0)
            .then(|| zip_data_offset(bytes, local, packed, directory.start, name_bytes, method))
            .flatten();
        let detail = if folder {
            String::new()
        } else if flags & 1 != 0 {
            "Encrypted member".into()
        } else {
            match method {
                0 => "Stored".into(),
                8 => format!("Deflate · {packed} compressed bytes"),
                _ => format!("Compression method {method} · {packed} compressed bytes"),
            }
        };
        let mut entry = Entry::new(
            name.as_ref(),
            if folder { "Folder" } else { "Archive member" },
            payload_offset,
            Some(size),
            detail,
        );
        if let Some(offset) = payload_offset
            && flags & 1 == 0
            && matches!(method, 0 | 8)
            && !folder
            && size <= MAX_MEMBER_BYTES as u64
        {
            let payload = Payload::Zip {
                offset,
                packed: usize::try_from(packed).ok()?,
                size: size as usize,
                crc: le32(header, 16)?,
                method,
            };
            entry.payload = Some(payload);
            if is_dex_member(&name) && dex_members.len() < MAX_NESTED_DEX {
                dex_members.push((entry.name.clone(), payload, size as usize));
            }
        }
        report.add(entry);
    }
    report.truncated = count > MAX_ENTRIES;
    report.format = if apk {
        "Android APK"
    } else if bundle {
        "Android App Bundle"
    } else if ipa {
        "Apple IPA"
    } else {
        "ZIP archive"
    };
    if apk || bundle {
        report.warnings.push(
            "DEX indexes cover up to 8 supported members within a 64 MiB expansion limit.".into(),
        );
        index_dex(bytes, report, dex_members);
    }
    Some(())
}

/// Read all ZIP members whose archive path satisfies `predicate`.
pub fn read_zip_members_matching(
    bytes: &[u8],
    mut predicate: impl FnMut(&str) -> bool,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let (directory, count) = zip_directory(bytes)
        .ok_or_else(|| "Archive has no valid ZIP central directory.".to_owned())?;
    let data = bytes
        .get(directory.clone())
        .ok_or_else(|| "Truncated ZIP central directory.".to_owned())?;
    let mut cursor = 0;
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for _ in 0..count.min(MAX_ENTRIES) {
        let Some(header) = slice(data, cursor, 46) else {
            break;
        };
        if !header.starts_with(ZIP_CENTRAL) {
            break;
        }
        let Some(name_len) = le16(header, 28).map(usize::from) else {
            break;
        };
        let Some(extra_len) = le16(header, 30).map(usize::from) else {
            break;
        };
        let Some(comment_len) = le16(header, 32).map(usize::from) else {
            break;
        };
        let name_offset = cursor + 46;
        let Some(name_bytes) = slice(data, name_offset, name_len) else {
            break;
        };
        let Some(extra) = slice(data, name_offset + name_len, extra_len) else {
            break;
        };
        cursor = name_offset + name_len + extra_len + comment_len;
        if cursor > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name.ends_with('/') || !predicate(&name) {
            continue;
        }
        let Some((size, packed, local, disk)) = zip_member_sizes(header, extra) else {
            continue;
        };
        if disk != 0 {
            continue;
        }
        let Some(flags) = le16(header, 8) else {
            continue;
        };
        let Some(method) = le16(header, 10) else {
            continue;
        };
        if flags & 1 != 0 || !matches!(method, 0 | 8) || size > MAX_MEMBER_BYTES as u64 {
            continue;
        }
        let Some(payload_offset) =
            zip_data_offset(bytes, local, packed, directory.start, name_bytes, method)
        else {
            continue;
        };
        let Ok(packed_usize) = usize::try_from(packed) else {
            continue;
        };
        let size_usize = size as usize;
        if total_bytes.saturating_add(size_usize) > MAX_NESTED_BYTES {
            return Err("Extracted ZIP members exceed 64 MiB safety limit.".into());
        }
        let Some(crc) = le32(header, 16) else {
            continue;
        };
        let payload = Payload::Zip {
            offset: payload_offset,
            packed: packed_usize,
            size: size_usize,
            crc,
            method,
        };
        let data = payload.read(bytes)?;
        total_bytes = total_bytes.saturating_add(data.len());
        out.push((name, data.into_owned()));
    }
    Ok(out)
}

fn is_dex_member(name: &str) -> bool {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    leaf.strip_prefix("classes")
        .and_then(|rest| rest.strip_suffix(".dex"))
        .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
}

fn index_dex(bytes: &[u8], report: &mut Report, members: Vec<(String, Payload, usize)>) {
    let mut expanded = 0;
    for (name, payload, size) in members {
        expanded += size;
        if expanded > MAX_NESTED_BYTES || report.entries.len() >= MAX_ENTRIES {
            report.truncated = true;
            break;
        }
        let data = match payload.read(bytes) {
            Ok(data) => data,
            Err(error) => {
                report.warnings.push(format!("{name}: {error}"));
                continue;
            }
        };
        let dex = bytecode::dex(&data);
        for mut entry in dex.entries {
            // DEX table offsets are relative to the expanded member.
            entry.file_offset = None;
            entry.detail = format!("{name} · {}", entry.detail);
            report.add(entry);
        }
        report.truncated |= dex.truncated;
        report.warnings.extend(
            dex.warnings
                .into_iter()
                .map(|warning| format!("{name}: {warning}")),
        );
    }
}

fn zip_member_sizes(header: &[u8], mut extra: &[u8]) -> Option<(u64, u64, u64, u32)> {
    let size = le32(header, 24)?;
    let packed = le32(header, 20)?;
    let local = le32(header, 42)?;
    let disk = le16(header, 34)?;
    if [size, packed, local].contains(&u32::MAX) || disk == u16::MAX {
        loop {
            let kind = le16(extra, 0)?;
            let length = le16(extra, 2)? as usize;
            let mut values = slice(extra, 4, length)?;
            if kind == 1 {
                let mut expanded = |value: u32| {
                    if value != u32::MAX {
                        return Some(u64::from(value));
                    }
                    let value = le64(values, 0)?;
                    values = values.get(8..)?;
                    Some(value)
                };
                return Some((
                    expanded(size)?,
                    expanded(packed)?,
                    expanded(local)?,
                    if disk == u16::MAX {
                        le32(values, 0)?
                    } else {
                        disk.into()
                    },
                ));
            }
            extra = extra.get(4 + length..)?;
        }
    }
    Some((size.into(), packed.into(), local.into(), disk.into()))
}

fn zip_data_offset(
    bytes: &[u8],
    local: u64,
    packed: u64,
    central: usize,
    name: &[u8],
    method: u16,
) -> Option<usize> {
    let local = usize::try_from(local).ok()?;
    let header = slice(bytes, local, 30)?;
    let flags = le16(header, 6)?;
    if !header.starts_with(ZIP_LOCAL)
        || flags & 1 != 0
        || le16(header, 8)? != method
        || le16(header, 26)? as usize != name.len()
        || slice(bytes, local + 30, name.len())? != name
    {
        return None;
    }
    let offset = (local + 30).checked_add(name.len() + le16(header, 28)? as usize)?;
    let end = offset.checked_add(usize::try_from(packed).ok()?)?;
    (end <= central).then_some(offset)
}

fn asar(bytes: &[u8]) -> Option<Report> {
    if le32(bytes, 0)? != 4 {
        return None;
    }
    let header_size = le32(bytes, 4)? as usize;
    let payload_size = le32(bytes, 8)? as usize;
    let json_size = le32(bytes, 12)? as usize;
    if !(8..=MAX_ASAR_HEADER).contains(&header_size)
        || payload_size.checked_add(4)? != header_size
        || json_size > header_size - 8
    {
        return None;
    }
    let root: Value = serde_json::from_slice(slice(bytes, 16, json_size)?).ok()?;
    let files = root.get("files")?.as_object()?;
    let mut report = Report::new("Electron ASAR");
    let payload = 8 + header_size;
    if payload > bytes.len() {
        return None;
    }
    asar_files(files, "", &mut report, payload, bytes.len());
    Some(report)
}

fn asar_files(
    files: &serde_json::Map<String, Value>,
    parent: &str,
    report: &mut Report,
    payload_start: usize,
    file_size: usize,
) {
    for (name, value) in files {
        if report.entries.len() >= MAX_ENTRIES {
            report.truncated = true;
            break;
        }
        if parent.len().saturating_add(name.len()) >= MAX_NAME_BYTES {
            report.truncated = true;
            continue;
        }
        let name = format!("{parent}{name}");
        if let Some(children) = value.get("files").and_then(Value::as_object) {
            asar_files(
                children,
                &format!("{name}/"),
                report,
                payload_start,
                file_size,
            );
            continue;
        }
        let size = value.get("size").and_then(Value::as_u64);
        let link = value.get("link").and_then(Value::as_str);
        let unpacked = value.get("unpacked").and_then(Value::as_bool) == Some(true);
        let range = (!unpacked && link.is_none())
            .then(|| {
                let relative = value.get("offset")?.as_str()?.parse::<usize>().ok()?;
                let offset = payload_start.checked_add(relative)?;
                let size = usize::try_from(size?).ok()?;
                let end = offset.checked_add(size)?;
                (end <= file_size).then_some(offset..end)
            })
            .flatten();
        let detail = if let Some(link) = link {
            let end = link.floor_char_boundary(MAX_NAME_BYTES);
            format!("Link to {}", &link[..end])
        } else if unpacked {
            "Stored outside the archive".into()
        } else if range.is_none() {
            "Missing or out-of-range payload".into()
        } else {
            "Stored".into()
        };
        let mut entry = Entry::new(
            name,
            if link.is_some() {
                "Symbolic link"
            } else {
                "Archive member"
            },
            range.as_ref().map(|range| range.start),
            size,
            detail,
        );
        if let Some(range) = range {
            entry.payload = Some(Payload::Stored {
                offset: range.start,
                size: range.len(),
            });
        }
        report.add(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    #[test]
    fn embedded_asar_members_keep_their_original_offsets() {
        let header = br#"{"files":{"main.js":{"size":3,"offset":"0"},"native.node":{"size":4,"unpacked":true}}}"#;
        let aligned = header.len().next_multiple_of(4);
        let mut bytes = Vec::new();
        for value in [4, aligned + 8, aligned + 4, header.len()] {
            bytes.extend_from_slice(&(value as u32).to_le_bytes());
        }
        bytes.extend_from_slice(header);
        bytes.resize(aligned + 16, 0);
        let offset = bytes.len();
        bytes.extend_from_slice(b"1+2");
        let report = asar(&bytes).unwrap();
        let main = report.matching("main.js").next().unwrap();
        let native = report.matching("native.node").next().unwrap();
        assert_eq!(main.file_offset, Some(offset));
        assert_eq!(main.contents(&bytes).unwrap(), b"1+2".as_slice());
        assert!(!native.can_save());
        assert_eq!(native.file_offset, None);
    }

    #[test]
    fn zip_expansion_checks_size_and_checksum() {
        let plain = b"repeat repeat repeat";
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(plain).unwrap();
        let packed = encoder.finish().unwrap();
        let content = |crc| Payload::Zip {
            offset: 0,
            packed: packed.len(),
            size: plain.len(),
            crc,
            method: 8,
        };
        assert_eq!(
            content(crc32fast::hash(plain)).read(&packed).unwrap(),
            plain.as_slice()
        );
        assert!(content(0).read(&packed).is_err());
    }
}
