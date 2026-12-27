#![forbid(unsafe_code)]

// lzma-rs buffers an LZMA2 dictionary until a reset. Verify the size declared
// by the actual chunk headers before decoding an OTA replacement.
use std::io::{self, Read};

const MAX_REPLACEMENT: u64 = 32 * 1024 * 1024;

pub(super) fn check_replacement(input: &mut impl Read, size: u64) -> Result<(), String> {
    if size > MAX_REPLACEMENT {
        return Err("XZ OTA replacement exceeds the 32 MiB decoded operation budget.".into());
    }
    let header = read::<12>(input)?;
    if &header[..6] != b"\xfd7zXZ\0" || header[6] != 0 {
        return Err("Invalid XZ OTA stream header.".into());
    }
    let integrity_bytes = match header[7] {
        0 => 0,
        1 => 4,
        4 => 8,
        _ => return Err("Unsupported XZ OTA integrity check.".into()),
    };
    let mut decoded = 0u64;
    loop {
        let block_header = read::<1>(input)?[0];
        if block_header == 0 {
            break;
        }
        let header_size = (u64::from(block_header) + 1) * 4;
        skip(input, header_size - 1)?;
        let mut packed_total = 0u64;
        loop {
            let control = read::<1>(input)?[0];
            packed_total += 1;
            let (unpacked, packed, extra) = match control {
                0 => break,
                1 | 2 => {
                    let size = u64::from(u16::from_be_bytes(read(input)?)) + 1;
                    (size, size, 2)
                }
                0x80..=0xff => {
                    let low = u64::from(u16::from_be_bytes(read(input)?));
                    let size = (u64::from(control & 0x1f) * 65536 + low) + 1;
                    let packed = u64::from(u16::from_be_bytes(read(input)?)) + 1;
                    let properties = u64::from(control >= 0xc0);
                    skip(input, properties)?;
                    (size, packed, 4 + properties)
                }
                _ => return Err("Invalid LZMA2 OTA chunk control.".into()),
            };
            decoded = decoded
                .checked_add(unpacked)
                .filter(|&n| n <= size)
                .ok_or("XZ OTA chunk headers declare more data than the destination.")?;
            skip(input, packed)?;
            packed_total = packed_total
                .checked_add(packed + extra)
                .ok_or("XZ packed size overflow.")?;
        }
        let padding = (4 - packed_total % 4) % 4;
        skip(input, padding + integrity_bytes)?;
    }
    if decoded != size {
        return Err("XZ OTA chunk sizes disagree with the destination.".into());
    }
    Ok(())
}

fn read<const N: usize>(input: &mut impl Read) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn skip(input: &mut impl Read, length: u64) -> Result<(), String> {
    let read = io::copy(&mut input.take(length), &mut io::sink()).map_err(|e| e.to_string())?;
    if read != length {
        return Err("Truncated XZ OTA block.".into());
    }
    Ok(())
}
