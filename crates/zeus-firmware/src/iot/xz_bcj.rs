#![forbid(unsafe_code)]

//! Pure-Rust XZ stream decompressor with BCJ filter support (`x86`, `PowerPC`, `IA64` stub,
//! `ARM`, `ARMThumb`, `SPARC`) on top of `lzma_rs::lzma2_decompress`.

use std::io::Cursor;

fn read_vli(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..9 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn bcj_arm_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        if buf[i + 3] == 0xEB {
            let raw =
                (u32::from(buf[i]) | (u32::from(buf[i + 1]) << 8) | (u32::from(buf[i + 2]) << 16))
                    << 2;
            let dest = raw.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(8));
            let enc = dest >> 2;
            buf[i] = enc as u8;
            buf[i + 1] = (enc >> 8) as u8;
            buf[i + 2] = (enc >> 16) as u8;
        }
        i += 4;
    }
}

fn bcj_armthumb_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        if (buf[i + 1] & 0xF8) == 0xF0 && (buf[i + 3] & 0xF8) == 0xF8 {
            let src = ((u32::from(buf[i + 1] & 0x07) << 19)
                | (u32::from(buf[i]) << 11)
                | (u32::from(buf[i + 3] & 0x07) << 8)
                | u32::from(buf[i + 2]))
                << 1;
            let dest = src.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(4));
            let enc = dest >> 1;
            buf[i + 1] = 0xF0 | ((enc >> 19) & 0x07) as u8;
            buf[i] = (enc >> 11) as u8;
            buf[i + 3] = 0xF8 | ((enc >> 8) & 0x07) as u8;
            buf[i + 2] = enc as u8;
            i += 2;
        }
        i += 2;
    }
}

fn bcj_powerpc_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let b0 = buf[i];
        let b3 = buf[i + 3];
        if (b0 >> 2) == 0x12 && (b3 & 0x03) == 1 {
            let src = (u32::from(b0 & 0x03) << 24)
                | (u32::from(buf[i + 1]) << 16)
                | (u32::from(buf[i + 2]) << 8)
                | u32::from(b3 & 0xFC);
            let dest = src.wrapping_sub(now_pos.wrapping_add(i as u32));
            buf[i] = 0x48 | ((dest >> 24) & 0x03) as u8;
            buf[i + 1] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 3] = (b3 & 0x03) | (dest & 0xFC) as u8;
        }
        i += 4;
    }
}

fn bcj_sparc_decode(buf: &mut [u8], now_pos: u32) {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        if (buf[i] == 0x40 && (buf[i + 1] & 0xC0) == 0)
            || (buf[i] == 0x7F && (buf[i + 1] & 0xC0) == 0xC0)
        {
            let src = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
            let dest = (src << 2).wrapping_sub(now_pos.wrapping_add(i as u32));
            let d = dest >> 2;
            let val = (((0u32.wrapping_sub((d >> 22) & 1)) << 22) & 0x3FFF_FFFF)
                | (d & 0x3FFF_FFFF)
                | 0x4000_0000;
            buf[i..i + 4].copy_from_slice(&val.to_be_bytes());
        }
        i += 4;
    }
}

fn bcj_x86_decode(buf: &mut [u8], now_pos: u32) {
    const MASK_ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_mask: u32 = 0;
    let mut prev_pos: isize = -5;
    let mut i = 0usize;
    if buf.len() < 5 {
        return;
    }
    let limit = buf.len() - 5;
    while i <= limit {
        if (buf[i] & 0xFE) != 0xE8 {
            i += 1;
            continue;
        }
        let offset = (i as isize) - prev_pos;
        if offset > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (offset - 1)) & 7;
            if prev_mask != 0
                && (!MASK_ALLOWED[prev_mask as usize]
                    || matches!(
                        buf[i + 4 - usize::from(MASK_TO_BIT[prev_mask as usize])],
                        0x00 | 0xFF
                    ))
            {
                prev_pos = i as isize;
                prev_mask = (prev_mask << 1) | 1;
                i += 1;
                continue;
            }
        }
        prev_pos = i as isize;
        let b4 = buf[i + 4];
        if b4 == 0x00 || b4 == 0xFF {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], b4]);
            loop {
                let dest = src.wrapping_sub(now_pos.wrapping_add(i as u32).wrapping_add(5));
                if prev_mask == 0 {
                    src = dest;
                    break;
                }
                let j = usize::from(MASK_TO_BIT[prev_mask as usize]);
                let test_b = (dest >> (24 - j * 8)) as u8;
                if test_b != 0x00 && test_b != 0xFF {
                    src = dest;
                    break;
                }
                src = dest ^ ((1u32 << (32 - j * 8)).wrapping_sub(1));
            }
            let out = (src & 0x01FF_FFFF)
                | if (src & 0x0100_0000) != 0 {
                    0xFF00_0000
                } else {
                    0
                };
            buf[i + 1..i + 5].copy_from_slice(&out.to_le_bytes());
            i += 5;
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << 1) | 1;
            i += 1;
        }
    }
}

/// Decompress an XZ stream that may include BCJ filters (`x86`, `PowerPC`, `ARM`, `ARMThumb`, `SPARC`)
/// into `out` in pure Rust.
pub fn decompress_xz_with_bcj(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    if bytes.len() < 12 || &bytes[..6] != b"\xFD7zXZ\0" {
        return Err("Invalid XZ stream header.".into());
    }
    let check_id = bytes[7] & 0x0F;
    let check_len = match check_id {
        0 => 0usize,
        1 => 4,
        4 => 8,
        10 => 32,
        other => return Err(format!("Unsupported XZ check ID {other}.")),
    };

    let mut pos = 12usize;
    while pos < bytes.len() {
        let hdr_byte = *bytes.get(pos).ok_or("Truncated XZ block header.")?;
        if hdr_byte == 0 {
            break; // XZ Index
        }
        let hdr_len = (usize::from(hdr_byte) + 1) * 4;
        if pos + hdr_len > bytes.len() {
            return Err("Truncated XZ block header.".into());
        }
        let flags = bytes[pos + 1];
        let num_filters = usize::from(flags & 0x03) + 1;
        let mut hpos = pos + 2;
        if (flags & 0x40) != 0 {
            let _ = read_vli(bytes, &mut hpos).ok_or("Invalid XZ compressed_size VLI.")?;
        }
        if (flags & 0x80) != 0 {
            let _ = read_vli(bytes, &mut hpos).ok_or("Invalid XZ uncompressed_size VLI.")?;
        }
        let mut filters = Vec::with_capacity(num_filters);
        for _ in 0..num_filters {
            let fid = read_vli(bytes, &mut hpos).ok_or("Invalid XZ filter ID VLI.")?;
            let plen = read_vli(bytes, &mut hpos).ok_or("Invalid XZ filter prop len.")? as usize;
            let props = bytes
                .get(hpos..hpos + plen)
                .ok_or("Truncated XZ filter props.")?;
            hpos += plen;
            filters.push((fid, props.to_vec()));
        }

        let payload_start = pos + hdr_len;
        let Some((last_fid, _)) = filters.last() else {
            return Err("Empty XZ filter chain.".into());
        };
        if *last_fid != 0x21 {
            return Err(format!(
                "Expected LZMA2 (0x21) last filter, got 0x{last_fid:x}."
            ));
        }

        let mut cursor = Cursor::new(&bytes[payload_start..]);
        let start_out = out.len();
        lzma_rs::lzma2_decompress(&mut cursor, out)
            .map_err(|e| format!("XZ/LZMA2 decompression error: {e}"))?;

        let block_slice = &mut out[start_out..];
        // Apply inverse BCJ filters in reverse order (from LZMA2 back toward outer filter)
        for (fid, props) in filters[..filters.len() - 1].iter().rev() {
            let start_offset = if props.len() == 4 {
                u32::from_le_bytes([props[0], props[1], props[2], props[3]])
            } else {
                0
            };
            match *fid {
                0x04 => bcj_x86_decode(block_slice, start_offset),
                0x05 => bcj_powerpc_decode(block_slice, start_offset),
                0x07 => bcj_arm_decode(block_slice, start_offset),
                0x08 => bcj_armthumb_decode(block_slice, start_offset),
                0x09 => bcj_sparc_decode(block_slice, start_offset),
                other => return Err(format!("Unsupported XZ filter ID 0x{other:x}.")),
            }
        }

        let consumed = usize::try_from(cursor.position()).unwrap_or(0);
        let padded = (consumed + 3) & !3;
        pos = payload_start
            .saturating_add(padded)
            .saturating_add(check_len);
    }
    Ok(())
}
