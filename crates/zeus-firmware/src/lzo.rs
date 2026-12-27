#![forbid(unsafe_code)]

//! Pure-Rust LZO1X compressor and hardened decompressor (for UBIFS, SquashFS, and QNX IFS).

const MAX_DEFAULT_OUTPUT: usize = 64 * 1024 * 1024;

/// Decompress a standard LZO1X stream (with optional EOF marker `0x11 0x00 0x00`) using
/// strictly bounds-checked arithmetic so hostile/corrupt inputs never panic or overflow.
pub fn decompress_lzo1x(
    src: &[u8],
    expected_size: usize,
    max_output: usize,
) -> Result<Vec<u8>, String> {
    let cap = max_output.min(MAX_DEFAULT_OUTPUT);
    if expected_size > cap {
        return Err("LZO1X expanded size exceeds safety budget.".into());
    }
    if src.is_empty() {
        return Err("Empty LZO1X stream.".into());
    }
    let mut dst = Vec::with_capacity(expected_size.min(64 * 1024));
    let mut ip = 0usize;

    let mut t = usize::from(src[ip]);
    let mut skip_first_lit_check = false;
    if t > 17 {
        ip += 1;
        let len = t - 17;
        let end = ip
            .checked_add(len)
            .ok_or("LZO1X initial length overflow.")?;
        let slice = src
            .get(ip..end)
            .ok_or("Truncated LZO1X initial literal run.")?;
        if dst.len().saturating_add(slice.len()) > cap {
            return Err("LZO1X initial output exceeds safety budget.".into());
        }
        dst.extend_from_slice(slice);
        ip = end;
        if len < 4 {
            t = usize::from(*src.get(ip).ok_or("Truncated LZO1X stream.")?);
            ip += 1;
            skip_first_lit_check = true;
        } else {
            let next = usize::from(*src.get(ip).ok_or("Truncated LZO1X stream.")?);
            ip += 1;
            if next < 16 {
                let b2 = usize::from(*src.get(ip).ok_or("Truncated LZO1X initial match.")?);
                ip += 1;
                let off = 1 + 0x0800 + (next >> 2) + (b2 << 2);
                if off > dst.len() {
                    return Err("Invalid LZO1X initial match offset.".into());
                }
                if dst.len().saturating_add(3) > cap {
                    return Err("LZO1X output exceeds safety budget.".into());
                }
                for _ in 0..3 {
                    let b = dst[dst.len() - off];
                    dst.push(b);
                }
                let trail = next & 3;
                if trail > 0 {
                    let t_end = ip.checked_add(trail).ok_or("LZO1X trail overflow.")?;
                    let t_slice = src.get(ip..t_end).ok_or("Truncated LZO1X initial trail.")?;
                    if dst.len().saturating_add(t_slice.len()) > cap {
                        return Err("LZO1X output exceeds safety budget.".into());
                    }
                    dst.extend_from_slice(t_slice);
                    ip = t_end;
                }
                t = usize::from(*src.get(ip).ok_or("Truncated LZO1X stream.")?);
                ip += 1;
            } else {
                t = next;
            }
            skip_first_lit_check = true;
        }
    } else {
        t = usize::from(src[ip]);
        ip += 1;
    }

    'outer: loop {
        if !skip_first_lit_check && t < 16 {
            let mut len = t;
            if len == 0 {
                while *src.get(ip).ok_or("Truncated LZO1X zero-len.")? == 0 {
                    len = len
                        .checked_add(255)
                        .filter(|&l| l <= cap)
                        .ok_or("LZO1X literal length overflow.")?;
                    ip += 1;
                }
                let extra = usize::from(*src.get(ip).ok_or("Truncated LZO1X lit len.")?);
                ip += 1;
                len = len
                    .checked_add(15 + extra)
                    .ok_or("LZO1X literal length overflow.")?;
            }
            let copy_len = len
                .checked_add(3)
                .ok_or("LZO1X literal copy length overflow.")?;
            let end = ip
                .checked_add(copy_len)
                .ok_or("LZO1X literal end overflow.")?;
            let slice = src.get(ip..end).ok_or("Truncated LZO1X literal.")?;
            if dst.len().saturating_add(slice.len()) > cap {
                return Err("LZO1X output exceeds safety budget.".into());
            }
            dst.extend_from_slice(slice);
            ip = end;

            t = usize::from(*src.get(ip).ok_or("Truncated LZO1X after literal.")?);
            ip += 1;
            if t < 16 {
                let b2 = usize::from(*src.get(ip).ok_or("Truncated LZO1X match.")?);
                ip += 1;
                let off = 1 + 0x0800 + (t >> 2) + (b2 << 2);
                if off > dst.len() {
                    return Err("Invalid LZO1X offset.".into());
                }
                if dst.len().saturating_add(3) > cap {
                    return Err("LZO1X output exceeds safety budget.".into());
                }
                for _ in 0..3 {
                    let b = dst[dst.len() - off];
                    dst.push(b);
                }
                let trail = t & 3;
                if trail > 0 {
                    let t_end = ip.checked_add(trail).ok_or("LZO1X trail overflow.")?;
                    let t_slice = src.get(ip..t_end).ok_or("Truncated LZO1X trail.")?;
                    if dst.len().saturating_add(t_slice.len()) > cap {
                        return Err("LZO1X output exceeds safety budget.".into());
                    }
                    dst.extend_from_slice(t_slice);
                    ip = t_end;
                    t = usize::from(*src.get(ip).ok_or("Truncated LZO1X.")?);
                    ip += 1;
                    skip_first_lit_check = true;
                    continue 'outer;
                }
                t = usize::from(*src.get(ip).ok_or("Truncated LZO1X.")?);
                ip += 1;
            }
        }
        skip_first_lit_check = false;

        loop {
            let (m_len, m_off, trail) = if t >= 64 {
                let b2 = usize::from(*src.get(ip).ok_or("Truncated LZO1X M2.")?);
                ip += 1;
                let off = 1 + ((t >> 2) & 7) + (b2 << 3);
                let len = (t >> 5) - 1 + 2;
                (len, off, t & 3)
            } else if t >= 32 {
                let mut len = t & 31;
                if len == 0 {
                    while *src.get(ip).ok_or("Truncated LZO1X M3 len.")? == 0 {
                        len = len
                            .checked_add(255)
                            .filter(|&l| l <= cap)
                            .ok_or("LZO1X M3 length overflow.")?;
                        ip += 1;
                    }
                    let extra = usize::from(*src.get(ip).ok_or("Truncated LZO1X M3 byte.")?);
                    ip += 1;
                    len = len
                        .checked_add(31 + extra)
                        .ok_or("LZO1X M3 length overflow.")?;
                }
                let b1 = usize::from(*src.get(ip).ok_or("Truncated LZO1X M3 off1.")?);
                let b2 = usize::from(*src.get(ip + 1).ok_or("Truncated LZO1X M3 off2.")?);
                ip += 2;
                let off = 1 + (b1 >> 2) + (b2 << 6);
                (len + 2, off, b1 & 3)
            } else if t >= 16 {
                let mut len = t & 7;
                let off_hi = (t & 8) << 11;
                if len == 0 {
                    while *src.get(ip).ok_or("Truncated LZO1X M4 len.")? == 0 {
                        len = len
                            .checked_add(255)
                            .filter(|&l| l <= cap)
                            .ok_or("LZO1X M4 length overflow.")?;
                        ip += 1;
                    }
                    let extra = usize::from(*src.get(ip).ok_or("Truncated LZO1X M4 byte.")?);
                    ip += 1;
                    len = len
                        .checked_add(7 + extra)
                        .ok_or("LZO1X M4 length overflow.")?;
                }
                let b1 = usize::from(*src.get(ip).ok_or("Truncated LZO1X M4 off1.")?);
                let b2 = usize::from(*src.get(ip + 1).ok_or("Truncated LZO1X M4 off2.")?);
                ip += 2;
                let off = off_hi + (b1 >> 2) + (b2 << 6);
                if off == 0 {
                    return Ok(dst);
                }
                (len + 2, off + 0x4000, b1 & 3)
            } else {
                let b2 = usize::from(*src.get(ip).ok_or("Truncated LZO1X M1.")?);
                ip += 1;
                let off = 1 + (t >> 2) + (b2 << 2);
                (2, off, t & 3)
            };

            if m_off == 0 || m_off > dst.len() {
                return Err("Invalid LZO1X back-reference offset.".into());
            }
            if dst.len().saturating_add(m_len).saturating_add(trail) > cap {
                return Err("LZO1X output exceeds safety budget.".into());
            }
            for _ in 0..m_len {
                let b = dst[dst.len() - m_off];
                dst.push(b);
            }
            if trail > 0 {
                let t_end = ip.checked_add(trail).ok_or("LZO1X trail overflow.")?;
                let t_slice = src.get(ip..t_end).ok_or("Truncated LZO1X trail.")?;
                dst.extend_from_slice(t_slice);
                ip = t_end;
                t = usize::from(*src.get(ip).ok_or("Truncated LZO1X next.")?);
                ip += 1;
                skip_first_lit_check = true;
                break;
            }
            t = usize::from(*src.get(ip).ok_or("Truncated LZO1X next.")?);
            ip += 1;
            if t < 16 {
                break;
            }
        }
    }
}

fn emit_literal_run(out: &mut Vec<u8>, lits: &[u8], is_first: bool, trail_idx: Option<usize>) {
    if lits.is_empty() {
        return;
    }
    if is_first && lits.len() <= 238 {
        out.push((lits.len() + 17) as u8);
        out.extend_from_slice(lits);
        return;
    }
    if lits.len() <= 3
        && let Some(tidx) = trail_idx
    {
        out[tidx] |= lits.len() as u8;
        out.extend_from_slice(lits);
        return;
    }
    // Literal count >= 4 (or first literal run > 238 bytes)
    let len = lits.len();
    if len <= 18 {
        out.push((len - 3) as u8);
    } else {
        out.push(0);
        let extra = len - 19;
        let zeros = extra / 255;
        out.resize(out.len() + zeros, 0);
        out.push(((extra % 255) + 1) as u8);
    }
    out.extend_from_slice(lits);
}

fn emit_match(out: &mut Vec<u8>, m_len: usize, m_off: usize) -> usize {
    if m_off <= 2048 && (3..=8).contains(&m_len) {
        let d = m_off - 1;
        let idx = out.len();
        out.push((((m_len - 1) << 5) | ((d & 7) << 2)) as u8);
        out.push((d >> 3) as u8);
        return idx;
    }
    if m_off <= 16384 {
        let d = m_off - 1;
        let rem = m_len - 2;
        if rem <= 31 {
            out.push((32 | rem) as u8);
        } else {
            out.push(32);
            let extra = rem - 32;
            let zeros = extra / 255;
            out.resize(out.len() + zeros, 0);
            out.push(((extra % 255) + 1) as u8);
        }
        let idx = out.len();
        out.push(((d & 63) << 2) as u8);
        out.push((d >> 6) as u8);
        return idx;
    }
    let d = m_off - 0x4000;
    let hi_bit = (d >> 11) & 8;
    let rem = m_len - 2;
    if rem <= 7 {
        out.push((16 | hi_bit | rem) as u8);
    } else {
        out.push((16 | hi_bit) as u8);
        let extra = rem - 8;
        let zeros = extra / 255;
        out.resize(out.len() + zeros, 0);
        out.push(((extra % 255) + 1) as u8);
    }
    let idx = out.len();
    out.push(((d & 63) << 2) as u8);
    out.push(((d >> 6) & 0xFF) as u8);
    idx
}

/// Pure-Rust LZO1X-1 compressor producing standard LZO1X streams terminated with EOF `0x11 0x00 0x00`.
pub fn compress_lzo1x(src: &[u8]) -> Vec<u8> {
    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut out = Vec::with_capacity(src.len() + src.len() / 16 + 16);
    if src.is_empty() {
        out.extend_from_slice(&[0x11, 0x00, 0x00]);
        return out;
    }
    if src.len() < 4 {
        emit_literal_run(&mut out, src, true, None);
        out.extend_from_slice(&[0x11, 0x00, 0x00]);
        return out;
    }

    let mut dict = vec![u32::MAX; HASH_SIZE];
    let mut ip = 0usize;
    let mut lit_start = 0usize;
    let mut is_first = true;
    let mut last_trail_idx: Option<usize> = None;

    while ip + 4 <= src.len() {
        let v = u32::from_le_bytes(src[ip..ip + 4].try_into().unwrap());
        let h = (((v.wrapping_mul(0x1824_429D)) >> (32 - HASH_BITS)) as usize) & (HASH_SIZE - 1);
        let prev = dict[h];
        dict[h] = ip as u32;

        let mut matched = None;
        if prev != u32::MAX {
            let m_pos = prev as usize;
            let dist = ip - m_pos;
            if (1..=49151).contains(&dist)
                && src[m_pos..m_pos + 3] == src[ip..ip + 3]
                && (dist <= 2048 || src[m_pos + 3] == src[ip + 3])
            {
                let mut m_len = 3usize;
                while ip + m_len < src.len()
                    && src[m_pos + m_len] == src[ip + m_len]
                    && m_len < 65535
                {
                    m_len += 1;
                }
                if dist <= 16384 || m_len >= 3 {
                    matched = Some((m_len, dist));
                }
            }
        }

        if let Some((m_len, dist)) = matched {
            let lits = &src[lit_start..ip];
            if !lits.is_empty() {
                emit_literal_run(&mut out, lits, is_first, last_trail_idx);
            }
            let tidx = emit_match(&mut out, m_len, dist);
            is_first = false;
            last_trail_idx = Some(tidx);
            ip += m_len;
            lit_start = ip;
        } else {
            ip += 1;
        }
    }

    let rem_lits = &src[lit_start..];
    if !rem_lits.is_empty() {
        emit_literal_run(&mut out, rem_lits, is_first, last_trail_idx);
    }
    out.extend_from_slice(&[0x11, 0x00, 0x00]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo1x_roundtrips_real_and_edge_payloads() {
        let mut mixed = Vec::new();
        for i in 0..400 {
            mixed.extend_from_slice(b"zeus-firmware UBIFS & SquashFS LZO1X verification payload ");
            mixed.push((i & 0xFF) as u8);
        }
        let samples: Vec<&[u8]> = vec![
            b"",
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"hello world",
            &[b'A'; 300],
            &mixed,
        ];
        for s in samples {
            let comp = compress_lzo1x(s);
            let dec = decompress_lzo1x(&comp, s.len(), 64 * 1024 * 1024).unwrap();
            assert_eq!(dec, s);
        }

        // Hostile / malformed inputs fail closed without panic.
        assert!(decompress_lzo1x(&[], 0, 1024).is_err());
        assert!(decompress_lzo1x(&[0x00; 32], 0, 1024).is_err());
        assert!(decompress_lzo1x(&[0xFF, 0xFF, 0xFF], 0, 1024).is_err());
    }
}
