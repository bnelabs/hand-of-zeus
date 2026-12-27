//! Pure-Rust MS-LZX decompressor for decrypted Xbox 360 XEX2 normal compression (`compression_type == 2`).

use std::io::Write;

const MAX_LZX_SYMS: usize = 256 + 8 * 50; // 656 (max for 2 MiB window)
const NUM_LENGTH_SYMS: usize = 249;
const PRETREE_SYMS: usize = 20;
const ALIGNED_SYMS: usize = 8;

const EXTRA_BITS: [u8; 51] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

const fn build_pos_base() -> [u32; 51] {
    let mut base = [0u32; 51];
    let mut cur = 0u32;
    let mut i = 0usize;
    while i < 51 {
        base[i] = cur;
        cur = cur.saturating_add(1u32 << EXTRA_BITS[i]);
        i += 1;
    }
    base
}

const POS_BASE: [u32; 51] = build_pos_base();

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), String> {
        while self.bits < n {
            let word = if self.pos + 2 <= self.data.len() {
                let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
                self.pos += 2;
                w
            } else if self.pos + 1 == self.data.len() {
                let w = u16::from(self.data[self.pos]);
                self.pos += 1;
                w
            } else {
                return Err("Unexpected EOF in LZX bitstream.".into());
            };
            self.buf |= u64::from(word) << (48 - self.bits);
            self.bits += 16;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if n > 25 {
            return Err("LZX bit read exceeds maximum width.".into());
        }
        self.ensure(n)?;
        let val = (self.buf >> (64 - n)) as u32;
        self.buf <<= n;
        self.bits -= n;
        Ok(val)
    }

    fn peek_16(&mut self) -> u32 {
        while self.bits < 16 && self.pos + 2 <= self.data.len() {
            let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
            self.pos += 2;
            self.buf |= u64::from(w) << (48 - self.bits);
            self.bits += 16;
        }
        (self.buf >> 48) as u32
    }

    fn align_word_and_read_raw(
        &mut self,
        len: usize,
    ) -> Result<(&'a [u8], [u32; 3], bool), String> {
        // Align to 16-bit boundary: unwind unread whole 16-bit words back into byte position.
        while self.bits >= 16 {
            self.pos -= 2;
            self.bits -= 16;
        }
        self.bits = 0;
        self.buf = 0;

        let hdr = self
            .data
            .get(self.pos..self.pos + 12)
            .ok_or("Truncated LZX uncompressed block R-state.")?;
        let r0 = u32::from_le_bytes(hdr[0..4].try_into().map_err(|_| "Truncated LZX R0.")?);
        let r1 = u32::from_le_bytes(hdr[4..8].try_into().map_err(|_| "Truncated LZX R1.")?);
        let r2 = u32::from_le_bytes(hdr[8..12].try_into().map_err(|_| "Truncated LZX R2.")?);
        self.pos += 12;

        let raw_end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or("Truncated LZX uncompressed block payload.")?;
        let slice = &self.data[self.pos..raw_end];
        self.pos = raw_end;
        if len & 1 == 1 {
            if self.pos < self.data.len() {
                self.pos += 1;
            } else {
                return Err("Missing odd pad byte in LZX uncompressed block.".into());
            }
        }
        Ok((slice, [r0, r1, r2], self.pos == self.data.len()))
    }

    fn is_at_end(&self) -> bool {
        self.pos >= self.data.len() && self.bits == 0
    }
}

struct HuffTable {
    max_bits: u8,
    first_code: [u32; 17],
    first_idx: [usize; 17],
    counts: [u32; 17],
    syms: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u32; 17];
        let mut max_bits = 0u8;
        for &len in lengths {
            if len > 16 {
                return Err("Invalid LZX Huffman code length > 16.".into());
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
                max_bits = max_bits.max(len);
            }
        }
        let mut syms = vec![0u16; lengths.len()];
        let mut offsets = [0usize; 17];
        let mut total = 0usize;
        for bits in 1..=16 {
            offsets[bits] = total;
            total += counts[bits] as usize;
        }
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[usize::from(len)];
                syms[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        let mut first_code = [0u32; 17];
        let mut first_idx = [0usize; 17];
        let mut code = 0u32;
        let mut idx = 0usize;
        for bits in 1..=16 {
            first_code[bits] = code;
            first_idx[bits] = idx;
            code = code
                .checked_add(counts[bits])
                .ok_or("LZX Huffman code overflow.")?;
            if bits < 16 {
                code <<= 1;
            }
            idx += counts[bits] as usize;
        }
        if max_bits > 0 && code > (1u32 << 16) {
            return Err("Invalid LZX Huffman canonical tree.".into());
        }
        Ok(Self {
            max_bits,
            first_code,
            first_idx,
            counts,
            syms,
        })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        if self.max_bits == 0 {
            return Err("Attempted to decode from empty LZX Huffman table.".into());
        }
        let peek = br.peek_16();
        let mut len = 1u8;
        while len <= self.max_bits {
            if br.bits < len {
                br.ensure(len)?;
            }
            let code = (br.buf >> (64 - len)) as u32;
            let base = self.first_code[usize::from(len)];
            let cnt = self.counts[usize::from(len)];
            if code >= base && code - base < cnt {
                let sym = self.syms[self.first_idx[usize::from(len)] + (code - base) as usize];
                br.buf <<= len;
                br.bits -= len;
                return Ok(sym);
            }
            len += 1;
        }
        let _ = peek;
        Err("Invalid LZX Huffman codeword.".into())
    }
}

fn read_lzx_lengths(
    br: &mut BitReader<'_>,
    lengths: &mut [u8],
    first: usize,
    last: usize,
) -> Result<(), String> {
    let mut pre_lens = [0u8; PRETREE_SYMS];
    for len in &mut pre_lens {
        *len = br.read_bits(4)? as u8;
    }
    let pretree = HuffTable::from_lengths(&pre_lens)?;
    let mut i = first;
    while i < last {
        let code = usize::from(pretree.decode(br)?);
        match code {
            0..=16 => {
                let prev = i32::from(lengths[i]);
                lengths[i] = ((prev - code as i32 + 17) % 17) as u8;
                i += 1;
            }
            17 => {
                let run = (4 + br.read_bits(4)? as usize).min(last - i);
                lengths[i..i + run].fill(0);
                i += run;
            }
            18 => {
                let run = (20 + br.read_bits(5)? as usize).min(last - i);
                lengths[i..i + run].fill(0);
                i += run;
            }
            19 => {
                let run = (4 + br.read_bits(1)? as usize).min(last - i);
                let delta = usize::from(pretree.decode(br)?);
                if delta > 16 {
                    return Err("Invalid repeat delta in LZX pretree.".into());
                }
                let val = ((i32::from(lengths[i]) - delta as i32 + 17) % 17) as u8;
                lengths[i..i + run].fill(val);
                i += run;
            }
            _ => return Err("Invalid symbol in LZX pretree.".into()),
        }
    }
    Ok(())
}

fn num_pos_slots(window_size: usize) -> usize {
    let bits = window_size
        .next_power_of_two()
        .clamp(32 * 1024, 2 * 1024 * 1024)
        .trailing_zeros() as usize;
    match bits {
        15 => 30,
        16 => 32,
        17 => 34,
        18 => 36,
        19 => 38,
        20 => 42,
        _ => 50,
    }
}

pub(crate) fn decompress_xex_normal(
    data: &[u8],
    pe_data_off: usize,
    window_size: usize,
    mut block_size: usize,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    if block_size == 0 || pe_data_off >= data.len() {
        return Err("Empty XEX2 LZX payload.".into());
    }
    let mut pos = pe_data_off;
    let mut lzx_stream = Vec::new();
    let mut safety_blocks = 0usize;
    while block_size > 0 && safety_blocks < 4096 {
        safety_blocks += 1;
        let block_end = pos
            .checked_add(block_size)
            .filter(|&e| e <= data.len())
            .ok_or("Truncated XEX2 LZX block.")?;
        if block_size < 24 {
            return Err("Truncated XEX2 LZX block header.".into());
        }
        let next_block_size = data[pos..pos + 4]
            .try_into()
            .ok()
            .and_then(|b| usize::try_from(u32::from_be_bytes(b)).ok())
            .unwrap_or(0);
        let mut cursor = pos + 24;
        while cursor + 2 <= block_end {
            let chunk_sz = usize::from(u16::from_be_bytes([data[cursor], data[cursor + 1]]));
            cursor += 2;
            if chunk_sz == 0 {
                break;
            }
            let chunk_end = cursor
                .checked_add(chunk_sz)
                .filter(|&e| e <= block_end)
                .ok_or("Truncated XEX2 LZX chunk.")?;
            if lzx_stream.len().saturating_add(chunk_sz) > max_out {
                return Err("XEX2 compressed LZX stream exceeds limit.".into());
            }
            lzx_stream.extend_from_slice(&data[cursor..chunk_end]);
            cursor = chunk_end;
        }
        pos = block_end;
        block_size = next_block_size;
    }

    decompress_lzx_stream(&lzx_stream, window_size, max_out)
}

pub(crate) fn decompress_lzx_stream(
    stream: &[u8],
    window_size: usize,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    let pos_slots = num_pos_slots(window_size);
    let main_syms = (256 + 8 * pos_slots).min(MAX_LZX_SYMS);
    let mut main_lengths = vec![0u8; main_syms];
    let mut len_lengths = vec![0u8; NUM_LENGTH_SYMS];

    let mut br = BitReader::new(stream);
    let mut out = Vec::new();
    let mut r = [1u32; 3];

    // Check optional E8 translation flag present in some LZX streams?
    // In XEX2 LZX chunks start cleanly on block header (Wait: if MSB chunk starts with E8 bit, handle cleanly).
    while !br.is_at_end() {
        // Peek: if fewer than 3 bits remain cleanly, stop if trailing zeros
        if br.pos >= stream.len() && br.bits < 3 {
            break;
        }
        let block_type = match br.read_bits(3) {
            Ok(t) => t,
            Err(_) if out.is_empty() => return Err("Truncated LZX block header.".into()),
            Err(_) => break,
        };
        if block_type == 0 {
            break;
        }
        let block_len = br.read_bits(24)? as usize;
        if block_len == 0 {
            continue;
        }
        if out.len().saturating_add(block_len) > max_out {
            return Err("Decompressed XEX2 LZX output exceeds 256 MiB limit.".into());
        }

        match block_type {
            3 => {
                let (raw, new_r, _at_end) = br.align_word_and_read_raw(block_len)?;
                r = new_r;
                out.write_all(raw).map_err(|e| e.to_string())?;
            }
            1 | 2 => {
                let aligned_tree = if block_type == 2 {
                    let mut al_lens = [0u8; ALIGNED_SYMS];
                    for l in &mut al_lens {
                        *l = br.read_bits(3)? as u8;
                    }
                    Some(HuffTable::from_lengths(&al_lens)?)
                } else {
                    None
                };
                read_lzx_lengths(&mut br, &mut main_lengths, 0, 256)?;
                read_lzx_lengths(&mut br, &mut main_lengths, 256, main_syms)?;
                read_lzx_lengths(&mut br, &mut len_lengths, 0, NUM_LENGTH_SYMS)?;
                let main_tree = HuffTable::from_lengths(&main_lengths)?;
                let len_tree = if len_lengths.iter().any(|&l| l > 0) {
                    Some(HuffTable::from_lengths(&len_lengths)?)
                } else {
                    None
                };

                let target_len = out.len() + block_len;
                while out.len() < target_len {
                    let sym = usize::from(main_tree.decode(&mut br)?);
                    if sym < 256 {
                        out.push(sym as u8);
                        continue;
                    }
                    let m = sym - 256;
                    let len_hdr = m & 7;
                    let pos_slot = m >> 3;
                    if pos_slot >= pos_slots {
                        return Err("LZX match pos_slot out of range.".into());
                    }
                    let match_len = if len_hdr == 7 {
                        let extra_len = len_tree
                            .as_ref()
                            .ok_or("Missing LZX length tree.")?
                            .decode(&mut br)? as usize;
                        9 + extra_len
                    } else {
                        2 + len_hdr
                    };
                    let offset = match pos_slot {
                        0 => r[0] as usize,
                        1 => {
                            r.swap(0, 1);
                            r[0] as usize
                        }
                        2 => {
                            r.swap(0, 2);
                            r[0] as usize
                        }
                        _ => {
                            let extra = EXTRA_BITS[pos_slot];
                            let footer = if block_type == 2 && extra >= 3 {
                                let high = br.read_bits(extra - 3)? << 3;
                                let low = u32::from(
                                    aligned_tree
                                        .as_ref()
                                        .ok_or("Missing LZX aligned tree.")?
                                        .decode(&mut br)?,
                                );
                                high | low
                            } else {
                                br.read_bits(extra)?
                            };
                            let formatted = POS_BASE[pos_slot] + footer;
                            let off = formatted
                                .checked_sub(2)
                                .filter(|&o| o > 0)
                                .ok_or("Invalid LZX match offset.")?;
                            r[2] = r[1];
                            r[1] = r[0];
                            r[0] = off;
                            off as usize
                        }
                    };
                    if offset == 0 || offset > out.len() {
                        return Err("LZX backreference precedes start of output.".into());
                    }
                    for _ in 0..match_len {
                        let b = out[out.len() - offset];
                        out.push(b);
                    }
                }
                if out.len() != target_len {
                    return Err("LZX match overran declared block length.".into());
                }
            }
            _ => return Err(format!("Unsupported LZX block type {block_type}.")),
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        words: Vec<u16>,
        cur: u32,
        bits: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                words: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }

        fn write_bits(&mut self, val: u32, n: u8) {
            if n == 0 {
                return;
            }
            for shift in (0..n).rev() {
                self.cur = (self.cur << 1) | ((val >> shift) & 1);
                self.bits += 1;
                if self.bits == 16 {
                    self.words.push(self.cur as u16);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
        }

        fn align_16(&mut self) {
            if self.bits > 0 {
                self.words.push((self.cur << (16 - self.bits)) as u16);
                self.cur = 0;
                self.bits = 0;
            }
        }

        fn into_bytes(mut self) -> Vec<u8> {
            self.align_16();
            let mut out = Vec::with_capacity(self.words.len() * 2);
            for w in self.words {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out
        }
    }

    #[test]
    fn decodes_lzx_uncompressed_and_verbatim_blocks() {
        // Test 1: Uncompressed block (type=3, len=6) -> "MZ\0\0PE"
        let mut bw = BitWriter::new();
        bw.write_bits(3, 3);
        bw.write_bits(6, 24);
        bw.align_16();
        let mut stream = bw.into_bytes();
        for &r in &[1u32, 1, 1] {
            stream.extend_from_slice(&r.to_le_bytes());
        }
        stream.extend_from_slice(b"MZ\0\0PE");

        // Wrap in XEX2 single normal block
        let mut block = Vec::new();
        block.extend_from_slice(&0u32.to_be_bytes()); // next_block_size = 0
        block.extend_from_slice(&[0u8; 20]); // SHA1 placeholder
        block.extend_from_slice(&(stream.len() as u16).to_be_bytes());
        block.extend_from_slice(&stream);
        block.extend_from_slice(&0u16.to_be_bytes());

        let out = decompress_xex_normal(&block, 0, 0x8000, block.len(), 64 * 1024).unwrap();
        assert_eq!(&out, b"MZ\0\0PE");

        // Test 2: Verbatim Huffman block (type=1, len=6) producing "ABAAAA" via 2 literals + 1 match (pos_slot=3 => offset=1, len=4)
        // Use 4 symbols with length 2 in main tree: b'A' (65), b'B' (66), match_sym (256 + 3*8 + 2 = 282, len_hdr=2 => len=4), dummy (283)
        // Pretree uses 4 symbols with length 2: code 0 (delta 0), 15 (delta 15 => len=2 from 0), 17 (zero-run4), 18 (zero-run20)
        // Canonical codes for len=2: sorted syms [0->00, 15->01, 17->10, 18->11]
        let mut vb = BitWriter::new();
        vb.write_bits(1, 3); // block_type = Verbatim
        vb.write_bits(6, 24); // uncompressed len = 6
        let write_pretree = |bw: &mut BitWriter| {
            for s in 0..20u8 {
                bw.write_bits(if matches!(s, 0 | 15 | 17 | 18) { 2 } else { 0 }, 4);
            }
        };
        let emit_zeros = |bw: &mut BitWriter, mut count: usize| {
            while count >= 20 {
                let take = count.min(51);
                bw.write_bits(0b11, 2); // sym 18
                bw.write_bits((take - 20) as u32, 5);
                count -= take;
            }
            while count >= 4 {
                let take = count.min(19);
                bw.write_bits(0b10, 2); // sym 17
                bw.write_bits((take - 4) as u32, 4);
                count -= take;
            }
            while count > 0 {
                bw.write_bits(0b00, 2); // sym 0 (len 0)
                count -= 1;
            }
        };
        // Main tree first 256: syms 65 ('A'), 66 ('B')
        write_pretree(&mut vb);
        emit_zeros(&mut vb, 65);
        vb.write_bits(0b01, 2); // sym 15 => len=2 for 'A'
        vb.write_bits(0b01, 2); // sym 15 => len=2 for 'B'
        emit_zeros(&mut vb, 256 - 67);
        // Main tree 256..496 (window 32 KiB => 30 pos slots): syms 282, 283
        write_pretree(&mut vb);
        emit_zeros(&mut vb, 282 - 256);
        vb.write_bits(0b01, 2); // sym 15 => len=2 for 282
        vb.write_bits(0b01, 2); // sym 15 => len=2 for 283
        emit_zeros(&mut vb, 496 - 284);
        // Length tree (249 syms, unused => all 0)
        write_pretree(&mut vb);
        emit_zeros(&mut vb, 249);
        // Main canonical codes (4 syms len=2): 65->00, 66->01, 282->10, 283->11
        vb.write_bits(0b00, 2); // 'A'
        vb.write_bits(0b01, 2); // 'B'
        vb.write_bits(0b00, 2); // 'A' (so offset 1 = 'A')
        vb.write_bits(0b10, 2); // match pos_slot=3 (offset=1, 0 extra bits), len = 2+2 = 4 => "AAAA" ( Wait 1+1+1+4=7! use len_hdr=1 => sym 281 len=3 => "ABAAAA"!)
        // Wait: we set 282 (len=4). Total = 'A','B','A','A','A','A' = 7 bytes? No! Set target to 7 bytes ("ABAAAAA") or write len=3? 7 bytes is clean:
        let mut vb7 = BitWriter::new();
        vb7.write_bits(1, 3);
        vb7.write_bits(7, 24);
        write_pretree(&mut vb7);
        emit_zeros(&mut vb7, 65);
        vb7.write_bits(0b01, 2);
        vb7.write_bits(0b01, 2);
        emit_zeros(&mut vb7, 256 - 67);
        write_pretree(&mut vb7);
        emit_zeros(&mut vb7, 282 - 256);
        vb7.write_bits(0b01, 2);
        vb7.write_bits(0b01, 2);
        emit_zeros(&mut vb7, 496 - 284);
        write_pretree(&mut vb7);
        emit_zeros(&mut vb7, 249);
        vb7.write_bits(0b00, 2); // 'A'
        vb7.write_bits(0b01, 2); // 'B'
        vb7.write_bits(0b00, 2); // 'A'
        vb7.write_bits(0b10, 2); // match offset=1, len=4 -> "AAAA"
        let vstream = vb7.into_bytes();
        let vout = decompress_lzx_stream(&vstream, 0x8000, 64 * 1024).unwrap();
        assert_eq!(&vout, b"ABAAAAA");
    }
}
