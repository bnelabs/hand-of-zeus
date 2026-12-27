#![forbid(unsafe_code)]

use zeus_core::arch::{Architecture, Endian, Layout, Section, Symbol, SymbolKind};

const COFF1_MAGIC: u16 = 0x00C1;
const COFF2_MAGIC: u16 = 0x00C2;
const TARGET_C28X: u16 = 0x009D;

const STYP_DSECT: u32 = 0x0001;
const STYP_NOLOAD: u32 = 0x0002;
const STYP_COPY: u32 = 0x0010;
const STYP_TEXT: u32 = 0x0020;
const STYP_DATA: u32 = 0x0040;
const STYP_BSS: u32 = 0x0080;

fn le16(data: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn le32(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn coff_name(raw: &[u8], strtab: &[u8]) -> String {
    if raw.len() >= 8 && raw[..4] == [0, 0, 0, 0] {
        let off = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        if let Some(tail) = strtab.get(off..) {
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(tail.len().min(512));
            return String::from_utf8_lossy(&tail[..end]).into_owned();
        }
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

pub fn looks_like_ti_coff(data: &[u8]) -> bool {
    let Some(magic) = le16(data, 0) else {
        return false;
    };
    let Some(nscns) = le16(data, 2) else {
        return false;
    };
    let Some(opthdr) = le16(data, 16) else {
        return false;
    };
    let Some(target) = le16(data, 20) else {
        return false;
    };
    matches!(magic, COFF1_MAGIC | COFF2_MAGIC)
        && target == TARGET_C28X
        && nscns > 0
        && matches!(opthdr, 0 | 28)
}

pub fn parse_ti_coff(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 22 {
        return Err("Truncated TI COFF header.".into());
    }
    let magic = le16(data, 0).ok_or("Truncated TI COFF magic.")?;
    let is_coff2 = match magic {
        COFF1_MAGIC => false,
        COFF2_MAGIC => true,
        _ => return Err("Unsupported TI COFF version.".into()),
    };
    let target_id = le16(data, 20).ok_or("Truncated TI COFF target ID.")?;
    if target_id != TARGET_C28X {
        return Err(format!("Unsupported TI COFF target ID 0x{target_id:04X}."));
    }
    let nscns = usize::from(le16(data, 2).ok_or("Truncated TI COFF section count.")?);
    let symptr = le32(data, 8).unwrap_or(0) as usize;
    let nsyms = le32(data, 12).unwrap_or(0) as usize;
    let opthdr = usize::from(le16(data, 16).ok_or("Truncated TI COFF optional header size.")?);
    let hdr_size = 22usize;
    let sec_table_off = hdr_size
        .checked_add(opthdr)
        .ok_or("TI COFF header overflow.")?;
    let sec_stride = if is_coff2 { 48usize } else { 40usize };
    let sec_table_bytes = nscns
        .checked_mul(sec_stride)
        .ok_or("TI COFF section table overflow.")?;
    if sec_table_off
        .checked_add(sec_table_bytes)
        .is_none_or(|end| end > data.len())
    {
        return Err("Truncated TI COFF section table.".into());
    }

    let mut layout = Layout::new("TI COFF2", Architecture::TiC28x, Endian::Little, 32);
    if !is_coff2 {
        layout.format = "TI COFF1";
    }
    if opthdr >= 28 {
        let entry = le32(data, hdr_size + 16).unwrap_or(0);
        if entry != 0 {
            layout.entry = Some(u64::from(entry));
        }
    }

    let strtab_off = symptr.saturating_add(nsyms.saturating_mul(18));
    let strtab = data.get(strtab_off..).unwrap_or(&[]);

    let mut sec_flags = Vec::with_capacity(nscns);
    for idx in 0..nscns {
        let off = sec_table_off + idx * sec_stride;
        let name = coff_name(&data[off..off + 8], strtab);
        let vaddr = le32(data, off + 12).unwrap_or(0);
        let size_words = le32(data, off + 16).unwrap_or(0);
        let scnptr = le32(data, off + 20).unwrap_or(0) as usize;
        let flags = if is_coff2 {
            le32(data, off + 40).unwrap_or(0)
        } else {
            u32::from(le16(data, off + 36).unwrap_or(0))
        };
        sec_flags.push(flags);
        if size_words == 0 || (flags & (STYP_DSECT | STYP_NOLOAD | STYP_COPY)) != 0 {
            continue;
        }
        let is_bss = (flags & STYP_BSS) != 0 || scnptr == 0;
        let raw_bytes = usize::try_from(size_words)
            .ok()
            .and_then(|w| w.checked_mul(2))
            .unwrap_or(0);
        let file_size = if is_bss || scnptr >= data.len() {
            0
        } else {
            raw_bytes.min(data.len() - scnptr)
        };
        let executable = (flags & STYP_TEXT) != 0 || name == ".text";
        let writable = (flags & (STYP_DATA | STYP_BSS)) != 0;
        layout.sections.push(Section {
            group: "COFF".into(),
            name,
            address: u64::from(vaddr),
            size: u64::from(size_words),
            offset: if is_bss { 0 } else { scnptr },
            file_size,
            executable,
            writable,
            data: None,
        });
    }

    if symptr > 0 && nsyms > 0 && symptr < data.len() {
        let mut i = 0usize;
        while i < nsyms {
            let off = symptr.saturating_add(i.saturating_mul(18));
            let Some(entry) = data.get(off..off + 18) else {
                break;
            };
            let sclass = entry[16];
            let numaux = usize::from(entry[17]);
            let scnum = i16::from_le_bytes([entry[12], entry[13]]);
            let value = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
            if scnum > 0 && matches!(sclass, 2 | 3) {
                let sym_name = coff_name(&entry[..8], strtab);
                let sec_idx = usize::from((scnum - 1) as u16);
                let is_exec = sec_flags
                    .get(sec_idx)
                    .is_some_and(|&f| (f & STYP_TEXT) != 0);
                let addr = u64::from(value);
                if !sym_name.is_empty() && !sym_name.starts_with('.') {
                    if is_exec {
                        layout.function_starts.push(addr);
                    }
                    layout.symbols.push(Symbol {
                        name: sym_name,
                        address: Some(addr),
                        size: 0,
                        kind: if is_exec {
                            SymbolKind::Function
                        } else {
                            SymbolKind::Data
                        },
                    });
                }
            }
            i += 1 + numaux;
        }
    }
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_c28x_coff2_with_word_addresses_and_symbols() {
        // Construct minimal valid TI COFF2 C28x image:
        // 22B header + 28B opt header + 2 * 48B section headers = 146B
        let mut buf = vec![0u8; 0x200];
        // Header
        buf[0..2].copy_from_slice(&COFF2_MAGIC.to_le_bytes());
        buf[2..4].copy_from_slice(&2u16.to_le_bytes());
        let symptr = 0x120u32;
        buf[8..12].copy_from_slice(&symptr.to_le_bytes());
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());
        buf[16..18].copy_from_slice(&28u16.to_le_bytes());
        buf[20..22].copy_from_slice(&TARGET_C28X.to_le_bytes());
        // Optional header: entry = 0x003F_0000 (word address)
        buf[22 + 16..22 + 20].copy_from_slice(&0x003F_0000u32.to_le_bytes());
        // Section 0: .text at 0x003F_0000, 4 words (8 bytes) at file offset 0x100
        let s0 = 50usize;
        buf[s0..s0 + 5].copy_from_slice(b".text");
        buf[s0 + 12..s0 + 16].copy_from_slice(&0x003F_0000u32.to_le_bytes());
        buf[s0 + 16..s0 + 20].copy_from_slice(&4u32.to_le_bytes());
        buf[s0 + 20..s0 + 24].copy_from_slice(&0x100u32.to_le_bytes());
        buf[s0 + 40..s0 + 44].copy_from_slice(&STYP_TEXT.to_le_bytes());
        // Section 1: .ebss at 0x0000_8000, 16 words (BSS)
        let s1 = s0 + 48;
        buf[s1..s1 + 5].copy_from_slice(b".ebss");
        buf[s1 + 12..s1 + 16].copy_from_slice(&0x0000_8000u32.to_le_bytes());
        buf[s1 + 16..s1 + 20].copy_from_slice(&16u32.to_le_bytes());
        buf[s1 + 40..s1 + 44].copy_from_slice(&STYP_BSS.to_le_bytes());
        // Code payload at 0x100
        buf[0x100..0x108].copy_from_slice(&[0x00, 0x77, 0x06, 0x00, 0x00, 0x77, 0x06, 0x00]);
        // Symbol 0: "_foc_step" at 0x003F_0000, section 1, C_EXT
        let str_off = 4u32;
        buf[symptr as usize + 4..symptr as usize + 8].copy_from_slice(&str_off.to_le_bytes());
        buf[symptr as usize + 8..symptr as usize + 12]
            .copy_from_slice(&0x003F_0000u32.to_le_bytes());
        buf[symptr as usize + 12..symptr as usize + 14].copy_from_slice(&1i16.to_le_bytes());
        buf[symptr as usize + 16] = 2; // C_EXT
        let strtab = symptr as usize + 18;
        buf[strtab..strtab + 4].copy_from_slice(&14u32.to_le_bytes());
        buf[strtab + 4..strtab + 14].copy_from_slice(b"_foc_step\0");

        assert!(looks_like_ti_coff(&buf));
        let layout = parse_ti_coff(&buf).unwrap();
        assert_eq!(layout.architecture, Architecture::TiC28x);
        assert_eq!(layout.entry, Some(0x003F_0000));
        assert_eq!(layout.sections.len(), 2);
        assert_eq!(layout.sections[0].size, 4);
        assert_eq!(layout.sections[0].file_size, 8);
        assert!(layout.sections[0].executable);
        assert_eq!(layout.sections[1].size, 16);
        assert_eq!(layout.sections[1].file_size, 0);
        assert!(layout.sections[1].writable);
        assert_eq!(layout.function_starts, vec![0x003F_0000]);
        assert_eq!(layout.symbols[0].name, "_foc_step");
    }
}
