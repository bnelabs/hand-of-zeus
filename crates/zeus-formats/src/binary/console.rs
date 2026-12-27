use super::{Layout, Section, Symbol, SymbolKind};
use std::sync::Arc;
use zeus_core::arch::{Architecture, Endian, RawOptions};
use zeus_core::mapping::{BankController, MemoryBank};

const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const SWITCH_IMAGE_BASE: u64 = 0x0071_0000_0000;
const GBA_LOGO_PREFIX: [u8; 8] = [0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21];
const GB_LOGO_PREFIX: [u8; 8] = [0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B];

fn le16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?))
}

fn le32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn be32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn cstr(data: &[u8], off: usize) -> String {
    let slice = data.get(off..).unwrap_or_default();
    let end = slice
        .iter()
        .take(512)
        .position(|&b| b == 0)
        .unwrap_or(slice.len().min(512));
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub(crate) fn is_text_hex_format(data: &[u8]) -> bool {
    parse_ihex(data, None).is_ok() || parse_srec(data, None).is_ok() || is_uf2(data)
}

pub(crate) fn is_uf2(data: &[u8]) -> bool {
    data.len() >= 512
        && data.len().is_multiple_of(512)
        && le32(data, 0) == Some(0x0A32_4655)
        && le32(data, 4) == Some(0x9E5D_5157)
        && le32(data, 508) == Some(0x0AB1_6F30)
}

pub(crate) fn has_console_header(data: &[u8]) -> bool {
    data.starts_with(b"NSO0")
        || (data.len() >= 0x20 && data.get(0x10..0x14) == Some(b"NRO0"))
        || is_ps_self(data)
        || data.starts_with(b"XBEH")
        || data.starts_with(b"XEX2")
        || is_valid_dol(data)
        || is_valid_rel(data)
        || is_n64_rom(data)
        || is_gba_rom(data)
        || is_nds_rom(data)
        || data.starts_with(b"3DSX")
        || is_ines_rom(data)
        || detect_snes_header(data).is_some()
        || is_gb_rom(data)
        || (data.len() >= 0x800 && data.starts_with(b"PS-X EXE"))
        || wasm_has_code_section(data)
        || crate::wasm::wasm_is_truncated(data)
        || is_text_hex_format(data)
}

pub(crate) fn parse_console(
    data: &[u8],
    raw_override: Option<RawOptions>,
) -> Option<Result<Layout, String>> {
    if let Some(opts) = raw_override {
        if parse_ihex(data, None).is_ok() {
            return Some(parse_ihex(data, Some(opts)));
        }
        if parse_srec(data, None).is_ok() {
            return Some(parse_srec(data, Some(opts)));
        }
        if is_uf2(data) {
            return Some(parse_uf2(data, Some(opts)));
        }
        return None;
    }

    if data.starts_with(b"NSO0") {
        return Some(parse_nso0(data));
    }
    if data.len() >= 0x20 && data.get(0x10..0x14) == Some(b"NRO0") {
        return Some(parse_nro0(data));
    }
    if is_ps_self(data) {
        return Some(parse_ps_self(data));
    }
    if data.starts_with(b"XBEH") {
        return Some(parse_xbox_xbe(data));
    }
    if data.starts_with(b"XEX2") {
        return Some(parse_xbox360_xex2(data));
    }
    if is_valid_dol(data) {
        return Some(parse_dol(data));
    }
    if is_valid_rel(data) {
        return Some(parse_rel(data));
    }
    if is_n64_rom(data) {
        return Some(parse_n64(data));
    }
    if is_gba_rom(data) {
        return Some(parse_gba(data));
    }
    if is_nds_rom(data) {
        return Some(parse_nds(data));
    }
    if data.starts_with(b"3DSX") {
        return Some(parse_3dsx(data));
    }
    if is_ines_rom(data) {
        return Some(parse_ines(data));
    }
    if let Some(snes_info) = detect_snes_header(data) {
        return Some(parse_snes(data, snes_info));
    }
    if is_gb_rom(data) {
        return Some(parse_gb(data));
    }
    if data.len() >= 0x800 && data.starts_with(b"PS-X EXE") {
        return Some(parse_psx_exe(data));
    }
    if wasm_has_code_section(data) || crate::wasm::wasm_is_truncated(data) {
        return Some(parse_wasm(data));
    }
    if let Ok(layout) = parse_ihex(data, None) {
        return Some(Ok(layout));
    }
    if let Ok(layout) = parse_srec(data, None) {
        return Some(Ok(layout));
    }
    if is_uf2(data) {
        return Some(parse_uf2(data, None));
    }
    None
}

// ---------------------------------------------------------------------------
// Nintendo Switch NSO0 / NRO0 + MOD0 dynamic symbol recovery
// ---------------------------------------------------------------------------

fn read_virtual_slice<'a>(
    sections: &'a [Section],
    file: &'a [u8],
    address: u64,
    len: usize,
) -> Option<&'a [u8]> {
    let sec = sections.iter().find(|s| s.contains_file_address(address))?;
    let delta = usize::try_from(address - sec.address).ok()?;
    let bytes = sec.bytes(file);
    bytes.get(delta..delta.checked_add(len)?)
}

fn read_virtual_u64_le(sections: &[Section], file: &[u8], address: u64) -> Option<u64> {
    let bytes = read_virtual_slice(sections, file, address, 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn read_virtual_u32_le(sections: &[Section], file: &[u8], address: u64) -> Option<u32> {
    let bytes = read_virtual_slice(sections, file, address, 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_virtual_u16_le(sections: &[Section], file: &[u8], address: u64) -> Option<u16> {
    let bytes = read_virtual_slice(sections, file, address, 2)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn read_virtual_cstr(sections: &[Section], file: &[u8], address: u64) -> Option<String> {
    let sec = sections.iter().find(|s| s.contains_file_address(address))?;
    let delta = usize::try_from(address - sec.address).ok()?;
    let slice = sec.bytes(file).get(delta..)?;
    let end = slice
        .iter()
        .take(512)
        .position(|&b| b == 0)
        .unwrap_or(slice.len().min(512));
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn harvest_mod0(layout: &mut Layout, file: &[u8], base: u64) {
    let Some(text_sec) = layout.sections.iter().find(|s| s.name == ".text") else {
        return;
    };
    let text_addr = text_sec.address;
    let Some(mod0_off) = read_virtual_u32_le(&layout.sections, file, text_addr + 4) else {
        return;
    };
    let mod0_va = text_addr.wrapping_add(u64::from(mod0_off));
    if read_virtual_slice(&layout.sections, file, mod0_va, 4) != Some(b"MOD0") {
        return;
    }
    let dyn_rel = read_virtual_u32_le(&layout.sections, file, mod0_va + 4).unwrap_or(0) as i32;
    if dyn_rel == 0 {
        return;
    }
    let dyn_va = mod0_va.wrapping_add_signed(i64::from(dyn_rel));
    let resolve_addr = |v: u64| -> u64 {
        if v == 0 {
            0
        } else if v < base {
            base.wrapping_add(v)
        } else {
            v
        }
    };

    let mut dt_strtab = None::<u64>;
    let mut dt_symtab = None::<u64>;
    let mut dt_strsz = None::<u64>;
    let mut dt_syment = 24_u64;
    let mut dt_hash = None::<u64>;
    let mut needed = Vec::new();

    for idx in 0..512_u64 {
        let entry_va = dyn_va.wrapping_add(idx * 16);
        let Some(tag) = read_virtual_u64_le(&layout.sections, file, entry_va) else {
            break;
        };
        if tag == 0 {
            break;
        }
        let val = read_virtual_u64_le(&layout.sections, file, entry_va + 8).unwrap_or(0);
        match tag {
            1 => needed.push(val),
            4 => dt_hash = Some(resolve_addr(val)),
            5 => dt_strtab = Some(resolve_addr(val)),
            6 => dt_symtab = Some(resolve_addr(val)),
            10 => dt_strsz = Some(val),
            11 if val >= 24 => dt_syment = val,
            _ => {}
        }
    }

    let Some(strtab) = dt_strtab else {
        return;
    };
    for off in needed {
        if let Some(lib) = read_virtual_cstr(&layout.sections, file, strtab.wrapping_add(off))
            && !lib.is_empty()
        {
            layout.libraries.push(lib);
        }
    }

    let Some(symtab) = dt_symtab else {
        return;
    };
    let nchain = dt_hash
        .and_then(|h| read_virtual_u32_le(&layout.sections, file, h + 4))
        .map(|n| n as usize)
        .filter(|&n| n > 0 && n <= 200_000)
        .unwrap_or_else(|| {
            if strtab > symtab {
                ((strtab - symtab) / dt_syment).min(4_096) as usize
            } else {
                256
            }
        });
    let strsz = dt_strsz.unwrap_or(1024 * 1024);

    for idx in 1..nchain {
        let sym_va = symtab.wrapping_add((idx as u64) * dt_syment);
        let Some(st_name) = read_virtual_u32_le(&layout.sections, file, sym_va) else {
            break;
        };
        if u64::from(st_name) >= strsz {
            continue;
        }
        let Some(info_bytes) = read_virtual_slice(&layout.sections, file, sym_va + 4, 2) else {
            break;
        };
        let st_info = info_bytes[0];
        let shndx = read_virtual_u16_le(&layout.sections, file, sym_va + 6).unwrap_or(0);
        let st_value = read_virtual_u64_le(&layout.sections, file, sym_va + 8).unwrap_or(0);
        let st_size = read_virtual_u64_le(&layout.sections, file, sym_va + 16).unwrap_or(0);
        let Some(name) = read_virtual_cstr(
            &layout.sections,
            file,
            strtab.wrapping_add(u64::from(st_name)),
        ) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let kind = match (shndx, st_info & 0xf) {
            (0, _) if (st_info >> 4) != 0 => SymbolKind::Import,
            (_, 2 | 10) => SymbolKind::Function,
            (_, 1) => SymbolKind::Data,
            _ => continue,
        };
        let addr = if kind == SymbolKind::Import || st_value == 0 {
            None
        } else {
            let candidate = resolve_addr(st_value);
            if layout.section(candidate).is_some() {
                Some(candidate)
            } else {
                None
            }
        };
        if kind == SymbolKind::Function
            && let Some(a) = addr
            && layout.section(a).is_some_and(|s| s.executable)
        {
            layout.function_starts.push(a);
        }
        if addr.is_some() || kind == SymbolKind::Import {
            layout.symbols.push(Symbol {
                name,
                address: addr,
                size: st_size,
                kind,
            });
        }
    }
}

fn parse_nso0(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x100 {
        return Err("Truncated Nintendo Switch NSO0 header.".into());
    }
    let flags = le32(data, 0x0C).ok_or("Truncated NSO0 flags.")?;
    let base = SWITCH_IMAGE_BASE;
    let mut layout = Layout::new("Switch NSO0", Architecture::Arm64, Endian::Little, 64);
    layout.image_base = Some(base);

    let seg_spec = [
        (".text", 0x10usize, 0x60usize, true, false, 0u32),
        (".rodata", 0x20usize, 0x64usize, false, false, 1u32),
        (".data", 0x30usize, 0x68usize, false, true, 2u32),
    ];

    let mut data_end = base;
    let mut text_va = None;

    for (name, hdr_off, csz_off, executable, writable, bit) in seg_spec {
        let file_off = le32(data, hdr_off).ok_or("Truncated NSO0 header.")? as usize;
        let mem_off = u64::from(le32(data, hdr_off + 4).ok_or("Truncated NSO0 header.")?);
        let decomp_size = le32(data, hdr_off + 8).ok_or("Truncated NSO0 header.")? as usize;
        if decomp_size == 0 {
            continue;
        }
        if decomp_size > MAX_DECOMPRESSED_BYTES {
            return Err(format!("NSO0 {name} exceeds maximum decompressed size."));
        }
        let va = base
            .checked_add(mem_off)
            .ok_or("NSO0 segment address overflow.")?;
        if name == ".text" {
            text_va = Some(va);
        }
        data_end = data_end.max(va.saturating_add(decomp_size as u64));
        let compressed = (flags & (1 << bit)) != 0;
        if compressed {
            let comp_size = le32(data, csz_off).ok_or("Truncated NSO0 header.")? as usize;
            let comp_slice = data
                .get(file_off..file_off.checked_add(comp_size).ok_or("NSO0 overflow.")?)
                .ok_or_else(|| format!("Truncated compressed NSO0 {name} segment."))?;
            let decompressed = lz4_flex::block::decompress(comp_slice, decomp_size)
                .map_err(|e| format!("Failed to LZ4-decompress NSO0 {name}: {e}"))?;
            layout.sections.push(Section {
                group: "NSO0".into(),
                name: name.into(),
                address: va,
                size: decompressed.len() as u64,
                offset: file_off,
                file_size: comp_size,
                executable,
                writable,
                data: Some(Arc::from(decompressed)),
            });
        } else {
            data.get(file_off..file_off.checked_add(decomp_size).ok_or("NSO0 overflow.")?)
                .ok_or_else(|| format!("Truncated uncompressed NSO0 {name} segment."))?;
            layout.sections.push(Section {
                group: "NSO0".into(),
                name: name.into(),
                address: va,
                size: decomp_size as u64,
                offset: file_off,
                file_size: decomp_size,
                executable,
                writable,
                data: None,
            });
        }
    }

    let bss_size = u64::from(le32(data, 0x3C).unwrap_or(0));
    if bss_size > 0 {
        layout.sections.push(Section {
            group: "NSO0".into(),
            name: ".bss".into(),
            address: data_end,
            size: bss_size,
            offset: 0,
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
    }

    layout.entry = text_va;
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    harvest_mod0(&mut layout, data, base);
    Ok(layout)
}

fn parse_nro0(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x80 || data.get(0x10..0x14) != Some(b"NRO0") {
        return Err("Invalid Nintendo Switch NRO0 header.".into());
    }
    let total_size = le32(data, 0x18).unwrap_or(0) as usize;
    let base = SWITCH_IMAGE_BASE;
    let mut layout = Layout::new("Switch NRO0", Architecture::Arm64, Endian::Little, 64);
    layout.image_base = Some(base);

    let segs = [
        (".text", 0x20usize, true, false),
        (".rodata", 0x28usize, false, false),
        (".data", 0x30usize, false, true),
    ];
    let mut text_va = None;
    let mut data_end = base;
    for (name, off, executable, writable) in segs {
        let mem_off = le32(data, off).ok_or("Truncated NRO0 header.")? as usize;
        let size = le32(data, off + 4).ok_or("Truncated NRO0 header.")? as usize;
        if size == 0 {
            continue;
        }
        let end = mem_off.checked_add(size).ok_or("NRO0 segment overflow.")?;
        if end > data.len() || (total_size != 0 && end > total_size) {
            return Err(format!("Truncated NRO0 {name} segment."));
        }
        let va = base + mem_off as u64;
        if name == ".text" {
            text_va = Some(va);
        }
        data_end = data_end.max(va + size as u64);
        layout.sections.push(Section {
            group: "NRO0".into(),
            name: name.into(),
            address: va,
            size: size as u64,
            offset: mem_off,
            file_size: size,
            executable,
            writable,
            data: None,
        });
    }
    let bss_size = u64::from(le32(data, 0x38).unwrap_or(0));
    if bss_size > 0 {
        layout.sections.push(Section {
            group: "NRO0".into(),
            name: ".bss".into(),
            address: data_end,
            size: bss_size,
            offset: 0,
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
    }
    layout.entry = text_va;
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    harvest_mod0(&mut layout, data, base);
    Ok(layout)
}

// ---------------------------------------------------------------------------
// GameCube / Wii DOL & REL
// ---------------------------------------------------------------------------

fn is_gc_wii_va(addr: u32) -> bool {
    (0x8000_0000..0x9400_0000).contains(&addr) || (0xC000_0000..0xD400_0000).contains(&addr)
}

fn is_valid_dol(data: &[u8]) -> bool {
    if data.len() < 0x100 {
        return false;
    }
    let mut has_text = false;
    let mut entry_ok = false;
    let Some(entry) = be32(data, 0xE0) else {
        return false;
    };
    if !is_gc_wii_va(entry) {
        return false;
    }
    for i in 0..18usize {
        let Some(off) = be32(data, i * 4) else {
            return false;
        };
        let Some(va) = be32(data, 0x48 + i * 4) else {
            return false;
        };
        let Some(sz) = be32(data, 0x90 + i * 4) else {
            return false;
        };
        if sz == 0 {
            continue;
        }
        if (off as usize) < 0x100
            || (off as usize)
                .checked_add(sz as usize)
                .is_none_or(|e| e > data.len())
        {
            return false;
        }
        if !is_gc_wii_va(va) || va.checked_add(sz).is_none() {
            return false;
        }
        if i < 7 {
            has_text = true;
            if entry >= va && entry < va + sz {
                entry_ok = true;
            }
        }
    }
    has_text && entry_ok
}

fn parse_dol(data: &[u8]) -> Result<Layout, String> {
    if !is_valid_dol(data) {
        return Err("Invalid GameCube/Wii DOL header.".into());
    }
    let mut layout = Layout::new("GameCube/Wii DOL", Architecture::PowerPc32, Endian::Big, 32);
    let entry = be32(data, 0xE0).ok_or("Truncated DOL header.")?;
    layout.entry = Some(u64::from(entry));
    layout.image_base = Some(0x8000_0000);

    for i in 0..18usize {
        let off = be32(data, i * 4).ok_or("Truncated DOL section offset.")? as usize;
        let va = u64::from(be32(data, 0x48 + i * 4).ok_or("Truncated DOL section VA.")?);
        let sz = be32(data, 0x90 + i * 4).ok_or("Truncated DOL section size.")? as usize;
        if sz == 0 {
            continue;
        }
        let is_text = i < 7;
        layout.sections.push(Section {
            group: "DOL".into(),
            name: if is_text {
                format!(".text{i}")
            } else {
                format!(".data{}", i - 7)
            },
            address: va,
            size: sz as u64,
            offset: off,
            file_size: sz,
            executable: is_text,
            writable: !is_text,
            data: None,
        });
    }
    let bss_addr = be32(data, 0xD8).unwrap_or(0);
    let bss_size = be32(data, 0xDC).unwrap_or(0);
    if bss_size > 0 && is_gc_wii_va(bss_addr) {
        layout.sections.push(Section {
            group: "DOL".into(),
            name: ".bss".into(),
            address: u64::from(bss_addr),
            size: u64::from(bss_size),
            offset: 0,
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
    }
    layout.function_starts.push(u64::from(entry));
    layout.symbols.push(Symbol {
        name: "dol_start".into(),
        address: Some(u64::from(entry)),
        size: 0,
        kind: SymbolKind::Function,
    });
    Ok(layout)
}

fn is_valid_rel(data: &[u8]) -> bool {
    if data.len() < 0x40 {
        return false;
    }
    let (Some(id), Some(next), Some(prev), Some(nsec), Some(sec_off), Some(ver)) = (
        be32(data, 0x00),
        be32(data, 0x04),
        be32(data, 0x08),
        be32(data, 0x0C),
        be32(data, 0x10),
        be32(data, 0x1C),
    ) else {
        return false;
    };
    if id == 0
        || id >= 0x10000
        || next != 0
        || prev != 0
        || !(1..=64).contains(&nsec)
        || !(1..=3).contains(&ver)
        || sec_off < 0x40
    {
        return false;
    }
    let Some(table_end) = (sec_off as usize).checked_add((nsec as usize) * 8) else {
        return false;
    };
    if table_end > data.len() {
        return false;
    }
    let bss_size = be32(data, 0x20).unwrap_or(0);
    if bss_size >= 0x1000_0000 {
        return false;
    }
    let imp_off = be32(data, 0x28).unwrap_or(0) as usize;
    let imp_size = be32(data, 0x2C).unwrap_or(0) as usize;
    if imp_size > 0 && imp_off.checked_add(imp_size).is_none_or(|e| e > data.len()) {
        return false;
    }
    let prolog_sec = data[0x30] as u32;
    if prolog_sec != 0 && prolog_sec >= nsec {
        return false;
    }
    let mut has_exec = false;
    for i in 0..nsec as usize {
        let Some(raw_off) = be32(data, sec_off as usize + i * 8) else {
            return false;
        };
        let Some(sz) = be32(data, sec_off as usize + i * 8 + 4) else {
            return false;
        };
        let off = (raw_off & !3) as usize;
        if off != 0 {
            if off < 0x40 || off.checked_add(sz as usize).is_none_or(|e| e > data.len()) {
                return false;
            }
            if (raw_off & 1) != 0 && sz > 0 {
                has_exec = true;
            }
        }
    }
    has_exec
}

fn parse_rel(data: &[u8]) -> Result<Layout, String> {
    if !is_valid_rel(data) {
        return Err("Invalid GameCube/Wii REL header.".into());
    }
    let nsec = be32(data, 0x0C).ok_or("Truncated REL header.")? as usize;
    let sec_off = be32(data, 0x10).ok_or("Truncated REL header.")? as usize;
    let table_bytes = nsec.checked_mul(8).ok_or("REL section table overflow.")?;
    let table_end = sec_off
        .checked_add(table_bytes)
        .filter(|&e| e <= data.len())
        .ok_or("Truncated REL section table.")?;
    let _ = table_end;
    let mut layout = Layout::new("GameCube/Wii REL", Architecture::PowerPc32, Endian::Big, 32);
    let mut next_va = 0x8040_0000_u64;
    layout.image_base = Some(next_va);
    let mut sec_vas = vec![None::<u64>; nsec];

    for (i, slot) in sec_vas.iter_mut().enumerate() {
        let raw_off = be32(data, sec_off + i * 8).ok_or("Truncated REL section entry.")?;
        let sz = be32(data, sec_off + i * 8 + 4).ok_or("Truncated REL section size.")? as usize;
        if sz == 0 {
            continue;
        }
        let exec = (raw_off & 1) != 0;
        let off = (raw_off & !3) as usize;
        let va = next_va;
        next_va = next_va.saturating_add(((sz as u64).max(1) + 15) & !15);
        *slot = Some(va);
        layout.sections.push(Section {
            group: "REL".into(),
            name: if off == 0 {
                format!(".bss{i}")
            } else if exec {
                format!(".text{i}")
            } else {
                format!(".data{i}")
            },
            address: va,
            size: sz as u64,
            offset: off,
            file_size: if off == 0 { 0 } else { sz },
            executable: exec,
            writable: !exec,
            data: None,
        });
    }

    let hooks = [
        (
            "_prolog",
            data[0x30] as usize,
            be32(data, 0x34).unwrap_or(0),
        ),
        (
            "_epilog",
            data[0x31] as usize,
            be32(data, 0x38).unwrap_or(0),
        ),
        (
            "_unresolved",
            data[0x32] as usize,
            be32(data, 0x3C).unwrap_or(0),
        ),
    ];
    for (name, sec_idx, off) in hooks {
        if sec_idx != 0
            && let Some(Some(base)) = sec_vas.get(sec_idx)
        {
            let addr = base.wrapping_add(u64::from(off));
            if layout.section(addr).is_some_and(|s| s.executable) {
                layout.function_starts.push(addr);
                layout.symbols.push(Symbol {
                    name: name.into(),
                    address: Some(addr),
                    size: 0,
                    kind: SymbolKind::Function,
                });
                if name == "_prolog" {
                    layout.entry = Some(addr);
                }
            }
        }
    }
    if layout.entry.is_none() {
        layout.entry = layout
            .sections
            .iter()
            .find(|s| s.executable)
            .map(|s| s.address);
    }
    Ok(layout)
}

// ---------------------------------------------------------------------------
// Nintendo 64 (z64 / v64 / n64)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Eq, PartialEq)]
enum N64Order {
    Z64Big,
    V64ByteSwapped,
    N64WordSwapped,
}

fn detect_n64_order(data: &[u8]) -> Option<N64Order> {
    if data.len() < 0x1000 {
        return None;
    }
    match data.get(..4)? {
        [0x80, 0x37, 0x12, 0x40] => Some(N64Order::Z64Big),
        [0x37, 0x80, 0x40, 0x12] => Some(N64Order::V64ByteSwapped),
        [0x40, 0x12, 0x37, 0x80] => Some(N64Order::N64WordSwapped),
        _ => None,
    }
}

fn is_n64_rom(data: &[u8]) -> bool {
    detect_n64_order(data).is_some()
}

fn normalize_n64(slice: &[u8], order: N64Order) -> Vec<u8> {
    let mut out = slice.to_vec();
    match order {
        N64Order::Z64Big => {}
        N64Order::V64ByteSwapped => {
            for pair in out.as_chunks_mut::<2>().0 {
                pair.swap(0, 1);
            }
        }
        N64Order::N64WordSwapped => {
            for word in out.as_chunks_mut::<4>().0 {
                word.reverse();
            }
        }
    }
    out
}

fn parse_n64(data: &[u8]) -> Result<Layout, String> {
    let order = detect_n64_order(data).ok_or("Not an N64 ROM.")?;
    let hdr = normalize_n64(&data[..0x1000], order);
    let entry_pc = u64::from(be32(&hdr, 0x08).ok_or("Truncated N64 header.")?);
    let title = String::from_utf8_lossy(&hdr[0x20..0x34])
        .trim_end_matches([' ', '\0'])
        .to_string();
    let order_label = match order {
        N64Order::Z64Big => "z64 BE",
        N64Order::V64ByteSwapped => "v64 byte-swapped",
        N64Order::N64WordSwapped => "n64 word-swapped",
    };

    let mut layout = Layout::new("N64 ROM", Architecture::Mips32, Endian::Big, 32);
    layout.subtype = Some(if title.is_empty() {
        order_label.into()
    } else {
        format!("{order_label}: {title}")
    });
    layout.image_base = Some(entry_pc);
    layout.entry = Some(entry_pc);

    let (hdr_data, code_data, code_file_size) = if order == N64Order::Z64Big {
        (None, None, data.len() - 0x1000)
    } else {
        let code = normalize_n64(&data[0x1000..], order);
        let len = code.len();
        (Some(Arc::from(hdr)), Some(Arc::from(code)), len)
    };

    layout.sections.push(Section {
        group: "N64".into(),
        name: ".header".into(),
        address: 0xB000_0000,
        size: 0x1000,
        offset: 0,
        file_size: 0x1000,
        executable: false,
        writable: false,
        data: hdr_data,
    });
    if code_file_size > 0 {
        layout.sections.push(Section {
            group: "N64".into(),
            name: ".text".into(),
            address: entry_pc,
            size: code_file_size as u64,
            offset: 0x1000,
            file_size: code_file_size,
            executable: true,
            writable: false,
            data: code_data,
        });
        layout.function_starts.push(entry_pc);
        layout.symbols.push(Symbol {
            name: "n64_boot".into(),
            address: Some(entry_pc),
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    Ok(layout)
}

// ---------------------------------------------------------------------------
// Game Boy Advance (GBA), Nintendo DS (NDS), 3DSX
// ---------------------------------------------------------------------------

fn is_gba_rom(data: &[u8]) -> bool {
    if data.len() < 0xC0
        || data.get(0x04..0x0C) != Some(&GBA_LOGO_PREFIX)
        || data.get(0xB2) != Some(&0x96)
    {
        return false;
    }
    let sum = data[0xA0..0xBD]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    let expected = 0u8.wrapping_sub(sum.wrapping_add(0x19));
    data[0xBD] == expected
}

fn parse_gba(data: &[u8]) -> Result<Layout, String> {
    if !is_gba_rom(data) {
        return Err("Invalid GBA ROM header.".into());
    }
    let mut layout = Layout::new("GBA ROM", Architecture::Arm, Endian::Little, 32);
    let title = String::from_utf8_lossy(&data[0xA0..0xAC])
        .trim_end_matches('\0')
        .to_string();
    let code = String::from_utf8_lossy(&data[0xAC..0xB0]);
    if !title.is_empty() || !code.is_empty() {
        layout.subtype = Some(format!("{title} [{code}]"));
    }
    layout.image_base = Some(0x0800_0000);
    layout.entry = Some(0x0800_0000);
    layout.sections.push(Section {
        group: "GBA".into(),
        name: "EWRAM".into(),
        address: 0x0200_0000,
        size: 0x4_0000,
        offset: 0,
        file_size: 0,
        executable: false,
        writable: true,
        data: None,
    });
    layout.sections.push(Section {
        group: "GBA".into(),
        name: "IWRAM".into(),
        address: 0x0300_0000,
        size: 0x8000,
        offset: 0,
        file_size: 0,
        executable: true,
        writable: true,
        data: None,
    });
    layout.sections.push(Section {
        group: "GBA".into(),
        name: "ROM".into(),
        address: 0x0800_0000,
        size: data.len() as u64,
        offset: 0,
        file_size: data.len(),
        executable: true,
        writable: false,
        data: None,
    });
    layout.function_starts.push(0x0800_0000);
    if let Some(first_word) = le32(data, 0)
        && (first_word & 0x0F00_0000) == 0x0A00_0000
    {
        let signed_off = (((first_word & 0x00FF_FFFF) << 8) as i32) >> 6;
        let target = 0x0800_0008_u64.wrapping_add_signed(i64::from(signed_off));
        if layout.section(target).is_some_and(|s| s.executable) {
            layout.function_starts.push(target);
            layout.symbols.push(Symbol {
                name: "gba_main".into(),
                address: Some(target),
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
    Ok(layout)
}

fn is_nds_rom(data: &[u8]) -> bool {
    if data.len() < 0x160 || data.get(0xC0..0xC8) != Some(&GBA_LOGO_PREFIX) {
        return false;
    }
    let (Some(a9_off), Some(a9_ram), Some(a9_sz), Some(a7_off), Some(a7_ram), Some(a7_sz)) = (
        le32(data, 0x20),
        le32(data, 0x28),
        le32(data, 0x2C),
        le32(data, 0x30),
        le32(data, 0x38),
        le32(data, 0x3C),
    ) else {
        return false;
    };
    let a9_valid = a9_sz > 0
        && a9_off >= 0x160
        && (0x01FF_0000..0x0381_0000).contains(&a9_ram)
        && (a9_off as usize)
            .checked_add(a9_sz as usize)
            .is_some_and(|e| e <= data.len());
    let a7_valid = a7_sz == 0
        || (a7_off >= 0x160
            && (0x0200_0000..0x0381_0000).contains(&a7_ram)
            && (a7_off as usize)
                .checked_add(a7_sz as usize)
                .is_some_and(|e| e <= data.len()));
    a9_valid && a7_valid
}

fn parse_nds(data: &[u8]) -> Result<Layout, String> {
    if !is_nds_rom(data) {
        return Err("Invalid Nintendo DS ROM header.".into());
    }
    let mut layout = Layout::new("NDS ROM", Architecture::Arm, Endian::Little, 32);
    let a9_off = le32(data, 0x20).ok_or("Truncated NDS ARM9 header.")? as usize;
    let a9_entry = u64::from(le32(data, 0x24).ok_or("Truncated NDS ARM9 entry.")?);
    let a9_ram = u64::from(le32(data, 0x28).ok_or("Truncated NDS ARM9 RAM.")?);
    let a9_sz = le32(data, 0x2C).ok_or("Truncated NDS ARM9 size.")? as usize;

    let a7_off = le32(data, 0x30).ok_or("Truncated NDS ARM7 header.")? as usize;
    let a7_entry = u64::from(le32(data, 0x34).ok_or("Truncated NDS ARM7 entry.")?);
    let a7_ram = u64::from(le32(data, 0x38).ok_or("Truncated NDS ARM7 RAM.")?);
    let a7_sz = le32(data, 0x3C).ok_or("Truncated NDS ARM7 size.")? as usize;

    layout.image_base = Some(a9_ram);
    layout.entry = Some(a9_entry);
    layout.sections.push(Section {
        group: "NDS".into(),
        name: "ARM9".into(),
        address: a9_ram,
        size: a9_sz as u64,
        offset: a9_off,
        file_size: a9_sz,
        executable: true,
        writable: true,
        data: None,
    });
    layout.function_starts.push(a9_entry);
    layout.symbols.push(Symbol {
        name: "arm9_entry".into(),
        address: Some(a9_entry),
        size: 0,
        kind: SymbolKind::Function,
    });
    if a7_sz > 0 {
        layout.sections.push(Section {
            group: "NDS".into(),
            name: "ARM7".into(),
            address: a7_ram,
            size: a7_sz as u64,
            offset: a7_off,
            file_size: a7_sz,
            executable: true,
            writable: true,
            data: None,
        });
        if a7_entry != 0 {
            layout.function_starts.push(a7_entry);
            layout.symbols.push(Symbol {
                name: "arm7_entry".into(),
                address: Some(a7_entry),
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
    Ok(layout)
}

fn parse_3dsx(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x20 || !data.starts_with(b"3DSX") {
        return Err("Invalid 3DSX header.".into());
    }
    let hdr_size = le16(data, 0x04).ok_or("Truncated 3DSX header.")? as usize;
    let reloc_hdr_size = le16(data, 0x06).ok_or("Truncated 3DSX header.")? as usize;
    let code_size = le32(data, 0x10).ok_or("Truncated 3DSX header.")? as usize;
    let rodata_size = le32(data, 0x14).ok_or("Truncated 3DSX header.")? as usize;
    let data_bss_size = le32(data, 0x18).ok_or("Truncated 3DSX header.")? as usize;
    let bss_size = le32(data, 0x1C).ok_or("Truncated 3DSX header.")? as usize;
    if hdr_size < 0x20 || data_bss_size < bss_size {
        return Err("Invalid 3DSX section sizes.".into());
    }
    let data_init_size = data_bss_size - bss_size;
    let payload_off = hdr_size
        .checked_add(reloc_hdr_size.checked_mul(3).ok_or("3DSX overflow.")?)
        .ok_or("3DSX overflow.")?;
    let rodata_off = payload_off.checked_add(code_size).ok_or("3DSX overflow.")?;
    let data_off = rodata_off
        .checked_add(rodata_size)
        .ok_or("3DSX overflow.")?;
    let data_end = data_off
        .checked_add(data_init_size)
        .ok_or("3DSX overflow.")?;
    if data_end > data.len() {
        return Err("Truncated 3DSX segment data.".into());
    }

    let base = 0x0010_0000_u64;
    let mut layout = Layout::new("Nintendo 3DS 3DSX", Architecture::Arm, Endian::Little, 32);
    layout.image_base = Some(base);
    layout.entry = (code_size > 0).then_some(base);
    if code_size > 0 {
        layout.sections.push(Section {
            group: "3DSX".into(),
            name: ".text".into(),
            address: base,
            size: code_size as u64,
            offset: payload_off,
            file_size: code_size,
            executable: true,
            writable: false,
            data: None,
        });
        layout.function_starts.push(base);
    }
    let ro_va = base + code_size as u64;
    if rodata_size > 0 {
        layout.sections.push(Section {
            group: "3DSX".into(),
            name: ".rodata".into(),
            address: ro_va,
            size: rodata_size as u64,
            offset: rodata_off,
            file_size: rodata_size,
            executable: false,
            writable: false,
            data: None,
        });
    }
    let data_va = ro_va + rodata_size as u64;
    if data_bss_size > 0 {
        layout.sections.push(Section {
            group: "3DSX".into(),
            name: ".data".into(),
            address: data_va,
            size: data_bss_size as u64,
            offset: data_off,
            file_size: data_init_size,
            executable: false,
            writable: true,
            data: None,
        });
    }
    Ok(layout)
}

// ---------------------------------------------------------------------------
// NES iNES, SNES SMC/SFC, Game Boy / GBC
// ---------------------------------------------------------------------------

fn is_ines_rom(data: &[u8]) -> bool {
    if data.len() < 16 || !data.starts_with(b"NES\x1a") {
        return false;
    }
    let prg_banks = data[4] as usize;
    let trainer = if (data[6] & 0x04) != 0 {
        512usize
    } else {
        0usize
    };
    prg_banks >= 1
        && (16usize + trainer)
            .checked_add(prg_banks * 0x4000)
            .is_some_and(|e| e <= data.len())
}

fn parse_ines(data: &[u8]) -> Result<Layout, String> {
    if !is_ines_rom(data) {
        return Err("Invalid NES iNES header.".into());
    }
    let prg_banks = data[4] as usize;
    let flags6 = data[6];
    let flags7 = data[7];
    let trainer = if (flags6 & 0x04) != 0 { 512 } else { 0 };
    let prg_start = 16 + trainer;
    let mapper = (flags7 & 0xF0) | (flags6 >> 4);
    let controller = match mapper {
        0 => BankController::None,
        1 => BankController::NesMmc1,
        2 => BankController::NesUxRom,
        4 => BankController::NesMmc3,
        _ => BankController::Custom,
    };

    let mut layout = Layout::new("NES iNES", Architecture::Mos6502, Endian::Little, 16);
    layout.subtype = Some(format!("Mapper {mapper} ({prg_banks}x16K PRG)"));
    layout.image_base = Some(0x8000);
    layout.sections.push(Section {
        group: "NES".into(),
        name: "RAM".into(),
        address: 0x0000,
        size: 0x0800,
        offset: 0,
        file_size: 0,
        executable: false,
        writable: true,
        data: None,
    });

    let last_bank_off = prg_start + (prg_banks - 1) * 0x4000;
    layout.sections.push(Section {
        group: "NES".into(),
        name: if prg_banks == 1 {
            "PRG0_MIRROR"
        } else {
            "PRG0"
        }
        .into(),
        address: 0x8000,
        size: 0x4000,
        offset: prg_start,
        file_size: 0x4000,
        executable: true,
        writable: false,
        data: None,
    });
    layout.sections.push(Section {
        group: "NES".into(),
        name: if prg_banks == 1 {
            "PRG0".into()
        } else {
            format!("PRG{}_FIXED", prg_banks - 1)
        },
        address: 0xC000,
        size: 0x4000,
        offset: last_bank_off,
        file_size: 0x4000,
        executable: true,
        writable: false,
        data: None,
    });

    if prg_banks > 1 {
        for bank_id in 0..prg_banks {
            layout.banks.push(MemoryBank {
                id: bank_id as u16,
                name: format!("PRG_BANK_{bank_id}"),
                group: "PRG".into(),
                virtual_base: 0x8000,
                size: 0x4000,
                file_offset: prg_start + bank_id * 0x4000,
                file_size: 0x4000,
                executable: true,
                writable: false,
                active: bank_id == 0,
                overlay: false,
                linear_base: Some(0x1_0000 + (bank_id as u64) * 0x4000),
                controller,
            });
        }
    }

    let nmi = u64::from(le16(data, last_bank_off + 0x3FFA).unwrap_or(0));
    let reset = u64::from(le16(data, last_bank_off + 0x3FFC).unwrap_or(0));
    let irq = u64::from(le16(data, last_bank_off + 0x3FFE).unwrap_or(0));
    for (label, vec_addr, is_reset) in [
        ("nes_nmi", nmi, false),
        ("nes_reset", reset, true),
        ("nes_irq", irq, false),
    ] {
        if vec_addr >= 0x8000 {
            layout.function_starts.push(vec_addr);
            layout.symbols.push(Symbol {
                name: label.into(),
                address: Some(vec_addr),
                size: 0,
                kind: SymbolKind::Function,
            });
            if is_reset {
                layout.entry = Some(vec_addr);
            }
        }
    }
    layout.entry.get_or_insert(0xC000);
    Ok(layout)
}

#[derive(Clone, Copy)]
struct SnesHeaderInfo {
    copier: usize,
    hirom: bool,
    hdr_off: usize,
    reset_vec: u16,
}

fn validate_snes_candidate(rom: &[u8], hdr_off: usize, hirom: bool) -> Option<SnesHeaderInfo> {
    if rom.len() < hdr_off + 64 {
        return None;
    }
    let comp = le16(rom, hdr_off + 0x1C)?;
    let csum = le16(rom, hdr_off + 0x1E)?;
    if comp ^ csum != 0xFFFF || csum == 0 {
        return None;
    }
    let map_mode = rom[hdr_off + 0x15];
    if (map_mode & 0xE0) != 0x20 {
        return None;
    }
    let mode_lo = map_mode & 0x0F;
    let mode_ok = if hirom {
        matches!(mode_lo, 1 | 5)
    } else {
        matches!(mode_lo, 0 | 2 | 3 | 5)
    };
    if !mode_ok || rom[hdr_off + 0x17] > 0x0E {
        return None;
    }
    let title_ok = rom[hdr_off..hdr_off + 21]
        .iter()
        .all(|&b| (0x20..=0x7E).contains(&b) || b == 0);
    if !title_ok {
        return None;
    }
    let reset_vec = le16(rom, hdr_off + 0x3C)?;
    if reset_vec < 0x8000 {
        return None;
    }
    Some(SnesHeaderInfo {
        copier: 0,
        hirom,
        hdr_off,
        reset_vec,
    })
}

fn detect_snes_header(data: &[u8]) -> Option<SnesHeaderInfo> {
    let copier = if data.len() >= 0x8200 && data.len() % 1024 == 512 {
        512
    } else {
        0
    };
    let rom = data.get(copier..)?;
    if let Some(mut info) = validate_snes_candidate(rom, 0xFFC0, true) {
        info.copier = copier;
        return Some(info);
    }
    if let Some(mut info) = validate_snes_candidate(rom, 0x7FC0, false) {
        info.copier = copier;
        return Some(info);
    }
    None
}

fn parse_snes(data: &[u8], info: SnesHeaderInfo) -> Result<Layout, String> {
    let rom = data
        .get(info.copier..)
        .ok_or("Truncated SNES ROM payload.")?;
    let controller = if info.hirom {
        BankController::SnesHiRom
    } else {
        BankController::SnesLoRom
    };
    let mut layout = Layout::new("SNES ROM", Architecture::Wdc65816, Endian::Little, 16);
    layout.subtype = Some(if info.hirom { "HiROM" } else { "LoROM" }.into());
    layout.image_base = Some(0x8000);
    layout.entry = Some(u64::from(info.reset_vec));

    layout.sections.push(Section {
        group: "SNES".into(),
        name: "WRAM".into(),
        address: 0x0000,
        size: 0x2000,
        offset: 0,
        file_size: 0,
        executable: false,
        writable: true,
        data: None,
    });

    if info.hirom {
        let bank_off = info.copier + 0x8000;
        let sz = rom.len().saturating_sub(0x8000).min(0x8000);
        layout.sections.push(Section {
            group: "SNES".into(),
            name: "HIROM0".into(),
            address: 0x8000,
            size: sz as u64,
            offset: bank_off,
            file_size: sz,
            executable: true,
            writable: false,
            data: None,
        });
        let num_banks = rom.len() / 0x10000;
        for bank_id in 0..num_banks.min(64) {
            let off = info.copier + bank_id * 0x10000 + 0x8000;
            layout.banks.push(MemoryBank {
                id: bank_id as u16,
                name: format!("BANK_{bank_id:02X}"),
                group: "HIROM".into(),
                virtual_base: 0x8000,
                size: 0x8000,
                file_offset: off,
                file_size: 0x8000,
                executable: true,
                writable: false,
                active: bank_id == 0,
                overlay: false,
                linear_base: Some(0x1_0000 + (bank_id as u64) * 0x8000),
                controller,
            });
        }
    } else {
        let bank0_sz = rom.len().min(0x8000);
        layout.sections.push(Section {
            group: "SNES".into(),
            name: "LOROM0".into(),
            address: 0x8000,
            size: bank0_sz as u64,
            offset: info.copier,
            file_size: bank0_sz,
            executable: true,
            writable: false,
            data: None,
        });
        let num_banks = rom.len() / 0x8000;
        if num_banks > 1 {
            for bank_id in 0..num_banks.min(128) {
                layout.banks.push(MemoryBank {
                    id: bank_id as u16,
                    name: format!("BANK_{bank_id:02X}"),
                    group: "LOROM".into(),
                    virtual_base: 0x8000,
                    size: 0x8000,
                    file_offset: info.copier + bank_id * 0x8000,
                    file_size: 0x8000,
                    executable: true,
                    writable: false,
                    active: bank_id == 0,
                    overlay: false,
                    linear_base: Some(0x1_0000 + (bank_id as u64) * 0x8000),
                    controller,
                });
            }
        }
    }

    let reset = u64::from(info.reset_vec);
    layout.function_starts.push(reset);
    layout.symbols.push(Symbol {
        name: "snes_reset".into(),
        address: Some(reset),
        size: 0,
        kind: SymbolKind::Function,
    });
    if let Some(nmi) = le16(rom, info.hdr_off + 0x2A)
        && nmi >= 0x8000
    {
        layout.function_starts.push(u64::from(nmi));
        layout.symbols.push(Symbol {
            name: "snes_nmi".into(),
            address: Some(u64::from(nmi)),
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    Ok(layout)
}

fn is_gb_rom(data: &[u8]) -> bool {
    if data.len() < 0x150 || data.get(0x104..0x10C) != Some(&GB_LOGO_PREFIX) {
        return false;
    }
    let mut sum = 0u8;
    for &b in &data[0x134..=0x14C] {
        sum = sum.wrapping_sub(b).wrapping_sub(1);
    }
    data[0x14D] == sum
}

fn parse_gb(data: &[u8]) -> Result<Layout, String> {
    if !is_gb_rom(data) {
        return Err("Invalid Game Boy ROM header.".into());
    }
    let cart_type = data[0x147];
    let controller = match cart_type {
        0x00 => BankController::None,
        0x01..=0x03 => BankController::GbMbc1,
        0x0F..=0x13 => BankController::GbMbc3,
        0x19..=0x1E => BankController::GbMbc5,
        _ => BankController::Custom,
    };
    let mut layout = Layout::new("Game Boy ROM", Architecture::Sm83, Endian::Little, 16);
    let title = String::from_utf8_lossy(&data[0x134..0x143])
        .trim_end_matches('\0')
        .to_string();
    if !title.is_empty() {
        layout.subtype = Some(title);
    }
    layout.image_base = Some(0x0000);
    layout.entry = Some(0x0100);

    let rom0_sz = data.len().min(0x4000);
    layout.sections.push(Section {
        group: "ROM".into(),
        name: "ROM0".into(),
        address: 0x0000,
        size: rom0_sz as u64,
        offset: 0,
        file_size: rom0_sz,
        executable: true,
        writable: false,
        data: None,
    });
    if data.len() > 0x4000 {
        let rom1_sz = (data.len() - 0x4000).min(0x4000);
        layout.sections.push(Section {
            group: "ROM".into(),
            name: "ROM1".into(),
            address: 0x4000,
            size: rom1_sz as u64,
            offset: 0x4000,
            file_size: rom1_sz,
            executable: true,
            writable: false,
            data: None,
        });
        let num_banks = data.len() / 0x4000;
        for bank_id in 1..num_banks.min(512) {
            layout.banks.push(MemoryBank {
                id: bank_id as u16,
                name: format!("ROM_BANK_{bank_id}"),
                group: "ROMX".into(),
                virtual_base: 0x4000,
                size: 0x4000,
                file_offset: bank_id * 0x4000,
                file_size: 0x4000,
                executable: true,
                writable: false,
                active: bank_id == 1,
                overlay: false,
                linear_base: Some((bank_id as u64) * 0x1_0000),
                controller,
            });
        }
    }
    layout.sections.push(Section {
        group: "RAM".into(),
        name: "WRAM".into(),
        address: 0xC000,
        size: 0x2000,
        offset: 0,
        file_size: 0,
        executable: false,
        writable: true,
        data: None,
    });
    layout.sections.push(Section {
        group: "RAM".into(),
        name: "HRAM".into(),
        address: 0xFF80,
        size: 0x007F,
        offset: 0,
        file_size: 0,
        executable: false,
        writable: true,
        data: None,
    });

    layout.function_starts.push(0x0100);
    if data.get(0x0100..0x0102) == Some([0x00, 0xC3].as_slice())
        && let Some(target) = le16(data, 0x0102)
    {
        layout.function_starts.push(u64::from(target));
        layout.symbols.push(Symbol {
            name: "gb_main".into(),
            address: Some(u64::from(target)),
            size: 0,
            kind: SymbolKind::Function,
        });
    } else if data.get(0x0100) == Some(&0xC3)
        && let Some(target) = le16(data, 0x0101)
    {
        layout.function_starts.push(u64::from(target));
        layout.symbols.push(Symbol {
            name: "gb_main".into(),
            address: Some(u64::from(target)),
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    Ok(layout)
}

// ---------------------------------------------------------------------------
// Sony PSX-EXE
// ---------------------------------------------------------------------------

fn parse_psx_exe(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x800 || !data.starts_with(b"PS-X EXE") {
        return Err("Invalid PSX-EXE header.".into());
    }
    let initial_pc = u64::from(le32(data, 0x10).ok_or("Truncated PSX-EXE PC.")?);
    let load_addr = u64::from(le32(data, 0x18).ok_or("Truncated PSX-EXE load addr.")?);
    let file_size = (le32(data, 0x1C).ok_or("Truncated PSX-EXE size.")? as usize)
        .min(data.len().saturating_sub(0x800));
    let bss_addr = u64::from(le32(data, 0x28).unwrap_or(0));
    let bss_size = u64::from(le32(data, 0x2C).unwrap_or(0));

    let mut layout = Layout::new("PSX-EXE", Architecture::Mips32, Endian::Little, 32);
    let region = cstr(data, 0x4C);
    if !region.is_empty() {
        layout.subtype = Some(region);
    }
    layout.image_base = Some(load_addr);
    layout.entry = Some(initial_pc);
    if file_size > 0 {
        layout.sections.push(Section {
            group: "PSX".into(),
            name: ".text".into(),
            address: load_addr,
            size: file_size as u64,
            offset: 0x800,
            file_size,
            executable: true,
            writable: true,
            data: None,
        });
    }
    if bss_size > 0 && bss_addr >= load_addr + file_size as u64 {
        layout.sections.push(Section {
            group: "PSX".into(),
            name: ".bss".into(),
            address: bss_addr,
            size: bss_size,
            offset: 0,
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
    }
    layout.function_starts.push(initial_pc);
    layout.symbols.push(Symbol {
        name: "psx_start".into(),
        address: Some(initial_pc),
        size: 0,
        kind: SymbolKind::Function,
    });
    Ok(layout)
}

// ---------------------------------------------------------------------------
// Executable WebAssembly (.wasm)
// ---------------------------------------------------------------------------

fn wasm_has_code_section(data: &[u8]) -> bool {
    crate::wasm::wasm_has_code_section(data)
}

fn parse_wasm(data: &[u8]) -> Result<Layout, String> {
    crate::wasm::parse_wasm_layout(data)
}

// ---------------------------------------------------------------------------
// Intel HEX & Motorola S-Record
// ---------------------------------------------------------------------------

fn hex_byte(s: &str) -> Option<u8> {
    u8::from_str_radix(s, 16).ok()
}

fn decode_hex_bytes(line: &str) -> Option<Vec<u8>> {
    if !line.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(line.len() / 2);
    for i in (0..line.len()).step_by(2) {
        out.push(hex_byte(&line[i..i + 2])?);
    }
    Some(out)
}

fn coalesce_segments(layout: &mut Layout, mut chunks: Vec<(u64, Vec<u8>)>, group: &'static str) {
    chunks.sort_by_key(|c| c.0);
    let mut merged: Vec<(u64, Vec<u8>)> = Vec::new();
    for (addr, mut bytes) in chunks {
        if bytes.is_empty() {
            continue;
        }
        if let Some((prev_addr, prev_bytes)) = merged.last_mut()
            && *prev_addr + prev_bytes.len() as u64 == addr
        {
            prev_bytes.append(&mut bytes);
            continue;
        }
        merged.push((addr, bytes));
    }
    for (idx, (addr, bytes)) in merged.into_iter().enumerate() {
        let len = bytes.len();
        layout.sections.push(Section {
            group: group.into(),
            name: format!("seg{idx}"),
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: true,
            data: Some(Arc::from(bytes)),
        });
    }
}

/// Structural profile of an AVR (megaAVR/AVR5) bootloader HEX image
/// (issue #12): Atmel-style toolchains emit a start-segment (type 03)
/// record for the boot section and omit the reset vector at 0x0000, and
/// the boot section ends exactly on a power-of-two flash boundary
/// (0x2000 ATmega8, 0x4000 ATmega168/328, 0x10000 ATmega644P, ...).
/// 8051 firmware virtually always carries its reset vector at 0x0000 and
/// 8051 toolchains do not emit type-03 records, so the combination is a
/// safe AVR signal for sub-64 KiB images. Anything else stays MCS-51;
/// full AVR applications and >64 KiB AVR flash can be pinned with
/// `--raw avr:BASE`.
fn avr_bootloader_profile(chunks: &[(u64, Vec<u8>)], saw_start_segment: bool) -> bool {
    if !saw_start_segment || chunks.is_empty() {
        return false;
    }
    let Some((min_addr, max_end)) =
        chunks
            .iter()
            .fold(None, |acc: Option<(u64, u64)>, (addr, bytes)| {
                let end = addr.saturating_add(bytes.len() as u64);
                Some(match acc {
                    Some((mn, mx)) => (mn.min(*addr), mx.max(end)),
                    None => (*addr, end),
                })
            })
    else {
        return false;
    };
    if min_addr == 0 || !(0x1000..=0x2_0000).contains(&max_end) {
        return false;
    }
    // Boot sections end on a power-of-two flash boundary.
    max_end.is_power_of_two() && max_end - min_addr <= 0x4000
}

pub(crate) fn parse_ihex(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    let text = std::str::from_utf8(data).map_err(|_| "Not UTF-8 Intel HEX.")?;
    let mut upper_base = 0u64;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entry = None;
    let mut saw_eof = false;
    let mut max_addr = 0u64;
    let mut saw_start_segment = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix(':') else {
            return Err("Invalid Intel HEX line prefix.".into());
        };
        let bytes = decode_hex_bytes(rest).ok_or("Invalid Intel HEX hex digit.")?;
        if bytes.len() < 5 {
            return Err("Truncated Intel HEX record.".into());
        }
        let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        if sum != 0 {
            return Err("Intel HEX checksum mismatch.".into());
        }
        let count = bytes[0] as usize;
        if bytes.len() != 5 + count {
            return Err("Intel HEX byte count mismatch.".into());
        }
        let addr16 = u64::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        let rec_type = bytes[3];
        let payload = &bytes[4..4 + count];
        match rec_type {
            0x00 => {
                let va = upper_base.wrapping_add(addr16);
                max_addr = max_addr.max(va + count as u64);
                chunks.push((va, payload.to_vec()));
            }
            0x01 => {
                saw_eof = true;
                break;
            }
            0x02 if count == 2 => {
                upper_base = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 4;
            }
            0x03 if count == 4 => {
                let cs = u64::from(u16::from_be_bytes([payload[0], payload[1]]));
                let ip = u64::from(u16::from_be_bytes([payload[2], payload[3]]));
                entry = Some((cs << 4) + ip);
                saw_start_segment = true;
            }
            0x04 if count == 2 => {
                upper_base = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 16;
            }
            0x05 if count == 4 => {
                let raw = <[u8; 4]>::try_from(payload)
                    .map_err(|_| "Invalid Intel HEX start address record.".to_string())?;
                entry = Some(u64::from(u32::from_be_bytes(raw)));
            }
            _ => return Err("Unsupported Intel HEX record type.".into()),
        }
    }
    if !saw_eof || chunks.is_empty() {
        return Err("Incomplete Intel HEX image.".into());
    }
    let arch = raw_override.map_or_else(
        || {
            if avr_bootloader_profile(&chunks, saw_start_segment) {
                // Checked first: AVR boot sections can extend past 64 KiB
                // (e.g. ATmega1280 flash ends at 0x20000).
                Architecture::Avr
            } else if max_addr > 0x1_0000 {
                Architecture::Arm
            } else {
                Architecture::Mcs51
            }
        },
        |o| o.architecture,
    );
    let endian = raw_override.map_or_else(|| arch.default_endian(), |o| o.resolved_endian());
    let mut layout = Layout::new("Intel HEX", arch, endian, arch.bits());
    coalesce_segments(&mut layout, chunks, "IHEX");
    seed_cortex_m_vector_table(&mut layout, raw_override.is_none());
    let first_addr = layout.sections.first().map(|s| s.address);
    layout.image_base = first_addr;
    if layout.entry.is_none() {
        let norm_entry = entry.map(|e| {
            if layout.architecture == Architecture::Thumb {
                e & !1
            } else {
                e
            }
        });
        layout.entry = norm_entry
            .filter(|&a| layout.section(a).is_some())
            .or(first_addr);
    }
    if let Some(e) = layout.entry
        && !layout.function_starts.contains(&e)
    {
        layout.function_starts.push(e);
    }
    crate::ecu_flash::attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

/// Detect a Cortex-M vector table at the start of the first executable segment
/// (initial MSP in SRAM + odd Thumb Reset vector inside an executable segment),
/// optionally switch `Arm` -> `Thumb`, set `layout.entry`, and seed handlers.
fn seed_cortex_m_vector_table(layout: &mut Layout, allow_arch_detect: bool) {
    let Some(first_sec) = layout.sections.iter().find(|s| s.executable) else {
        return;
    };
    let Some(bytes) = first_sec.data.as_deref() else {
        return;
    };
    if bytes.len() < 8 {
        return;
    }
    let sp = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let reset = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let reset_va = u64::from(reset & !1);
    let sec_base = first_sec.address;
    let sec_end = sec_base.saturating_add(bytes.len() as u64);
    let reset_valid = (reset & 1) == 1
        && layout
            .section(reset_va)
            .is_some_and(|s| s.executable && s.contains_file_address(reset_va));
    if sp == 0
        || !sp.is_multiple_of(4)
        || !(0x1000_0000..=0x4000_0000).contains(&sp)
        || !reset_valid
    {
        return;
    }
    if allow_arch_detect && matches!(layout.architecture, Architecture::Arm | Architecture::Thumb) {
        layout.architecture = Architecture::Thumb;
        layout.bits = 32;
        layout.endian = Endian::Little;
    }
    if layout.architecture != Architecture::Thumb {
        return;
    }
    layout.entry = Some(reset_va);
    let max_off = bytes.len().min(128 * 4);
    let mut min_handler_va = u64::MAX;
    for off in (4..max_off).step_by(4) {
        if sec_base.saturating_add(off as u64) >= min_handler_va {
            break;
        }
        let word = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        if word == 0 {
            continue;
        }
        let va = u64::from(word & !1);
        if (word & 1) == 1
            && layout
                .section(va)
                .is_some_and(|s| s.executable && s.contains_file_address(va))
        {
            if va > sec_base && va < sec_end {
                min_handler_va = min_handler_va.min(va);
            }
            if !layout.function_starts.contains(&va) {
                layout.function_starts.push(va);
            }
        } else {
            break;
        }
    }
}

/// Parse Microsoft UF2 firmware containers (512-byte blocks).
pub(crate) fn parse_uf2(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    if !is_uf2(data) {
        return Err("Not a valid UF2 image.".into());
    }
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut family_id: Option<u32> = None;
    for blk in data.as_chunks::<512>().0 {
        if le32(blk, 0) != Some(0x0A32_4655)
            || le32(blk, 4) != Some(0x9E5D_5157)
            || le32(blk, 508) != Some(0x0AB1_6F30)
        {
            return Err("Invalid UF2 block magic.".into());
        }
        let flags = le32(blk, 8).unwrap_or(0);
        if (flags & 0x0000_0001) != 0 {
            // Flag: not main flash
            continue;
        }
        if (flags & 0x0000_2000) != 0 && family_id.is_none() {
            family_id = le32(blk, 28);
        }
        let target_addr = le32(blk, 12).unwrap_or(0);
        let payload_size = usize::try_from(le32(blk, 16).unwrap_or(0).min(476)).unwrap_or(0);
        if payload_size > 0 {
            chunks.push((u64::from(target_addr), blk[32..32 + payload_size].to_vec()));
        }
    }
    if chunks.is_empty() {
        return Err("UF2 container contains no main-flash payload blocks.".into());
    }
    let arch = raw_override.map_or_else(
        || match family_id {
            Some(
                0xADA5_2840 | 0x1B57_745F | 0xE48B_FF56 | 0xE48B_FF59 | 0xE48B_FF5B | 0x5775_5A57
                | 0x53B8_0F00 | 0x00FF_6919 | 0x6DB6_6082 | 0x70D1_6653 | 0x68ED_2B88 | 0x5511_4460
                | 0x4FB2_D5BD,
            ) => Architecture::Thumb,
            Some(0xBFDD_4EEE | 0xC47E_5767) => Architecture::Xtensa,
            Some(0xD42B_A06C | 0x2B88_D29C | 0x540D_DF62 | 0x3327_26F6 | 0xE48B_FF5A) => {
                Architecture::RiscV32
            }
            _ => Architecture::Arm,
        },
        |o| o.architecture,
    );
    let endian = raw_override.map_or_else(|| arch.default_endian(), |o| o.resolved_endian());
    let mut layout = Layout::new("UF2", arch, endian, arch.bits());
    coalesce_segments(&mut layout, chunks, "UF2");
    layout.image_base = layout.sections.first().map(|s| s.address);
    seed_cortex_m_vector_table(&mut layout, raw_override.is_none());
    if layout.entry.is_none() {
        layout.entry = layout.image_base;
    }
    if let Some(e) = layout.entry
        && !layout.function_starts.contains(&e)
    {
        layout.function_starts.push(e);
    }
    Ok(layout)
}

pub(crate) fn parse_srec(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    let text = std::str::from_utf8(data).map_err(|_| "Not UTF-8 S-Record.")?;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entry = None;
    let mut saw_end = false;
    let mut addr_width = 2usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix('S') else {
            return Err("Invalid Motorola S-Record line prefix.".into());
        };
        let Some((kind_char, hex)) = rest.split_at_checked(1) else {
            return Err("Truncated S-Record line.".into());
        };
        let rec_kind = kind_char.as_bytes()[0];
        if !rec_kind.is_ascii_digit() {
            return Err("Invalid S-Record type.".into());
        }
        let bytes = decode_hex_bytes(hex).ok_or("Invalid S-Record hex digit.")?;
        if bytes.len() < 4 || usize::from(bytes[0]) + 1 != bytes.len() {
            return Err("S-Record length mismatch.".into());
        }
        let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        if sum != 0xFF {
            return Err("S-Record checksum mismatch.".into());
        }
        let payload = &bytes[1..bytes.len() - 1];
        match rec_kind {
            b'0' | b'5' | b'6' => {}
            b'1' | b'2' | b'3' => {
                let aw = match rec_kind {
                    b'1' => 2,
                    b'2' => 3,
                    _ => 4,
                };
                addr_width = addr_width.max(aw);
                if payload.len() < aw {
                    return Err("Truncated S-Record address.".into());
                }
                let mut addr = 0u64;
                for &b in &payload[..aw] {
                    addr = (addr << 8) | u64::from(b);
                }
                chunks.push((addr, payload[aw..].to_vec()));
            }
            b'7' | b'8' | b'9' => {
                let aw = match rec_kind {
                    b'9' => 2,
                    b'8' => 3,
                    _ => 4,
                };
                if payload.len() >= aw {
                    let mut addr = 0u64;
                    for &b in &payload[..aw] {
                        addr = (addr << 8) | u64::from(b);
                    }
                    entry = Some(addr);
                }
                saw_end = true;
                break;
            }
            _ => return Err("Unsupported S-Record type.".into()),
        }
    }
    if !saw_end || chunks.is_empty() {
        return Err("Incomplete Motorola S-Record image.".into());
    }
    let arch = raw_override.map_or_else(
        || {
            if addr_width == 4 {
                Architecture::Arm
            } else {
                Architecture::M68k
            }
        },
        |o| o.architecture,
    );
    let endian = raw_override.map_or_else(|| arch.default_endian(), |o| o.resolved_endian());
    let mut layout = Layout::new("Motorola S-Record", arch, endian, arch.bits());
    coalesce_segments(&mut layout, chunks, "SREC");
    let first_addr = layout.sections.first().map(|s| s.address);
    layout.image_base = first_addr;
    layout.entry = entry
        .filter(|&a| layout.section(a).is_some())
        .or(first_addr);
    if let Some(e) = layout.entry {
        layout.function_starts.push(e);
    }
    crate::ecu_flash::attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

// ---------------------------------------------------------------------------
// PlayStation 3 / 4 / 5 SELF (decrypted / FSELF)
// ---------------------------------------------------------------------------

fn be64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

fn le64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

fn is_ps_self(data: &[u8]) -> bool {
    data.len() >= 0x20
        && (data.starts_with(b"SCE\0")
            || data.starts_with(&[0x4F, 0x15, 0x3D, 0x1D])
            || data.starts_with(&[0x54, 0x14, 0xF5, 0xEE]))
}

fn inflate_zlib_capped(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut decoder = flate2::read::ZlibDecoder::new(src).take(max_out as u64 + 1);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|_| "Failed to zlib-decompress SELF segment.".to_owned())?;
    if out.len() > max_out {
        return Err("Decompressed SELF segment exceeds 256 MiB limit.".into());
    }
    Ok(out)
}

fn materialize_sections(layout: &mut Layout, image: &[u8]) {
    layout.dwarf_sections.clear();
    for sec in &mut layout.sections {
        if sec.file_size > 0
            && let Some(end) = sec.offset.checked_add(sec.file_size)
            && let Some(slice) = image.get(sec.offset..end)
        {
            sec.data = Some(Arc::from(slice));
            sec.offset = 0;
        }
    }
}

fn parse_ps_self(data: &[u8]) -> Result<Layout, String> {
    if data.starts_with(b"SCE\0") {
        parse_ps3_self(data)
    } else {
        parse_ps4_ps5_self(data)
    }
}

fn parse_ps3_self(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x60 {
        return Err("Truncated PS3 SELF header.".into());
    }
    let category = be32(data, 0x08).unwrap_or(0) & 0xFFFF;
    let elf_off = usize::try_from(be64(data, 0x30).unwrap_or(0))
        .map_err(|_| "Invalid PS3 SELF ELF offset.")?;
    let phdr_off = usize::try_from(be64(data, 0x38).unwrap_or(0)).unwrap_or(0);
    let shdr_off = usize::try_from(be64(data, 0x40).unwrap_or(0)).unwrap_or(0);
    let sec_info_off = usize::try_from(be64(data, 0x48).unwrap_or(0)).unwrap_or(0);
    let declared_elf_sz = usize::try_from(be64(data, 0x18).unwrap_or(0)).unwrap_or(0);

    let ehdr = data
        .get(elf_off..elf_off.saturating_add(64))
        .ok_or("Truncated ELF inside PS3 SELF.")?;
    if !ehdr.starts_with(b"\x7fELF") {
        return Err("Missing embedded ELF header in PS3 SELF.".into());
    }
    let wide = ehdr.get(4) == Some(&2);
    let be = ehdr.get(5) == Some(&2);
    let read16 = |b: &[u8], o: usize| -> Option<u16> {
        let s: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
        Some(if be {
            u16::from_be_bytes(s)
        } else {
            u16::from_le_bytes(s)
        })
    };
    let read_word = |b: &[u8], o: usize| -> Option<u64> {
        if wide {
            let s: [u8; 8] = b.get(o..o + 8)?.try_into().ok()?;
            Some(if be {
                u64::from_be_bytes(s)
            } else {
                u64::from_le_bytes(s)
            })
        } else {
            let s: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
            Some(u64::from(if be {
                u32::from_be_bytes(s)
            } else {
                u32::from_le_bytes(s)
            }))
        }
    };

    let ehdr_size = if wide { 64 } else { 52 };
    let e_phoff =
        usize::try_from(read_word(ehdr, if wide { 32 } else { 28 }).unwrap_or(0)).unwrap_or(0);
    let e_shoff =
        usize::try_from(read_word(ehdr, if wide { 40 } else { 32 }).unwrap_or(0)).unwrap_or(0);
    let e_phentsize = usize::from(read16(ehdr, if wide { 54 } else { 42 }).unwrap_or(0));
    let e_phnum = usize::from(read16(ehdr, if wide { 56 } else { 44 }).unwrap_or(0));
    let e_shentsize = usize::from(read16(ehdr, if wide { 58 } else { 46 }).unwrap_or(0));
    let e_shnum = usize::from(read16(ehdr, if wide { 60 } else { 48 }).unwrap_or(0));

    let ph_src = if phdr_off != 0 {
        phdr_off
    } else {
        elf_off + e_phoff
    };
    let ph_bytes = e_phnum
        .checked_mul(e_phentsize)
        .and_then(|sz| data.get(ph_src..ph_src.checked_add(sz)?))
        .ok_or("Truncated PS3 SELF program header table.")?;

    let mut seg_payloads: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut total_size = declared_elf_sz
        .max(e_phoff.saturating_add(ph_bytes.len()))
        .max(ehdr_size);
    if shdr_off != 0 && e_shnum > 0 && e_shentsize > 0 {
        total_size = total_size.max(e_shoff.saturating_add(e_shnum.saturating_mul(e_shentsize)));
    }

    for idx in 0..e_phnum {
        let ph = &ph_bytes[idx * e_phentsize..(idx + 1) * e_phentsize];
        let p_offset = usize::try_from(read_word(ph, if wide { 8 } else { 4 }).unwrap_or(0))
            .map_err(|_| "Invalid PS3 SELF segment offset.")?;
        let p_filesz = usize::try_from(read_word(ph, if wide { 32 } else { 16 }).unwrap_or(0))
            .map_err(|_| "Invalid PS3 SELF segment size.")?;
        let info_off = sec_info_off.saturating_add(idx * 32);
        let Some(info) = data.get(info_off..info_off + 32) else {
            continue;
        };
        let s_off = usize::try_from(be64(info, 0).unwrap_or(0)).unwrap_or(0);
        let s_sz = usize::try_from(be64(info, 8).unwrap_or(0)).unwrap_or(0);
        let compressed = be32(info, 16).unwrap_or(1);
        let encrypted = be32(info, 28).unwrap_or(0);
        if s_off == 0 || s_sz == 0 {
            continue;
        }
        let raw_seg = data
            .get(
                s_off
                    ..s_off
                        .checked_add(s_sz)
                        .ok_or("PS3 SELF segment overflow.")?,
            )
            .ok_or("Truncated PS3 SELF segment payload.")?;
        let plain = if compressed == 2 {
            match inflate_zlib_capped(raw_seg, MAX_DECOMPRESSED_BYTES) {
                Ok(dec) => dec,
                Err(_) if encrypted == 1 => {
                    return Err(
                        "PS3 SELF segment is encrypted; supply a decrypted SELF or ELF.".into(),
                    );
                }
                Err(err) => return Err(err),
            }
        } else if encrypted == 1 {
            return Err("PS3 SELF segment is encrypted; supply a decrypted SELF or ELF.".into());
        } else {
            raw_seg.to_vec()
        };
        let end = p_offset.saturating_add(plain.len().max(p_filesz));
        total_size = total_size.max(end);
        seg_payloads.push((p_offset, plain));
    }

    if total_size > MAX_DECOMPRESSED_BYTES {
        return Err("Reconstructed PS3 SELF ELF exceeds 256 MiB limit.".into());
    }
    let mut elf_buf = vec![0u8; total_size];
    elf_buf[..ehdr_size].copy_from_slice(&ehdr[..ehdr_size]);
    if let Some(dst) = elf_buf.get_mut(e_phoff..e_phoff.saturating_add(ph_bytes.len())) {
        dst.copy_from_slice(ph_bytes);
    }
    if shdr_off != 0
        && let Some(sh_bytes) = e_shnum
            .checked_mul(e_shentsize)
            .and_then(|sz| data.get(shdr_off..shdr_off.checked_add(sz)?))
        && let Some(dst) = elf_buf.get_mut(e_shoff..e_shoff.saturating_add(sh_bytes.len()))
    {
        dst.copy_from_slice(sh_bytes);
    }
    for (p_offset, bytes) in seg_payloads {
        if let Some(dst) = elf_buf.get_mut(p_offset..p_offset.saturating_add(bytes.len())) {
            dst.copy_from_slice(&bytes);
        }
    }

    let mut layout = super::elf(&elf_buf)?;
    materialize_sections(&mut layout, &elf_buf);
    layout.format = "PS3 SELF";
    layout.subtype = Some(match (layout.architecture, category) {
        (Architecture::CellSpu, _) => "Cell SPU".into(),
        (_, 8) => "Cell SPU".into(),
        _ => "Cell PPU".into(),
    });
    Ok(layout)
}

fn parse_ps4_ps5_self(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x20 {
        return Err("Truncated PS4/PS5 SELF header.".into());
    }
    let is_ps5 = data.starts_with(&[0x54, 0x14, 0xF5, 0xEE]);
    let header_sz = usize::from(le16(data, 0x0C).unwrap_or(0));
    let num_entries = usize::from(le16(data, 0x18).unwrap_or(0));
    let entries_end = 0x20usize
        .checked_add(num_entries.saturating_mul(32))
        .ok_or("Invalid PS4/PS5 SELF entry count.")?;
    if data.len() < entries_end {
        return Err("Truncated PS4/PS5 SELF segment entry table.".into());
    }
    let elf_off = (entries_end
        ..data
            .len()
            .saturating_sub(64)
            .min(entries_end.max(header_sz) + 64))
        .find(|&o| data.get(o..o + 4) == Some(b"\x7fELF"))
        .or_else(|| {
            (data.get(entries_end..entries_end + 4) == Some(b"\x7fELF")).then_some(entries_end)
        })
        .ok_or("Missing embedded ELF header in PS4/PS5 SELF.")?;
    let ehdr = &data[elf_off..elf_off + 64];
    let e_phoff = usize::try_from(le64(ehdr, 32).unwrap_or(0)).unwrap_or(0);
    let e_phentsize = usize::from(le16(ehdr, 54).unwrap_or(0));
    let e_phnum = usize::from(le16(ehdr, 56).unwrap_or(0));
    let ph_start = elf_off + e_phoff;
    let ph_bytes = e_phnum
        .checked_mul(e_phentsize)
        .and_then(|sz| data.get(ph_start..ph_start.checked_add(sz)?))
        .ok_or("Truncated PS4/PS5 SELF program headers.")?;

    let mut has_blocked = false;
    for i in 0..num_entries {
        let props = le64(data, 0x20 + i * 32).unwrap_or(0);
        if props & 0x800 != 0 {
            has_blocked = true;
            break;
        }
    }

    let mut seg_payloads: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut total_size = e_phoff.saturating_add(ph_bytes.len()).max(64);
    for i in 0..num_entries {
        let base = 0x20 + i * 32;
        let props = le64(data, base).unwrap_or(0);
        if has_blocked && (props & 0x800) == 0 {
            continue;
        }
        let seg_id = usize::try_from((props >> 20) & 0xFFF).unwrap_or(usize::MAX);
        if seg_id >= e_phnum {
            continue;
        }
        let ph = &ph_bytes[seg_id * e_phentsize..(seg_id + 1) * e_phentsize];
        let p_offset = usize::try_from(le64(ph, 8).unwrap_or(0)).unwrap_or(0);
        let s_off = usize::try_from(le64(data, base + 8).unwrap_or(0)).unwrap_or(0);
        let s_sz = usize::try_from(le64(data, base + 16).unwrap_or(0)).unwrap_or(0);
        let encrypted = (props & 0x2) != 0;
        let compressed = (props & 0x8) != 0;
        let raw_seg = data
            .get(s_off..s_off.checked_add(s_sz).ok_or("SELF segment overflow.")?)
            .ok_or("Truncated PS4/PS5 SELF segment payload.")?;
        let plain = if compressed {
            match inflate_zlib_capped(raw_seg, MAX_DECOMPRESSED_BYTES) {
                Ok(dec) => dec,
                Err(_) if encrypted => {
                    return Err(
                        "PS4/PS5 SELF segment is encrypted; supply a decrypted FSELF or ELF."
                            .into(),
                    );
                }
                Err(err) => return Err(err),
            }
        } else if encrypted {
            return Err(
                "PS4/PS5 SELF segment is encrypted; supply a decrypted FSELF or ELF.".into(),
            );
        } else {
            raw_seg.to_vec()
        };
        total_size = total_size.max(p_offset.saturating_add(plain.len()));
        seg_payloads.push((p_offset, plain));
    }

    if total_size > MAX_DECOMPRESSED_BYTES {
        return Err("Reconstructed PS4/PS5 ELF exceeds 256 MiB limit.".into());
    }
    let mut elf_buf = vec![0u8; total_size];
    elf_buf[..64].copy_from_slice(ehdr);
    if let Some(dst) = elf_buf.get_mut(e_phoff..e_phoff.saturating_add(ph_bytes.len())) {
        dst.copy_from_slice(ph_bytes);
    }
    for (p_offset, bytes) in seg_payloads {
        if let Some(dst) = elf_buf.get_mut(p_offset..p_offset.saturating_add(bytes.len())) {
            dst.copy_from_slice(&bytes);
        }
    }

    let mut layout = super::elf(&elf_buf)?;
    materialize_sections(&mut layout, &elf_buf);
    layout.format = if is_ps5 { "PS5 SELF" } else { "PS4 SELF" };
    if is_ps5 {
        layout.subtype = Some("PS5 Prospero".into());
    } else if layout.subtype.is_none() {
        layout.subtype = Some("PS4 Orbis".into());
    }
    Ok(layout)
}

// ---------------------------------------------------------------------------
// Original Xbox XBE (x86-32) & Xbox 360 XEX2 (Xenon PPC64 BE)
// ---------------------------------------------------------------------------

fn parse_xbox_xbe(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x178 || !data.starts_with(b"XBEH") {
        return Err("Truncated or invalid Xbox XBE header.".into());
    }
    let base_addr = u64::from(le32(data, 0x104).ok_or("Missing XBE base address.")?);
    let image_size = u64::from(le32(data, 0x10C).unwrap_or(0));
    let num_sections = usize::try_from(le32(data, 0x11C).unwrap_or(0)).unwrap_or(0);
    let sec_hdr_va = u64::from(le32(data, 0x120).unwrap_or(0));
    let raw_entry = le32(data, 0x128).unwrap_or(0);
    let raw_thunk = le32(data, 0x158).unwrap_or(0);

    if num_sections == 0 || num_sections > 512 {
        return Err("Invalid Xbox XBE section count.".into());
    }
    let sec_tbl_off = usize::try_from(sec_hdr_va.saturating_sub(base_addr))
        .map_err(|_| "Invalid Xbox XBE section table offset.")?;
    let sec_tbl_len = num_sections
        .checked_mul(56)
        .ok_or("Xbox XBE section table overflow.")?;
    if sec_tbl_off
        .checked_add(sec_tbl_len)
        .is_none_or(|e| e > data.len())
    {
        return Err("Truncated Xbox XBE section table.".into());
    }

    let mut layout = Layout::new("Xbox XBE", Architecture::X86, Endian::Little, 32);
    layout.image_base = Some(base_addr);

    for i in 0..num_sections {
        let off = sec_tbl_off + i * 56;
        let flags = le32(data, off).unwrap_or(0);
        let va = u64::from(le32(data, off + 4).unwrap_or(0));
        let vsz = u64::from(le32(data, off + 8).unwrap_or(0));
        let raw_off = usize::try_from(le32(data, off + 12).unwrap_or(0)).unwrap_or(0);
        let raw_sz = usize::try_from(le32(data, off + 16).unwrap_or(0)).unwrap_or(0);
        let name_va = u64::from(le32(data, off + 20).unwrap_or(0));
        let name_off = usize::try_from(name_va.saturating_sub(base_addr)).unwrap_or(data.len());
        let sec_name = if name_off < data.len() {
            cstr(data, name_off)
        } else {
            format!("sec_{i}")
        };
        let (file_off, file_sz) = if raw_off < data.len() {
            (raw_off, raw_sz.min(data.len() - raw_off))
        } else {
            (0, 0)
        };
        layout.sections.push(Section {
            group: "XBE".into(),
            name: if sec_name.is_empty() {
                format!("sec_{i}")
            } else {
                sec_name
            },
            address: va,
            size: vsz.max(file_sz as u64),
            offset: file_off,
            file_size: file_sz,
            executable: flags & 0x4 != 0,
            writable: flags & 0x1 != 0,
            data: None,
        });
    }

    const XBE_KEYS: &[(&str, u32, u32)] = &[
        ("Retail", 0xA8FC_57AB, 0x5B6D_40B6),
        ("Debug", 0x9485_9D4B, 0xEFB1_F152),
        ("Chihiro", 0x40B5_C16E, 0x2290_059D),
        ("Plain", 0, 0),
    ];
    for &(variant, entry_xor, thunk_xor) in XBE_KEYS {
        let candidate_entry = u64::from(raw_entry ^ entry_xor);
        if layout
            .section(candidate_entry)
            .is_some_and(|s| s.executable)
        {
            layout.entry = Some(candidate_entry);
            layout.subtype = Some(variant.into());
            layout.function_starts.push(candidate_entry);
            let thunk_va = u64::from(raw_thunk ^ thunk_xor);
            if thunk_va >= base_addr
                && thunk_va < base_addr.saturating_add(image_size.max(0x1000_0000))
                && let Some(sec) = layout.section(thunk_va).cloned()
            {
                let mut cursor = thunk_va;
                let mut added_lib = false;
                for _ in 0..4096 {
                    let Some(delta) = usize::try_from(cursor - sec.address).ok() else {
                        break;
                    };
                    let Some(word_bytes) = sec.bytes(data).get(delta..delta + 4) else {
                        break;
                    };
                    let Ok(word_arr) = <[u8; 4]>::try_from(word_bytes) else {
                        break;
                    };
                    let val = u32::from_le_bytes(word_arr);
                    if val == 0 {
                        break;
                    }
                    let ord = val & 0x7FFF_FFFF;
                    layout.symbols.push(Symbol {
                        name: format!("xboxkrnl_{ord}"),
                        kind: SymbolKind::Import,
                        size: 4,
                        address: Some(cursor),
                    });
                    added_lib = true;
                    cursor = cursor.saturating_add(4);
                }
                if added_lib {
                    layout.libraries.push("xboxkrnl.exe".into());
                }
            }
            break;
        }
    }
    Ok(layout)
}

fn parse_xbox360_xex2(data: &[u8]) -> Result<Layout, String> {
    if data.len() < 0x20 || !data.starts_with(b"XEX2") {
        return Err("Truncated or invalid Xbox 360 XEX2 header.".into());
    }
    let pe_data_off = usize::try_from(be32(data, 0x08).unwrap_or(0))
        .map_err(|_| "Invalid XEX2 PE data offset.")?;
    let opt_count = usize::try_from(be32(data, 0x14).unwrap_or(0)).unwrap_or(0);
    if pe_data_off == 0 || pe_data_off > data.len() {
        return Err("Invalid or out-of-bounds XEX2 PE payload offset.".into());
    }
    let opt_end = 0x18usize
        .checked_add(opt_count.saturating_mul(8))
        .ok_or("Invalid XEX2 optional header count.")?;
    if data.len() < opt_end {
        return Err("Truncated XEX2 optional header table.".into());
    }

    let mut format_info_off: Option<usize> = None;
    let mut entry_override: Option<u64> = None;
    let mut base_override: Option<u64> = None;
    let mut imports_off: Option<usize> = None;

    for i in 0..opt_count {
        let off = 0x18 + i * 8;
        let key = be32(data, off).unwrap_or(0);
        let val = be32(data, off + 4).unwrap_or(0);
        match key {
            0x0000_03FF => format_info_off = usize::try_from(val).ok(),
            0x0001_0100 => entry_override = Some(u64::from(val)),
            0x0001_0201 => base_override = Some(u64::from(val)),
            0x0001_03FF => imports_off = usize::try_from(val).ok(),
            _ => {}
        }
    }

    let mut compression_type = 0u16;
    let pe_buf: Vec<u8> = if let Some(info_off) = format_info_off {
        let info_size = usize::try_from(be32(data, info_off).unwrap_or(0)).unwrap_or(0);
        if info_size < 8
            || info_off
                .checked_add(info_size)
                .is_none_or(|e| e > data.len())
        {
            return Err("Truncated XEX2 file format info header.".into());
        }
        let enc_type = u16::from_be_bytes([data[info_off + 4], data[info_off + 5]]);
        compression_type = u16::from_be_bytes([data[info_off + 6], data[info_off + 7]]);
        if enc_type != 0 {
            return Err("Xbox 360 XEX2 image is encrypted; supply a decrypted XEX2.".into());
        }
        match compression_type {
            0 => data[pe_data_off..].to_vec(),
            1 => {
                // XEX2 Basic compression: table of (data_size: be32, zero_size: be32) pairs
                let mut out = Vec::new();
                let mut src_pos = pe_data_off;
                let mut blk_off = info_off + 8;
                let blk_end = info_off + info_size;
                while blk_off + 8 <= blk_end {
                    let data_sz = usize::try_from(be32(data, blk_off).unwrap_or(0)).unwrap_or(0);
                    let zero_sz =
                        usize::try_from(be32(data, blk_off + 4).unwrap_or(0)).unwrap_or(0);
                    blk_off += 8;
                    if data_sz == 0 && zero_sz == 0 {
                        break;
                    }
                    let next_len = out.len().saturating_add(data_sz).saturating_add(zero_sz);
                    if next_len > MAX_DECOMPRESSED_BYTES {
                        return Err("Decompressed XEX2 PE exceeds 256 MiB limit.".into());
                    }
                    let end_src = src_pos
                        .checked_add(data_sz)
                        .filter(|&e| e <= data.len())
                        .ok_or("Truncated XEX2 basic-compressed PE block.")?;
                    out.extend_from_slice(&data[src_pos..end_src]);
                    out.resize(out.len() + zero_sz, 0);
                    src_pos = end_src;
                }
                out
            }
            2 => {
                // XEX2 Normal (MS-LZX): window_size at info_off+8, first_block_size at info_off+12
                let window_sz = usize::try_from(be32(data, info_off + 8).unwrap_or(0x8000))
                    .unwrap_or(0x8000)
                    .clamp(32 * 1024, 2 * 1024 * 1024);
                let first_blk_sz =
                    usize::try_from(be32(data, info_off + 12).unwrap_or(0)).unwrap_or(0);
                super::lzx::decompress_xex_normal(
                    data,
                    pe_data_off,
                    window_sz,
                    first_blk_sz,
                    MAX_DECOMPRESSED_BYTES,
                )?
            }
            _ => {
                return Err(
                    "Xbox 360 XEX2 Delta compression requires an uncompressed/Basic/LZX XEX2."
                        .into(),
                );
            }
        }
    } else {
        data[pe_data_off..].to_vec()
    };

    if !pe_buf.starts_with(b"MZ") {
        return Err("XEX2 payload does not contain a valid PE image.".into());
    }
    let mut layout = super::pe(&pe_buf)?;
    materialize_sections(&mut layout, &pe_buf);
    layout.format = "Xbox 360 XEX2";
    layout.architecture = Architecture::PowerPc64;
    layout.endian = Endian::Big;
    layout.bits = 64;
    layout.subtype = Some(match compression_type {
        0 => "Xenon Uncompressed".into(),
        1 => "Xenon Basic".into(),
        2 => "Xenon LZX".into(),
        _ => "Xenon".into(),
    });
    if let Some(base) = base_override {
        layout.image_base = Some(base);
    }
    if let Some(entry) = entry_override {
        layout.entry = Some(entry);
        if !layout.function_starts.contains(&entry) {
            layout.function_starts.push(entry);
        }
    }

    if let Some(imp_off) = imports_off
        && let Some(str_tbl_sz) = be32(data, imp_off + 4).and_then(|v| usize::try_from(v).ok())
        && let Some(num_libs) = be32(data, imp_off + 8).and_then(|v| usize::try_from(v).ok())
        && let Some(names_slice) = imp_off
            .checked_add(12)
            .and_then(|s| data.get(s..s.checked_add(str_tbl_sz)?))
    {
        let mut libs: Vec<String> = Vec::new();
        let mut cursor = 0usize;
        for _ in 0..num_libs.min(256) {
            if cursor >= names_slice.len() {
                break;
            }
            let lib = cstr(names_slice, cursor);
            let step = (lib.len() + 1 + 3) & !3;
            cursor = cursor.saturating_add(step.max(4));
            if !lib.is_empty() && !layout.libraries.contains(&lib) {
                layout.libraries.push(lib.clone());
            }
            libs.push(lib);
        }
        // Parse XEX2 import library records & thunk VAs right after the string table.
        let mut desc_off = imp_off.saturating_add(12).saturating_add(str_tbl_sz);
        for _ in 0..num_libs.min(256) {
            let Some(rec_sz) = be32(data, desc_off).and_then(|v| usize::try_from(v).ok()) else {
                break;
            };
            if rec_sz < 40 || desc_off.checked_add(rec_sz).is_none_or(|e| e > data.len()) {
                break;
            }
            let name_idx = usize::from(u16::from_be_bytes([
                data[desc_off + 36],
                data[desc_off + 37],
            ]));
            let rec_count = usize::from(u16::from_be_bytes([
                data[desc_off + 38],
                data[desc_off + 39],
            ]));
            let lib_name = libs
                .get(name_idx)
                .filter(|s| !s.is_empty())
                .map_or("xex_imp", String::as_str);
            for r_idx in 0..rec_count.min(4096) {
                let r_off = desc_off + 40 + r_idx * 4;
                if r_off + 4 > desc_off + rec_sz {
                    break;
                }
                if let Some(thunk_va) = be32(data, r_off)
                    && thunk_va != 0
                {
                    layout.symbols.push(Symbol {
                        name: format!("{lib_name}_imp_{r_idx}"),
                        kind: SymbolKind::Import,
                        size: 4,
                        address: Some(u64::from(thunk_va)),
                    });
                }
            }
            desc_off += rec_sz;
        }
    }
    Ok(layout)
}

#[cfg(test)]
mod uf2_and_ihex_tests {
    use super::*;

    fn uf2_block(flags: u32, addr: u32, payload: &[u8], family_id: u32) -> Vec<u8> {
        let mut blk = vec![0u8; 512];
        blk[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
        blk[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
        blk[8..12].copy_from_slice(&flags.to_le_bytes());
        blk[12..16].copy_from_slice(&addr.to_le_bytes());
        blk[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        blk[28..32].copy_from_slice(&family_id.to_le_bytes());
        blk[32..32 + payload.len()].copy_from_slice(payload);
        blk[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
        blk
    }

    #[test]
    fn parses_uf2_families_skips_non_flash_and_seeds_cortex_m_vectors() {
        // nRF52840 UF2 (0xADA52840) with vector table + skipped non-flash block
        let mut pay = vec![0u8; 256];
        pay[0..4].copy_from_slice(&0x2004_0000u32.to_le_bytes()); // MSP
        pay[4..8].copy_from_slice(&0x0002_7041u32.to_le_bytes()); // Reset (Thumb odd)
        pay[8..12].copy_from_slice(&0x0002_7081u32.to_le_bytes()); // NMI
        pay[0x40..0x42].copy_from_slice(&[0x70, 0x47]);
        pay[0x80..0x82].copy_from_slice(&[0x70, 0x47]);
        let mut img = uf2_block(0x2000, 0x0002_7000, &pay, 0xADA5_2840);
        img.extend_from_slice(&uf2_block(0x0001, 0x9000_0000, &[0xAA; 16], 0xADA5_2840));
        let layout = parse_uf2(&img, None).unwrap();
        assert_eq!(layout.format, "UF2");
        assert_eq!(layout.architecture, Architecture::Thumb);
        assert_eq!(layout.bits, 32);
        assert_eq!(layout.entry, Some(0x0002_7040));
        assert!(layout.function_starts.contains(&0x0002_7040));
        assert!(layout.function_starts.contains(&0x0002_7080));
        assert_eq!(layout.sections.len(), 1);

        // ESP32-S3 Xtensa UF2
        let xt = uf2_block(0x2000, 0x4200_0000, &[0x36, 0x41, 0x00, 0x1D], 0xC47E_5767);
        assert_eq!(
            parse_uf2(&xt, None).unwrap().architecture,
            Architecture::Xtensa
        );

        // ESP32-C3 RISC-V32 UF2
        let rv = uf2_block(0x2000, 0x4200_0000, &[0x13, 0x00, 0x00, 0x00], 0xD42B_A06C);
        assert_eq!(
            parse_uf2(&rv, None).unwrap().architecture,
            Architecture::RiscV32
        );
    }

    #[test]
    fn ihex_detects_cortex_m_vector_table_and_switches_to_thumb() {
        let ihex_line = |addr: u16, rtype: u8, data: &[u8]| -> String {
            let mut bytes = vec![data.len() as u8, (addr >> 8) as u8, addr as u8, rtype];
            bytes.extend_from_slice(data);
            let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            let cksum = (!sum).wrapping_add(1);
            bytes.push(cksum);
            format!(
                ":{}",
                bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
            )
        };
        let mut vecs = [0u8; 32];
        vecs[0..4].copy_from_slice(&0x2004_0000u32.to_le_bytes()); // MSP
        vecs[4..8].copy_from_slice(&0x0002_6011u32.to_le_bytes()); // Reset
        vecs[8..12].copy_from_slice(&0x0002_6015u32.to_le_bytes()); // NMI
        vecs[0x10..0x12].copy_from_slice(&[0x70, 0x47]);
        vecs[0x14..0x16].copy_from_slice(&[0x70, 0x47]);
        let hex = [
            ihex_line(0, 0x04, &[0x00, 0x02]),
            ihex_line(0x6000, 0x00, &vecs[..16]),
            ihex_line(0x6010, 0x00, &vecs[16..]),
            ":00000001FF".to_string(),
        ]
        .join("\n");
        let layout = parse_ihex(hex.as_bytes(), None).unwrap();
        assert_eq!(layout.architecture, Architecture::Thumb);
        assert_eq!(layout.entry, Some(0x0002_6010));
        assert!(layout.function_starts.contains(&0x0002_6010));
        assert!(layout.function_starts.contains(&0x0002_6014));
    }
}
