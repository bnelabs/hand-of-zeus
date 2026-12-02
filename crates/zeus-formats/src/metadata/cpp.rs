use super::{read_cstr, read_u32_at, read_word_at};
use crate::demangle;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
};
use zeus_core::arch::{Architecture, Endian, Layout};

const MAX_CLASSES: usize = 32_768;
const MAX_BASES: usize = 512;
const MAX_VTABLE_WORDS: usize = 4096;
const MAX_PE_RELOCATIONS: usize = 2_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CppAbi {
    Itanium,
    Msvc,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CppClass {
    pub name: String,
    pub abi: CppAbi,
    pub type_info: u64,
    pub file_offset: usize,
    pub bases: Vec<CppBase>,
    pub vtables: Vec<CppVtable>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CppBase {
    pub name: String,
    pub type_info: u64,
    pub public: bool,
    pub location: CppBaseLocation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CppBaseLocation {
    Object {
        offset: i64,
    },
    ItaniumVirtual {
        vtable_offset: i64,
    },
    MsvcVirtual {
        member_offset: i32,
        vbptr_offset: i32,
        vbtable_offset: i32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CppVtable {
    pub address_point: u64,
    pub file_offset: usize,
    pub offset_to_top: i64,
    pub slots: Vec<CppVirtualSlot>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CppVirtualSlot {
    pub offset: u64,
    pub target: Option<u64>,
    pub symbol: Option<String>,
}

pub(super) fn recover(bytes: &[u8], layout: &Layout) -> Vec<CppClass> {
    let width = u64::from(layout.bits / 8);
    if !matches!(width, 4 | 8) {
        return Vec::new();
    }
    let image = Image {
        bytes,
        layout,
        width,
        imports: ChainedImports::new(bytes, layout),
    };
    match layout.format {
        "Mach-O" | "ELF" => itanium_classes(&image),
        "PE" => msvc_classes(&image),
        _ => Vec::new(),
    }
}

struct Image<'a> {
    bytes: &'a [u8],
    layout: &'a Layout,
    width: u64,
    imports: Option<ChainedImports<'a>>,
}

/// Resolve a chained import ordinal at a compiler-generated Mach-O GOT slot.
pub(crate) fn macho_got_import(file: &[u8], layout: &Layout, address: u64) -> Option<String> {
    let section = layout.section(address)?;
    if layout.format != "Mach-O"
        || layout.bits != 64
        || !matches!(
            section.name.as_str(),
            "__got" | "__auth_got" | "__la_symbol_ptr"
        )
        || !(address - section.address).is_multiple_of(8)
    {
        return None;
    }
    let image = Image {
        bytes: file,
        layout,
        width: 8,
        imports: ChainedImports::new(file, layout),
    };
    let word = image.word(address)?;
    image.import(word).map(str::to_owned)
}

/// Target decoded from a Mach-O `LC_DYLD_CHAINED_FIXUPS` pointer chain slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachoFixupTarget {
    Rebase(u64),
    Bind { symbol: String, addend: i64 },
}

/// Relocated pointer slot recovered from Mach-O `LC_DYLD_CHAINED_FIXUPS`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachoFixupEntry {
    pub slot_va: u64,
    pub target: MachoFixupTarget,
}

fn read_u16_at(bytes: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Big => u16::from_be_bytes(raw),
        Endian::Little => u16::from_le_bytes(raw),
    })
}

/// Enumerate all Mach-O chained fixup pointer relocations (`Rebase` and `Bind`).
pub fn macho_chained_fixup_entries(file: &[u8], layout: &Layout) -> Vec<MachoFixupEntry> {
    const MAX_FIXUP_ENTRIES: usize = 262_144;
    if layout.format != "Mach-O" || layout.bits != 64 {
        return Vec::new();
    }
    let Some(slice_bytes) = file.get(layout.slice.clone()) else {
        return Vec::new();
    };
    let Some(fixups_range) = layout.macho_chained_fixups.clone() else {
        return Vec::new();
    };
    let Some(fixups) = slice_bytes.get(fixups_range) else {
        return Vec::new();
    };
    let Some(imports) = ChainedImports::new(file, layout) else {
        return Vec::new();
    };
    let Some(starts_off) = read_u32_at(fixups, 4, layout.endian).map(|v| v as usize) else {
        return Vec::new();
    };
    let Some(seg_count) = read_u32_at(fixups, starts_off, layout.endian).map(|v| v as usize) else {
        return Vec::new();
    };
    let image_base = layout.image_base.unwrap_or(0);
    let mut entries = Vec::new();

    for seg_idx in 0..seg_count.min(128) {
        let Some(seg_rel) =
            read_u32_at(fixups, starts_off + 4 + seg_idx * 4, layout.endian).map(|v| v as usize)
        else {
            break;
        };
        if seg_rel == 0 {
            continue;
        }
        let seg_off = starts_off + seg_rel;
        let Some(page_size) = read_u16_at(fixups, seg_off + 4, layout.endian).map(usize::from)
        else {
            continue;
        };
        let Some(pointer_format) = read_u16_at(fixups, seg_off + 6, layout.endian) else {
            continue;
        };
        let Some(segment_offset) =
            read_word_at(fixups, seg_off + 8, 8, layout.endian).map(|v| v as usize)
        else {
            continue;
        };
        let Some(page_count) = read_u16_at(fixups, seg_off + 20, layout.endian).map(usize::from)
        else {
            continue;
        };
        if page_size == 0 {
            continue;
        }
        let page_starts_off = seg_off + 22;

        for page_idx in 0..page_count.min(65_536) {
            let Some(page_start) =
                read_u16_at(fixups, page_starts_off + page_idx * 2, layout.endian)
            else {
                break;
            };
            if page_start == 0xFFFF {
                continue;
            }
            let mut starts_in_page = Vec::new();
            if (page_start & 0x8000) != 0 {
                let mut overflow_idx = usize::from(page_start & 0x7FFF);
                while overflow_idx < 65_536 {
                    let Some(entry) =
                        read_u16_at(fixups, page_starts_off + overflow_idx * 2, layout.endian)
                    else {
                        break;
                    };
                    starts_in_page.push(usize::from(entry & 0x7FFF));
                    if (entry & 0x8000) != 0 {
                        break;
                    }
                    overflow_idx += 1;
                }
            } else {
                starts_in_page.push(usize::from(page_start));
            }

            for start_in_page in starts_in_page {
                let mut cur_file_off = match segment_offset
                    .checked_add(page_idx.saturating_mul(page_size))
                    .and_then(|v| v.checked_add(start_in_page))
                {
                    Some(v) => v,
                    None => continue,
                };
                for _ in 0..MAX_FIXUP_ENTRIES {
                    if entries.len() >= MAX_FIXUP_ENTRIES {
                        return entries;
                    }
                    let Some(raw) = read_word_at(slice_bytes, cur_file_off, 8, layout.endian)
                    else {
                        break;
                    };
                    let Some(slot_va) = layout.address_at(layout.slice.start + cur_file_off) else {
                        break;
                    };
                    let (target, next_bytes) = match pointer_format {
                        // DYLD_CHAINED_PTR_64_OFFSET (6) | DYLD_CHAINED_PTR_64 (2)
                        6 | 2 => {
                            let next = (((raw >> 51) & 0xFFF) as usize) * 4;
                            let bind = (raw >> 63) != 0;
                            if bind {
                                let ordinal = (raw & 0x00FF_FFFF) as usize;
                                let addend = ((raw >> 24) & 0xFF) as i64;
                                let target =
                                    imports.name(ordinal).map(|sym| MachoFixupTarget::Bind {
                                        symbol: sym.to_owned(),
                                        addend,
                                    });
                                (target, next)
                            } else {
                                let target_off = raw & ((1u64 << 36) - 1);
                                let high8 = (raw >> 36) & 0xFF;
                                let va = if pointer_format == 6 {
                                    image_base.wrapping_add(target_off)
                                } else {
                                    target_off
                                } | (high8 << 56);
                                (Some(MachoFixupTarget::Rebase(va)), next)
                            }
                        }
                        // DYLD_CHAINED_PTR_ARM64E (1) | _OFFSET (7) | _USERLAND24 (12)
                        1 | 7 | 12 => {
                            let next = (((raw >> 51) & 0x7FF) as usize) * 8;
                            let auth = (raw >> 63) != 0;
                            let bind = ((raw >> 62) & 1) != 0;
                            if bind {
                                let ordinal = if pointer_format == 12 {
                                    (raw & 0x00FF_FFFF) as usize
                                } else {
                                    (raw & 0xFFFF) as usize
                                };
                                let addend = if !auth && pointer_format != 12 {
                                    let raw19 = ((raw >> 32) & 0x7FFFF) as i64;
                                    if (raw19 & 0x40000) != 0 {
                                        raw19 | !0x7FFFF
                                    } else {
                                        raw19
                                    }
                                } else {
                                    0
                                };
                                let target =
                                    imports.name(ordinal).map(|sym| MachoFixupTarget::Bind {
                                        symbol: sym.to_owned(),
                                        addend,
                                    });
                                (target, next)
                            } else if auth {
                                let target_off = raw & 0xFFFF_FFFF;
                                let va = image_base.wrapping_add(target_off);
                                (Some(MachoFixupTarget::Rebase(va)), next)
                            } else {
                                let target_off = raw & ((1u64 << 43) - 1);
                                let high8 = (raw >> 43) & 0xFF;
                                let va = if pointer_format == 1 {
                                    target_off
                                } else {
                                    image_base.wrapping_add(target_off)
                                } | (high8 << 56);
                                (Some(MachoFixupTarget::Rebase(va)), next)
                            }
                        }
                        _ => break,
                    };
                    if let Some(target) = target {
                        entries.push(MachoFixupEntry { slot_va, target });
                    }
                    if next_bytes == 0 {
                        break;
                    }
                    cur_file_off = match cur_file_off.checked_add(next_bytes) {
                        Some(v) => v,
                        None => break,
                    };
                }
            }
        }
    }
    entries
}

/// Enumerate 64-bit Mach-O GOT slots with resolved chained import names or local rebased targets.
pub fn macho_got_entries(file: &[u8], layout: &Layout) -> Vec<(u64, Option<String>, Option<u64>)> {
    if layout.format != "Mach-O" || layout.bits != 64 {
        return Vec::new();
    }
    let image = Image {
        bytes: file,
        layout,
        width: 8,
        imports: ChainedImports::new(file, layout),
    };
    let mut entries = Vec::new();
    for section in &layout.sections {
        if !matches!(
            section.name.as_str(),
            "__got" | "__auth_got" | "__la_symbol_ptr"
        ) {
            continue;
        }
        let end = section.address.saturating_add(section.file_size as u64);
        let mut addr = section.address;
        while addr.saturating_add(8) <= end && entries.len() < 65_536 {
            if let Some(word) = image.word(addr) {
                let imp = image.import(word).map(str::to_owned);
                let target = if imp.is_none() {
                    image.pointer(addr)
                } else {
                    None
                };
                if imp.is_some() || target.is_some_and(|t| t != word) {
                    entries.push((addr, imp, target));
                }
            }
            addr = addr.saturating_add(8);
        }
    }
    entries
}

impl Image<'_> {
    fn data(&self, address: u64, length: usize) -> Option<&[u8]> {
        let section = self
            .layout
            .sections
            .iter()
            .find(|section| section.contains_file_address(address))?;
        let delta = usize::try_from(address - section.address).ok()?;
        let max = section.file_size.checked_sub(delta)?;
        if length > max {
            return None;
        }
        let offset = self
            .layout
            .slice
            .start
            .checked_add(section.offset)?
            .checked_add(delta)?;
        self.bytes.get(offset..offset.checked_add(length)?)
    }

    fn u32(&self, address: u64) -> Option<u32> {
        read_u32_at(self.data(address, 4)?, 0, self.layout.endian)
    }

    fn word(&self, address: u64) -> Option<u64> {
        read_word_at(
            self.data(address, self.width as usize)?,
            0,
            self.width as usize,
            self.layout.endian,
        )
    }

    fn signed(&self, word: u64) -> i64 {
        if self.width == 8 {
            word as i64
        } else {
            i64::from(word as i32)
        }
    }

    fn pointer(&self, address: u64) -> Option<u64> {
        let raw = self.word(address)?;
        if raw == 0 || self.import(raw).is_some() {
            return None;
        }
        if self.layout.file_offset(raw).is_some() {
            return Some(raw);
        }
        if self.imports.is_some() {
            let target = if self.arm64e() {
                if raw >> 63 == 0 {
                    raw & ((1 << 43) - 1)
                } else {
                    raw & 0xffff_ffff
                }
            } else {
                raw & ((1 << 36) - 1)
            };
            let relative = self.layout.image_base?.checked_add(target);
            return [Some(target), relative]
                .into_iter()
                .flatten()
                .find(|&address| self.layout.file_offset(address).is_some());
        }
        None
    }

    fn arm64e(&self) -> bool {
        self.layout
            .subtype
            .as_deref()
            .is_some_and(|name| name.starts_with("arm64e"))
    }

    fn import(&self, word: u64) -> Option<&str> {
        let imports = self.imports.as_ref()?;
        let ordinal = if self.arm64e() {
            if word & (1 << 62) == 0 {
                return None;
            }
            // Bits 16–23 are zero in the 16-bit variant.
            word & 0x00ff_ffff
        } else {
            if word & (1 << 63) == 0 {
                return None;
            }
            word & 0x00ff_ffff
        };
        imports.name(ordinal as usize)
    }

    fn code(&self, address: u64) -> bool {
        self.layout
            .sections
            .iter()
            .any(|section| section.executable && section.contains_file_address(address))
    }

    fn thumb_elf(&self) -> bool {
        self.layout.format == "ELF"
            && self.width == 4
            && self.layout.architecture == Architecture::Thumb
    }

    fn thumb_method(&self, word: u64) -> Option<u64> {
        let address = word & !1;
        (word & 1 != 0
            && self.code(address)
            && self.layout.architecture_at(address) == Architecture::Thumb)
            .then_some(address)
    }

    fn string(&self, address: u64) -> Option<String> {
        let section = self
            .layout
            .sections
            .iter()
            .find(|section| section.contains_file_address(address))?;
        let length = (section.file_size as u64 - (address - section.address)).min(2048) as usize;
        read_cstr(self.data(address, length)?, 0, length)
    }

    fn table(
        &self,
        address_point: u64,
        offset_to_top: i64,
        limit: u64,
        symbols: &BTreeMap<u64, &str>,
    ) -> Option<CppVtable> {
        let mut slots = Vec::new();
        for index in 0..MAX_VTABLE_WORDS as u64 {
            let offset = index * self.width;
            let Some(address) = address_point
                .checked_add(offset)
                .filter(|&addr| addr < limit)
            else {
                break;
            };
            let Some(word) = self.word(address) else {
                break;
            };
            let target = if self.thumb_elf() {
                self.thumb_method(word)
            } else {
                self.pointer(address).filter(|&target| self.code(target))
            };
            let symbol = target
                .and_then(|target| symbols.get(&target).copied())
                .or_else(|| self.import(word));
            // Some Itanium abstract classes leave the leading destructor slots null.
            let null_prefix = self.thumb_elf()
                && index < 2
                && word == 0
                && slots
                    .iter()
                    .all(|slot: &CppVirtualSlot| slot.target.is_none());
            if target.is_none() && symbol.is_none() && !null_prefix {
                break;
            }
            slots.push(CppVirtualSlot {
                offset,
                target,
                symbol: symbol.map(demangle::display_name),
            });
        }
        if slots
            .iter()
            .all(|slot| slot.target.is_none() && slot.symbol.is_none())
        {
            return None;
        }
        Some(CppVtable {
            address_point,
            file_offset: self.layout.file_offset(address_point)?,
            offset_to_top,
            slots,
        })
    }
}

struct ChainedImports<'a> {
    records: &'a [u8],
    strings: &'a [u8],
    stride: usize,
    endian: Endian,
}

impl<'a> ChainedImports<'a> {
    fn new(bytes: &'a [u8], layout: &Layout) -> Option<Self> {
        let data = bytes
            .get(layout.slice.clone())?
            .get(layout.macho_chained_fixups.clone()?)?;
        let word = |offset| read_u32_at(data, offset, layout.endian);
        if word(0)? != 0 || word(24)? != 0 {
            return None;
        }
        let offset = word(8)? as usize;
        let strings = data.get(word(12)? as usize..)?;
        let count = word(16)? as usize;
        let stride = match word(20)? {
            1 => 4,
            2 => 8,
            3 => 16,
            _ => return None,
        };
        let records = data.get(offset..offset.checked_add(count.checked_mul(stride)?)?)?;
        Some(Self {
            records,
            strings,
            stride,
            endian: layout.endian,
        })
    }

    fn name(&self, ordinal: usize) -> Option<&'a str> {
        let at = ordinal.checked_mul(self.stride)?;
        let start = if self.stride == 16 {
            (read_word_at(self.records, at, 8, self.endian)? >> 32) as usize
        } else {
            (read_u32_at(self.records, at, self.endian)? >> 9) as usize
        };
        let rest = self.strings.get(start..)?;
        let end = rest.iter().take(4096).position(|&byte| byte == 0)?;
        std::str::from_utf8(&rest[..end])
            .ok()
            .filter(|name| !name.is_empty())
    }
}

#[derive(Clone, Copy)]
enum ItaniumKind {
    Class,
    Single,
    Multiple,
}

fn abi_type_info(symbol: &str) -> Option<ItaniumKind> {
    match symbol.trim_start_matches('_') {
        "ZTVN10__cxxabiv117__class_type_infoE" => Some(ItaniumKind::Class),
        "ZTVN10__cxxabiv120__si_class_type_infoE" => Some(ItaniumKind::Single),
        "ZTVN10__cxxabiv121__vmi_class_type_infoE" => Some(ItaniumKind::Multiple),
        _ => None,
    }
}

fn itanium_name(mangled: &str) -> Option<String> {
    demangle::demangle(mangled)?
        .strip_prefix("typeinfo for ")
        .map(str::to_owned)
}

struct ItaniumHeader {
    point: u64,
    offset: i64,
    type_info: u64,
    limit: u64,
}

/// Bootstrap a stripped Thumb ELF from its own linked C++ ABI runtime. A class RTTI
/// object's first word must reference an independently recognized ABI class vtable.
fn thumb_rtti_headers(
    image: &Image<'_>,
    abi_tables: &mut BTreeMap<u64, ItaniumKind>,
) -> Vec<ItaniumHeader> {
    const MAX_SCAN_BYTES: usize = 32 * 1024 * 1024;
    if !image.thumb_elf() {
        return Vec::new();
    }
    let Some(payload) = image.bytes.get(image.layout.slice.clone()) else {
        return Vec::new();
    };
    let mut budget = MAX_SCAN_BYTES;
    let mut headers = Vec::new();
    for section in &image.layout.sections {
        if section.executable || section.writable || budget == 0 {
            continue;
        }
        let bytes = section.bytes(payload);
        let bytes = &bytes[..bytes.len().min(budget)];
        budget -= bytes.len();
        let first = (section.address.wrapping_neg() % 4) as usize;
        for offset in (first..bytes.len().saturating_sub(11)).step_by(4) {
            if headers.len() >= MAX_CLASSES * 4 {
                break;
            }
            let word = |at| read_u32_at(bytes, at, image.layout.endian).map(u64::from);
            let top = image.signed(word(offset).unwrap());
            let type_info = word(offset + 4).unwrap();
            if top > 0 || top % 4 != 0 || type_info == 0 || !type_info.is_multiple_of(4) {
                continue;
            }
            let first_method = (offset + 8..=offset + 16)
                .step_by(4)
                .filter_map(word)
                .find(|&word| word != 0);
            if first_method
                .and_then(|word| image.thumb_method(word))
                .is_none()
                || image.data(type_info, 8).is_none()
            {
                continue;
            }
            headers.push(ItaniumHeader {
                point: section.address + offset as u64 + 8,
                offset: top,
                type_info,
                limit: section.address + bytes.len() as u64,
            });
        }
    }

    let names: BTreeMap<_, _> = headers
        .iter()
        .filter(|header| header.offset == 0)
        .filter_map(|header| {
            let vptr = image.pointer(header.type_info)?;
            let name = image.string(image.pointer(header.type_info + 4)?)?;
            let kind = abi_type_info(&format!("ZTV{}", name.trim_start_matches('*')))?;
            Some((header.point, (kind, vptr)))
        })
        .collect();
    for (&point, &(kind, vptr)) in &names {
        if vptr == point {
            abi_tables.entry(point).or_insert(kind);
        }
    }
    for (&point, &(kind, vptr)) in &names {
        if abi_tables.contains_key(&vptr) {
            abi_tables.insert(point, kind);
        }
    }
    headers.retain(|header| {
        image
            .pointer(header.type_info)
            .is_some_and(|ptr| abi_tables.contains_key(&ptr))
    });
    headers
}

fn itanium_classes(image: &Image<'_>) -> Vec<CppClass> {
    let symbols: BTreeMap<_, _> = image
        .layout
        .symbols
        .iter()
        .filter_map(|symbol| Some((symbol.address?, symbol.name.as_str())))
        .collect();
    let type_symbols: BTreeMap<_, _> = image
        .layout
        .symbols
        .iter()
        .filter_map(|symbol| {
            let name = symbol.name.trim_start_matches('_').strip_prefix("ZTI")?;
            if !name.starts_with(|character: char| {
                character.is_ascii_digit() || matches!(character, 'N' | 'Z')
            }) {
                return None;
            }
            Some((symbol.address?, symbol))
        })
        .collect();
    let mut abi_tables: BTreeMap<_, _> = image
        .layout
        .symbols
        .iter()
        .filter_map(|symbol| {
            Some((
                symbol.address?.checked_add(2 * image.width)?,
                abi_type_info(&symbol.name)?,
            ))
        })
        .collect();
    let inferred = thumb_rtti_headers(image, &mut abi_tables);
    let by_type_name: BTreeMap<_, _> = type_symbols
        .iter()
        .map(|(&addr, symbol)| (symbol.name.trim_start_matches('_'), addr))
        .collect();
    let resolve_type_info = |addr| {
        image.pointer(addr).or_else(|| {
            let word = image.word(addr)?;
            let name = image.import(word)?;
            by_type_name.get(name.trim_start_matches('_')).copied()
        })
    };
    let name_at = |address| {
        if let Some(symbol) = type_symbols.get(&address) {
            return itanium_name(&symbol.name);
        }
        let name = image.string(image.pointer(address.checked_add(image.width)?)?)?;
        itanium_name(&format!("_ZTI{}", name.trim_start_matches('*')))
    };
    let mut classes = BTreeMap::new();
    let addresses: BTreeSet<_> = type_symbols
        .keys()
        .copied()
        .chain(inferred.iter().map(|header| header.type_info))
        .collect();
    for address in addresses.into_iter().take(MAX_CLASSES) {
        let Some(file_offset) = image.layout.file_offset(address) else {
            continue;
        };
        let Some(name) = name_at(address) else {
            continue;
        };
        let kind = image
            .word(address)
            .and_then(|word| image.import(word).and_then(abi_type_info))
            .or_else(|| {
                image
                    .pointer(address)
                    .and_then(|pointer| abi_tables.get(&pointer).copied())
            })
            .or_else(|| match type_symbols.get(&address)?.size {
                size if size == 2 * image.width => Some(ItaniumKind::Class),
                size if image.layout.format == "ELF" && size == 3 * image.width => {
                    Some(ItaniumKind::Single)
                }
                size if image.layout.format == "ELF" && size >= 4 * image.width + 8 => {
                    Some(ItaniumKind::Multiple)
                }
                _ => None,
            });
        let Some(kind) = kind else { continue };
        let bases = (|| -> Option<Vec<CppBase>> {
            let extra = address.checked_add(2 * image.width)?;
            match kind {
                ItaniumKind::Class => Some(Vec::new()),
                ItaniumKind::Single => {
                    let base = resolve_type_info(extra)?;
                    if address == base {
                        return None;
                    }
                    Some(vec![CppBase {
                        name: name_at(base)?,
                        type_info: base,
                        public: true,
                        location: CppBaseLocation::Object { offset: 0 },
                    }])
                }
                ItaniumKind::Multiple => {
                    let count = image.u32(extra.checked_add(4)?)? as usize;
                    if !(1..=MAX_BASES).contains(&count) {
                        return None;
                    }
                    let length = 2 * image.width + 8 + count as u64 * 2 * image.width;
                    if type_symbols
                        .get(&address)
                        .is_some_and(|symbol| symbol.size != 0 && length > symbol.size)
                    {
                        return None;
                    }
                    let mut entries = Vec::new();
                    for i in 0..count as u64 {
                        let field = extra.checked_add(8 + i * 2 * image.width)?;
                        let base = resolve_type_info(field)?;
                        if base == address {
                            return None;
                        }
                        let flags = image.word(field.checked_add(image.width)?)?;
                        let offset = image.signed(flags) >> 8;
                        let location = if flags & 1 != 0 {
                            CppBaseLocation::ItaniumVirtual {
                                vtable_offset: offset,
                            }
                        } else {
                            CppBaseLocation::Object { offset }
                        };
                        entries.push(CppBase {
                            name: name_at(base)?,
                            type_info: base,
                            public: flags & 2 != 0,
                            location,
                        });
                    }
                    Some(entries)
                }
            }
        })();
        let Some(bases) = bases else { continue };
        classes.insert(
            address,
            CppClass {
                name,
                abi: CppAbi::Itanium,
                type_info: address,
                file_offset,
                bases,
                vtables: Vec::new(),
            },
        );
    }
    for symbol in image
        .layout
        .symbols
        .iter()
        .filter(|symbol| symbol.name.trim_start_matches('_').starts_with("ZTV"))
    {
        let Some(address) = symbol.address else {
            continue;
        };
        let size = if symbol.size > 0 {
            symbol.size
        } else {
            let section_end = image
                .layout
                .section(address)
                .map(|section| section.address.saturating_add(section.file_size as u64));
            let next = symbols
                .range((Bound::Excluded(address), Bound::Unbounded))
                .next()
                .map(|(&next, _)| next);
            let Some(end) = section_end.into_iter().chain(next).min() else {
                continue;
            };
            end.saturating_sub(address)
        };
        let limit = address.saturating_add(size.min(MAX_VTABLE_WORDS as u64 * image.width));
        let Some(expected) = demangle::demangle(&symbol.name)
            .and_then(|name| name.strip_prefix("vtable for ").map(str::to_owned))
        else {
            continue;
        };
        for header in (address..limit).step_by(image.width as usize) {
            let Some(type_slot) = header.checked_add(image.width) else {
                break;
            };
            let Some(type_info) = resolve_type_info(type_slot) else {
                continue;
            };
            let Some(class) = classes
                .get_mut(&type_info)
                .filter(|class| class.name == expected)
            else {
                continue;
            };
            let Some(offset) = image
                .word(header)
                .map(|offset| image.signed(offset))
                .filter(|offset| (-0x1000_0000..=0).contains(offset))
            else {
                continue;
            };
            let Some(point) = type_slot.checked_add(image.width) else {
                break;
            };
            if let Some(table) = image.table(point, offset, limit, &symbols) {
                class.vtables.push(table);
            }
        }
    }
    for header in inferred {
        if let Some(class) = classes.get_mut(&header.type_info)
            && !class
                .vtables
                .iter()
                .any(|table| table.address_point == header.point)
            && let Some(table) = image.table(header.point, header.offset, header.limit, &symbols)
        {
            class.vtables.push(table);
        }
    }
    classes.into_values().collect()
}

fn msvc_type_name(image: &Image<'_>, address: u64) -> Option<String> {
    let decorated = image.string(address.checked_add(2 * image.width)?)?;
    let kind = decorated.strip_prefix(".?")?.as_bytes().get(1).copied()?;
    if !matches!(kind, b'U' | b'V' | b'T') {
        return None;
    }
    demangle::msvc_descriptor_name(decorated.strip_prefix('.')?)
}

fn pe_slots(image: &Image<'_>, mut visit: impl FnMut(u64)) {
    let Some((base, range)) = image
        .layout
        .image_base
        .zip(image.layout.pe_base_relocations.clone())
    else {
        return;
    };
    let Some(data) = image
        .bytes
        .get(image.layout.slice.clone())
        .and_then(|bytes| bytes.get(range))
    else {
        return;
    };
    let mut pos = 0;
    let mut remaining = MAX_PE_RELOCATIONS;
    while remaining > 0 {
        let Some((rva, length)) =
            read_u32_at(data, pos, Endian::Little).zip(read_u32_at(data, pos + 4, Endian::Little))
        else {
            break;
        };
        let len = length as usize;
        if len < 8 || !len.is_multiple_of(2) {
            break;
        }
        let Some(block) = data.get(pos..pos.saturating_add(len)) else {
            break;
        };
        pos += len;
        let (entries, _) = block[8..].as_chunks::<2>();
        for &bytes in entries.iter().take(remaining) {
            let word = u16::from_le_bytes(bytes);
            let ty = word >> 12;
            if ((image.width == 8 && ty == 10) || (image.width == 4 && ty == 3))
                && let Some(address) = base.checked_add(u64::from(rva) + u64::from(word & 0xfff))
            {
                visit(address);
            }
        }
        remaining = remaining.saturating_sub(entries.len());
    }
}

fn msvc_classes(image: &Image<'_>) -> Vec<CppClass> {
    let Some(base) = image.layout.image_base else {
        return Vec::new();
    };
    let relative = image.width == 8;
    let reference = |address| {
        let word = u64::from(image.u32(address)?);
        if word == 0 {
            None
        } else if relative {
            base.checked_add(word)
        } else {
            Some(word)
        }
    };
    let mut slots = BTreeSet::new();
    let symbols: BTreeMap<_, _> = image
        .layout
        .symbols
        .iter()
        .filter_map(|symbol| Some((symbol.address?, symbol.name.as_str())))
        .collect();
    for (&address, name) in &symbols {
        if name.starts_with("??_7") {
            slots.extend(address.checked_sub(image.width));
        }
    }
    pe_slots(image, |address| {
        if !image.code(address)
            && let Some(point) = address.checked_add(image.width)
            && image
                .pointer(point)
                .is_some_and(|target| image.code(target))
        {
            slots.insert(address);
        }
    });
    let mut classes = BTreeMap::<u64, CppClass>::new();
    for slot in slots {
        let found = (|| -> Option<(u64, i64, u64)> {
            let point = slot.checked_add(image.width)?;
            let col = image.pointer(slot)?;
            if image.u32(col)? != u32::from(relative) {
                return None;
            }
            if relative && reference(col.checked_add(20)?) != Some(col) {
                return None;
            }
            let type_info = reference(col.checked_add(12)?)?;
            if !classes.contains_key(&type_info) {
                if classes.len() >= MAX_CLASSES {
                    return None;
                }
                let name = msvc_type_name(image, type_info)?;
                let hierarchy = reference(col.checked_add(16)?)?;
                if image.u32(hierarchy)? != 0 {
                    return None;
                }
                let count = image.u32(hierarchy.checked_add(8)?)? as usize;
                if !(1..=MAX_BASES).contains(&count) {
                    return None;
                }
                let array = reference(hierarchy.checked_add(12)?)?;
                let own = reference(array)?;
                if reference(own)? != type_info
                    || image.u32(own.checked_add(4)?)? as usize != count - 1
                {
                    return None;
                }
                let mut bases = Vec::new();
                let mut i = 1;
                while i < count {
                    let item = reference(array.checked_add(i as u64 * 4)?)?;
                    let descriptor = reference(item)?;
                    let nested = image.u32(item.checked_add(4)?)? as usize;
                    if nested >= count - i || descriptor == type_info {
                        return None;
                    }
                    let member = image.u32(item.checked_add(8)?)? as i32;
                    let vbptr = image.u32(item.checked_add(12)?)? as i32;
                    let vdisp = image.u32(item.checked_add(16)?)? as i32;
                    let flags = image.u32(item.checked_add(20)?)?;
                    let location = if vbptr == -1 {
                        CppBaseLocation::Object {
                            offset: i64::from(member),
                        }
                    } else {
                        CppBaseLocation::MsvcVirtual {
                            member_offset: member,
                            vbptr_offset: vbptr,
                            vbtable_offset: vdisp,
                        }
                    };
                    bases.push(CppBase {
                        name: msvc_type_name(image, descriptor)?,
                        type_info: descriptor,
                        public: flags & 5 == 0,
                        location,
                    });
                    i += nested + 1;
                }
                classes.insert(
                    type_info,
                    CppClass {
                        name,
                        abi: CppAbi::Msvc,
                        type_info,
                        file_offset: image.layout.file_offset(type_info)?,
                        bases,
                        vtables: Vec::new(),
                    },
                );
            }
            Some((
                type_info,
                -i64::from(image.u32(col.checked_add(4)?)?),
                point,
            ))
        })();
        if let Some((type_info, offset, point)) = found
            && let Some(table) = image.table(point, offset, u64::MAX, &symbols)
        {
            classes.get_mut(&type_info).unwrap().vtables.push(table);
        }
    }
    classes
        .into_values()
        .filter(|class| !class.vtables.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Section;

    #[test]
    fn stripped_thumb_rtti_requires_an_abi_runtime_anchor_and_normalizes_tagged_slots() {
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        let mut file = vec![0; 0x160];
        layout.slice = 0..file.len();
        for (address, offset, size, executable) in
            [(0x2000, 0, 0x20, true), (0x3000, 0x20, 0x140, false)]
        {
            layout.sections.push(Section {
                group: String::new(),
                name: String::new(),
                address,
                size: size as u64,
                offset,
                file_size: size,
                executable,
                writable: false,
                data: None,
            });
        }
        for (offset, words) in [
            (0x00, &[0x3048_u32, 0x30a0][..]), // Self-referencing ABI runtime type.
            (0x08, &[0x3048, 0x3100][..]),
            (0x10, &[0x3088, 0x3110][..]), // A plausible type name with a non-ABI vptr.
            (0x40, &[0, 0x3000, 0x2001][..]),
            (0x60, &[0, 0x3008, 0, 0, 0x2005][..]), // Two abstract destructor slots.
            (0x80, &[0, 0x3010, 0x2009][..]),
        ] {
            for (index, &word) in words.iter().enumerate() {
                let start = 0x20 + offset + index * 4;
                file[start..start + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        for (offset, name) in [
            (0xa0, &b"N10__cxxabiv117__class_type_infoE\0"[..]),
            (0x100, b"3Foo\0"),
            (0x110, b"3Bar\0"),
        ] {
            let start = 0x20 + offset;
            file[start..start + name.len()].copy_from_slice(name);
        }

        let classes = recover(&file, &layout);
        let class = classes.iter().find(|class| class.name == "Foo").unwrap();
        assert_eq!(class.vtables[0].address_point, 0x3068);
        let slots = &class.vtables[0].slots;
        assert_eq!((slots[2].offset, slots[2].target), (8, Some(0x2004)));
        assert!(slots[..2].iter().all(|slot| slot.target.is_none()));
        assert!(classes.iter().all(|class| class.name != "Bar"));
    }
}
