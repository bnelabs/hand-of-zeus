//! Pure-Rust runtime metadata extraction for Objective-C, Go (`gopclntab`),
//! Swift (`swift5_types`), and C++ vtables/RTTI.

use crate::demangle;
use serde::{Deserialize, Serialize};
use zeus_core::arch::{Architecture, Endian, Layout};

mod cpp;
pub(crate) use cpp::macho_got_import;
pub use cpp::{
    CppAbi, CppBase, CppBaseLocation, CppClass, CppVirtualSlot, CppVtable, macho_got_entries,
};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcClassInfo {
    pub name: String,
    pub address: u64,
    pub superclass: Option<String>,
    pub methods: Vec<(String, Option<u64>)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeMetadata {
    pub objc_classes: Vec<ObjcClassInfo>,
    pub go_functions: Vec<(u64, String)>,
    pub swift_types: Vec<String>,
    pub cpp_vtables: Vec<(u64, String)>,
    #[serde(default)]
    pub cpp_classes: Vec<CppClass>,
}

impl RuntimeMetadata {
    pub fn is_empty(&self) -> bool {
        self.objc_classes.is_empty()
            && self.go_functions.is_empty()
            && self.swift_types.is_empty()
            && self.cpp_vtables.is_empty()
            && self.cpp_classes.is_empty()
    }
}

/// Extract ObjC, Go, Swift, and C++ runtime metadata strictly from bounded slice bytes.
pub fn extract_runtime_metadata(bytes: &[u8], layout: &Layout) -> RuntimeMetadata {
    let mut meta = RuntimeMetadata::default();
    extract_objc(bytes, layout, &mut meta.objc_classes);
    extract_go_pclntab(bytes, layout, &mut meta.go_functions);
    extract_swift_types(bytes, layout, &mut meta.swift_types);
    extract_cpp_vtables(layout, &mut meta.cpp_vtables);
    meta.cpp_classes = cpp::recover(bytes, layout);
    meta
}

fn read_u32_at(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn read_i32_at(bytes: &[u8], off: usize, endian: Endian) -> Option<i32> {
    read_u32_at(bytes, off, endian).map(|v| v as i32)
}

fn read_word_at(bytes: &[u8], off: usize, ptr_size: usize, endian: Endian) -> Option<u64> {
    match ptr_size {
        8 => {
            let raw: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
            Some(match endian {
                Endian::Little => u64::from_le_bytes(raw),
                Endian::Big => u64::from_be_bytes(raw),
            })
        }
        4 => read_u32_at(bytes, off, endian).map(u64::from),
        _ => None,
    }
}

fn read_cstr(bytes: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = bytes.get(off..)?;
    let len = slice.iter().take(max_len).position(|&b| b == 0)?;
    if len == 0 {
        return None;
    }
    let text = std::str::from_utf8(&slice[..len]).ok()?;
    text.chars()
        .all(|c| !c.is_control())
        .then(|| text.to_owned())
}

fn normalize_ptr(raw: u64, layout: &Layout) -> Option<u64> {
    if raw == 0 {
        return None;
    }
    if layout.file_offset(raw).is_some() {
        return Some(raw);
    }
    let image_base = layout.image_base.or_else(|| {
        layout
            .sections
            .iter()
            .find(|s| s.group == "__TEXT" || s.name == ".text")
            .map(|s| s.address)
    });
    if layout.architecture == Architecture::Arm64 {
        let auth = (raw >> 63) & 1 != 0;
        let bind = (raw >> 62) & 1 != 0;
        if bind && layout.image_base.is_some() {
            return None;
        }
        let target = if auth {
            raw & 0xFFFF_FFFF
        } else {
            raw & 0x0000_07FF_FFFF_FFFF
        };
        if let Some(base) = image_base
            && let Some(candidate) = base.checked_add(target)
            && layout.file_offset(candidate).is_some()
        {
            return Some(candidate);
        }
        if target != 0 && layout.file_offset(target).is_some() {
            return Some(target);
        }
    } else {
        if (raw >> 63) != 0 && layout.image_base.is_some() {
            return None;
        }
        if let Some(base) = image_base {
            let low36 = raw & 0x0000_000F_FFFF_FFFF;
            if let Some(candidate) = base.checked_add(low36)
                && layout.file_offset(candidate).is_some()
            {
                return Some(candidate);
            }
        }
    }
    let low48 = raw & 0x0000_FFFF_FFFF_FFFF;
    if low48 != 0 && layout.file_offset(low48).is_some() {
        return Some(low48);
    }
    None
}

fn read_cstr_va(bytes: &[u8], layout: &Layout, va: u64, max_len: usize) -> Option<String> {
    let off = layout.file_offset(va)?;
    read_cstr(bytes, off, max_len)
}

fn extract_objc(bytes: &[u8], layout: &Layout, out: &mut Vec<ObjcClassInfo>) {
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    let Some(classlist) = layout
        .sections
        .iter()
        .find(|s| s.name == "__objc_classlist")
        .cloned()
    else {
        return;
    };
    let Some(sec_off) = layout.file_offset(classlist.address) else {
        return;
    };
    let max_entries = (classlist.file_size / ptr_size).min(4_096);
    let mut visited_classes = 0_usize;

    for i in 0..max_entries {
        if visited_classes >= 2_048 {
            break;
        }
        let Some(raw_cls) = read_word_at(bytes, sec_off + i * ptr_size, ptr_size, layout.endian)
        else {
            break;
        };
        let Some(cls_va) = normalize_ptr(raw_cls, layout) else {
            continue;
        };
        let Some(cls_off) = layout.file_offset(cls_va) else {
            continue;
        };
        // `objc_class` layout: isa(0), superclass(1*ptr), cache(2*ptr), data_ptr(4*ptr)
        let ro_word_off = cls_off + 4 * ptr_size;
        let Some(raw_ro) = read_word_at(bytes, ro_word_off, ptr_size, layout.endian) else {
            continue;
        };
        let ro_untagged = raw_ro & !0x7;
        let Some(ro_va) = normalize_ptr(ro_untagged, layout) else {
            continue;
        };
        let Some(ro_off) = layout.file_offset(ro_va) else {
            continue;
        };
        // class_ro_t offsets on 64-bit: name at +24, baseMethods at +32; on 32-bit: name at +16, baseMethods at +20
        let (name_field_off, methods_field_off) = if ptr_size == 8 { (24, 32) } else { (16, 20) };
        let Some(name_raw) = read_word_at(bytes, ro_off + name_field_off, ptr_size, layout.endian)
        else {
            continue;
        };
        let Some(name_va) = normalize_ptr(name_raw, layout) else {
            continue;
        };
        let Some(cls_name) = read_cstr_va(bytes, layout, name_va, 256) else {
            continue;
        };

        let superclass = read_word_at(bytes, cls_off + ptr_size, ptr_size, layout.endian)
            .and_then(|sup_raw| normalize_ptr(sup_raw, layout))
            .and_then(|sup_va| {
                let sup_off = layout.file_offset(sup_va)?;
                let ro =
                    read_word_at(bytes, sup_off + 4 * ptr_size, ptr_size, layout.endian)? & !0x7;
                let ro_va = normalize_ptr(ro, layout)?;
                let ro_off = layout.file_offset(ro_va)?;
                let n_raw = read_word_at(bytes, ro_off + name_field_off, ptr_size, layout.endian)?;
                let n_va = normalize_ptr(n_raw, layout)?;
                read_cstr_va(bytes, layout, n_va, 256)
            });

        let mut methods = Vec::new();
        if let Some(ml_raw) =
            read_word_at(bytes, ro_off + methods_field_off, ptr_size, layout.endian)
            && let Some(ml_va) = normalize_ptr(ml_raw, layout)
            && let Some(ml_off) = layout.file_offset(ml_va)
            && let (Some(flags), Some(count)) = (
                read_u32_at(bytes, ml_off, layout.endian),
                read_u32_at(bytes, ml_off + 4, layout.endian),
            )
        {
            let is_relative = (flags & 0x8000_0000) != 0;
            let direct_sel = (flags & 0x4000_0000) != 0;
            let entsize = (flags & 0x0000_FFFF) as usize;
            let default_size = if is_relative { 12 } else { 3 * ptr_size };
            let stride = entsize.max(default_size);
            let method_count = (count as usize).min(2_048);
            for m in 0..method_count {
                let entry_file_off = ml_off + 8 + m * stride;
                let entry_va = ml_va.saturating_add(8 + (m * stride) as u64);
                if is_relative {
                    let Some(name_rel) = read_i32_at(bytes, entry_file_off, layout.endian) else {
                        break;
                    };
                    let Some(imp_rel) = read_i32_at(bytes, entry_file_off + 8, layout.endian)
                    else {
                        break;
                    };
                    let sel_target_va = entry_va.wrapping_add_signed(i64::from(name_rel));
                    let mname = if direct_sel {
                        read_cstr_va(bytes, layout, sel_target_va, 256)
                    } else {
                        layout
                            .file_offset(sel_target_va)
                            .and_then(|off| read_word_at(bytes, off, ptr_size, layout.endian))
                            .and_then(|p| normalize_ptr(p, layout))
                            .and_then(|va| read_cstr_va(bytes, layout, va, 256))
                            .or_else(|| read_cstr_va(bytes, layout, sel_target_va, 256))
                    };
                    let imp_va = entry_va
                        .saturating_add(8)
                        .wrapping_add_signed(i64::from(imp_rel));
                    let imp = layout
                        .section(imp_va)
                        .is_some_and(|s| s.executable)
                        .then_some(imp_va);
                    if let Some(mname) = mname {
                        methods.push((mname, imp));
                    }
                } else if let Some(name_raw) =
                    read_word_at(bytes, entry_file_off, ptr_size, layout.endian)
                {
                    let mname = normalize_ptr(name_raw, layout)
                        .and_then(|va| read_cstr_va(bytes, layout, va, 256));
                    let imp = read_word_at(
                        bytes,
                        entry_file_off + 2 * ptr_size,
                        ptr_size,
                        layout.endian,
                    )
                    .and_then(|raw| normalize_ptr(raw, layout))
                    .filter(|&va| layout.section(va).is_some_and(|s| s.executable));
                    if let Some(mname) = mname {
                        methods.push((mname, imp));
                    }
                }
            }
        }

        out.push(ObjcClassInfo {
            name: cls_name,
            address: cls_va,
            superclass,
            methods,
        });
        visited_classes += 1;
    }
}

fn extract_go_pclntab(bytes: &[u8], layout: &Layout, out: &mut Vec<(u64, String)>) {
    let Some(section) = layout
        .sections
        .iter()
        .find(|s| s.name == ".gopclntab" || s.name == "__gopclntab")
        .cloned()
    else {
        return;
    };
    let Some(base_off) = layout.file_offset(section.address) else {
        return;
    };
    let Some(tab) = bytes.get(base_off..base_off.saturating_add(section.file_size)) else {
        return;
    };
    let endian = layout.endian;
    let Some(magic) = read_u32_at(tab, 0, endian) else {
        return;
    };
    let Some(&ptr_size) = tab.get(7) else {
        return;
    };
    let ptr_size = usize::from(ptr_size);
    if !matches!(ptr_size, 4 | 8) {
        return;
    }

    match magic {
        // Go 1.18+ (`0xFFFFFFF0`) and Go 1.20+ (`0xFFFFFFF1`)
        0xFFFF_FFF0 | 0xFFFF_FFF1 => {
            let Some(nfunc) = read_word_at(tab, 8, ptr_size, endian) else {
                return;
            };
            let Some(text_start) = read_word_at(tab, 8 + 2 * ptr_size, ptr_size, endian) else {
                return;
            };
            let Some(funcname_off) = read_word_at(tab, 8 + 3 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(pcln_off) = read_word_at(tab, 8 + 7 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(funcnames) = tab.get(funcname_off..) else {
                return;
            };
            let Some(ftab) = tab.get(pcln_off..) else {
                return;
            };
            let count = (nfunc as usize).min(16_384);
            for i in 0..count {
                let Some(entry_off) = read_u32_at(ftab, i * 8, endian) else {
                    break;
                };
                let Some(func_info_off) =
                    read_u32_at(ftab, i * 8 + 4, endian).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(name_off) = read_i32_at(ftab, func_info_off + 4, endian)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    continue;
                };
                if let Some(fname) = read_cstr(funcnames, name_off, 512) {
                    let va = text_start.saturating_add(u64::from(entry_off));
                    out.push((va, fname));
                }
            }
        }
        // Go 1.16 (`0xFFFFFFFA`)
        0xFFFF_FFFA => {
            let Some(nfunc) = read_word_at(tab, 8, ptr_size, endian) else {
                return;
            };
            let Some(funcname_off) = read_word_at(tab, 8 + 2 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(pcln_off) = read_word_at(tab, 8 + 6 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(funcnames) = tab.get(funcname_off..) else {
                return;
            };
            let Some(ftab) = tab.get(pcln_off..) else {
                return;
            };
            let stride = ptr_size * 2;
            let count = (nfunc as usize).min(16_384);
            for i in 0..count {
                let Some(va) = read_word_at(ftab, i * stride, ptr_size, endian) else {
                    break;
                };
                let Some(func_info_off) =
                    read_word_at(ftab, i * stride + ptr_size, ptr_size, endian)
                        .and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(name_off) = read_i32_at(ftab, func_info_off + ptr_size, endian)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    continue;
                };
                if let Some(fname) = read_cstr(funcnames, name_off, 512) {
                    out.push((va, fname));
                }
            }
        }
        _ => {}
    }
}

fn extract_swift_types(bytes: &[u8], layout: &Layout, out: &mut Vec<String>) {
    let Some(section) = layout
        .sections
        .iter()
        .find(|s| {
            s.name == "__swift5_types" || s.name == ".swift5_types" || s.name == "swift5_types"
        })
        .cloned()
    else {
        return;
    };
    let Some(sec_off) = layout.file_offset(section.address) else {
        return;
    };
    let count = (section.file_size / 4).min(8_192);
    for i in 0..count {
        let entry_va = section.address.saturating_add((i * 4) as u64);
        let Some(rel) = read_i32_at(bytes, sec_off + i * 4, layout.endian) else {
            break;
        };
        let desc_va = entry_va.wrapping_add_signed(i64::from(rel));
        let Some(desc_off) = layout.file_offset(desc_va) else {
            continue;
        };
        // Swift TypeContextDescriptor: flags(4), parent(4), name_rel(4)
        let Some(name_rel) = read_i32_at(bytes, desc_off + 8, layout.endian) else {
            continue;
        };
        let name_va = desc_va
            .saturating_add(8)
            .wrapping_add_signed(i64::from(name_rel));
        if let Some(name) = read_cstr_va(bytes, layout, name_va, 256)
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
}

fn extract_cpp_vtables(layout: &Layout, out: &mut Vec<(u64, String)>) {
    for sym in &layout.symbols {
        let Some(addr) = sym.address else {
            continue;
        };
        if sym.name.starts_with("_ZTV")
            || sym.name.starts_with("__ZTV")
            || sym.name.starts_with("_ZTI")
            || sym.name.starts_with("__ZTI")
            || sym.name.starts_with("??_7")
        {
            let pretty = demangle::demangle(&sym.name).unwrap_or_else(|| sym.name.clone());
            out.push((addr, pretty));
            if out.len() >= 4_096 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Section, Symbol, SymbolKind};

    #[test]
    fn extracts_go_swift_and_cpp_metadata() {
        // Build a synthetic image containing a minimal Go 1.20+ pclntab, Swift types record, and C++ vtable symbol.
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..blob.len();

        // Section 0: .gopclntab at VA 0x10000, file offset 0x0, size 0x100
        blob[0..4].copy_from_slice(&0xFFFF_FFF1_u32.to_le_bytes());
        blob[6] = 1; // minLC
        blob[7] = 8; // ptrSize
        blob[8..16].copy_from_slice(&1_u64.to_le_bytes()); // nfunc
        blob[24..32].copy_from_slice(&0x401000_u64.to_le_bytes()); // textStart
        blob[32..40].copy_from_slice(&0x60_u64.to_le_bytes()); // funcnameOffset
        blob[64..72].copy_from_slice(&0x80_u64.to_le_bytes()); // pclnOffset
        blob[0x60..0x69].copy_from_slice(b"main.main");
        // functab entry 0 at 0x80: entryOff=0x20, funcOff=0x20 (relative to pclnOffset)
        blob[0x80..0x84].copy_from_slice(&0x20_u32.to_le_bytes());
        blob[0x84..0x88].copy_from_slice(&0x20_u32.to_le_bytes());
        // _func at 0x80 + 0x20 = 0xA0: nameOff = 0 at +4
        blob[0xA4..0xA8].copy_from_slice(&0_i32.to_le_bytes());

        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".gopclntab".into(),
            address: 0x10000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });

        // Section 1: .swift5_types at VA 0x20000, file offset 0x100
        // Entry at 0x20000 points +0x10 -> descriptor at 0x20010 (file 0x110).
        blob[0x100..0x104].copy_from_slice(&0x10_i32.to_le_bytes());
        // Descriptor name_rel at +8 (VA 0x20018) -> +0x18 -> name at 0x20030 (file 0x130)
        blob[0x118..0x11c].copy_from_slice(&0x18_i32.to_le_bytes());
        blob[0x130..0x13C].copy_from_slice(b"PacketParser");

        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".swift5_types".into(),
            address: 0x20000,
            size: 0x100,
            offset: 0x100,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });

        layout.symbols.push(Symbol {
            name: "_ZTV4Node".into(),
            address: Some(0x30000),
            size: 32,
            kind: SymbolKind::Data,
        });

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.go_functions, vec![(0x401020, "main.main".into())]);
        assert_eq!(meta.swift_types, vec!["PacketParser".to_owned()]);
        assert_eq!(meta.cpp_vtables.len(), 1);
        assert_eq!(meta.cpp_vtables[0].0, 0x30000);
    }

    #[test]
    fn extracts_arm64e_chained_objc_classes() {
        let mut blob = vec![0u8; 0x600];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.image_base = Some(0x1_0000_0000);

        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_2000,
                size: 0x100,
                offset: 0x0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__objc_methname".into(),
                address: 0x1_0000_3000,
                size: 0x100,
                offset: 0x100,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__objc_classname".into(),
                address: 0x1_0000_3100,
                size: 0x100,
                offset: 0x200,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__objc_classlist".into(),
                address: 0x1_0000_4000,
                size: 8,
                offset: 0x300,
                file_size: 8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA".into(),
                name: "__objc_data".into(),
                address: 0x1_0000_5000,
                size: 0x200,
                offset: 0x400,
                file_size: 0x200,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        blob[0x100..0x10b].copy_from_slice(b"calculate:\0");
        blob[0x200..0x20b].copy_from_slice(b"CalcEngine\0");
        // __objc_classlist[0] -> unauth rebase offset 0x5000 -> VA 0x1_0000_5000
        blob[0x300..0x308].copy_from_slice(&0x0008_0000_0000_5000_u64.to_le_bytes());
        // objc_class at 0x400: superclass = auth bind (must decode as None), data = auth rebase 0x5080 | 0x2
        blob[0x408..0x410].copy_from_slice(&0xC00D_B5AB_0000_0819_u64.to_le_bytes());
        blob[0x420..0x428].copy_from_slice(&0x8025_61F8_0000_5082_u64.to_le_bytes());
        // class_ro_t at 0x480: name -> 0x3100, baseMethods -> 0x5100
        blob[0x480 + 24..0x480 + 32].copy_from_slice(&0x0008_0000_0000_3100_u64.to_le_bytes());
        blob[0x480 + 32..0x480 + 40].copy_from_slice(&0x0008_0000_0000_5100_u64.to_le_bytes());
        // relative direct-selector method list at 0x500 (VA 0x1_0000_5100)
        blob[0x500..0x504].copy_from_slice(&0xC000_000C_u32.to_le_bytes());
        blob[0x504..0x508].copy_from_slice(&1_u32.to_le_bytes());
        let name_rel: i32 = -0x2108;
        let imp_rel: i32 = -0x30D0;
        blob[0x508..0x50c].copy_from_slice(&name_rel.to_le_bytes());
        blob[0x510..0x514].copy_from_slice(&imp_rel.to_le_bytes());

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.objc_classes.len(), 1);
        assert_eq!(meta.objc_classes[0].name, "CalcEngine");
        assert_eq!(meta.objc_classes[0].superclass, None);
        assert_eq!(
            meta.objc_classes[0].methods,
            vec![("calculate:".into(), Some(0x1_0000_2040))]
        );
    }
}
