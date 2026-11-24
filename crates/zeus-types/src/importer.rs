use crate::{TypeKind, TypeLibrary};
use zeus_formats::debuginfo::DebugInfo;

/// Import DWARF or PDB discovered type stubs into a `TypeLibrary`.
pub fn import_debug_info(info: &DebugInfo, lib: &mut TypeLibrary) -> usize {
    let mut imported = 0;
    for ty in &info.types {
        if lib.definitions.contains_key(&ty.name) {
            continue;
        }
        let kind = match ty.kind.as_str() {
            "enum" => TypeKind::Enum {
                bits: (ty.byte_size.unwrap_or(4) * 8) as u16,
                signed: true,
                variants: Vec::new(),
            },
            "union" => TypeKind::Union { fields: Vec::new() },
            _ => TypeKind::Struct {
                fields: Vec::new(),
                packed: false,
            },
        };
        lib.insert(ty.name.clone(), kind);
        imported += 1;
    }
    imported
}
