use crate::{Field, TypeKind, TypeLibrary};
use zeus_formats::debuginfo::{DebugEnumVariant, DebugField, DebugInfo};

/// Import DWARF or PDB discovered types, struct/union fields, and enum variants into a `TypeLibrary`.
pub fn import_debug_info(info: &DebugInfo, lib: &mut TypeLibrary) -> usize {
    let mut imported = 0;
    for ty in &info.types {
        let should_upgrade = matches!(
            lib.definitions.get(&ty.name),
            Some(TypeKind::Struct { fields, .. } | TypeKind::Union { fields }) if fields.is_empty() && !ty.fields.is_empty()
        ) || matches!(
            lib.definitions.get(&ty.name),
            Some(TypeKind::Enum { variants, .. }) if variants.is_empty() && !ty.variants.is_empty()
        );
        if lib.definitions.contains_key(&ty.name) && !should_upgrade {
            continue;
        }
        let kind = match ty.kind.as_str() {
            "enum" => TypeKind::Enum {
                bits: (ty.byte_size.unwrap_or(4) * 8) as u16,
                signed: true,
                variants: convert_enum_variants(&ty.variants),
            },
            "union" => TypeKind::Union {
                fields: convert_fields(&ty.fields),
            },
            _ => TypeKind::Struct {
                fields: convert_fields(&ty.fields),
                packed: false,
            },
        };
        lib.insert(ty.name.clone(), kind);
        imported += 1;
    }
    imported
}

fn convert_fields(raw: &[DebugField]) -> Vec<Field> {
    raw.iter()
        .map(|f| Field {
            name: f.name.clone(),
            ty: map_debug_type(&f.type_name, f.byte_size),
            offset: f.offset,
        })
        .collect()
}

fn convert_enum_variants(raw: &[DebugEnumVariant]) -> Vec<(String, i128)> {
    raw.iter()
        .map(|v| (v.name.clone(), i128::from(v.value)))
        .collect()
}

fn map_debug_type(name: &str, byte_size: Option<u64>) -> TypeKind {
    let trimmed = name.trim();
    if let Some(inner) = trimmed.strip_suffix('*') {
        return TypeKind::Pointer(Box::new(map_debug_type(inner.trim(), None)));
    }
    match trimmed {
        "void" => TypeKind::Void,
        "bool" | "_Bool" => TypeKind::Bool,
        "char" | "signed char" | "int8_t" | "i8" => TypeKind::Int {
            bits: 8,
            signed: true,
        },
        "unsigned char" | "uint8_t" | "u8" => TypeKind::Int {
            bits: 8,
            signed: false,
        },
        "short" | "int16_t" | "i16" => TypeKind::Int {
            bits: 16,
            signed: true,
        },
        "unsigned short" | "uint16_t" | "u16" => TypeKind::Int {
            bits: 16,
            signed: false,
        },
        "int" | "int32_t" | "i32" | "long" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "unsigned int" | "unsigned" | "uint32_t" | "u32" | "unsigned long" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "long long" | "int64_t" | "i64" | "ssize_t" | "isize" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        "unsigned long long" | "uint64_t" | "u64" | "size_t" | "usize" | "uintptr_t" => {
            TypeKind::Int {
                bits: 64,
                signed: false,
            }
        }
        "float" | "f32" => TypeKind::Float { bits: 32 },
        "double" | "f64" => TypeKind::Float { bits: 64 },
        other if !other.is_empty() => TypeKind::Named(other.to_owned()),
        _ => {
            let bits = (byte_size.unwrap_or(8).clamp(1, 8) * 8) as u16;
            TypeKind::Int {
                bits,
                signed: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_layout;
    use zeus_formats::debuginfo::DebugType;

    #[test]
    fn imports_struct_fields_and_enum_variants_into_type_library() {
        let info = DebugInfo {
            format: "DWARF".into(),
            functions: Vec::new(),
            source_files: Vec::new(),
            types: vec![
                DebugType {
                    name: "Packet".into(),
                    kind: "struct".into(),
                    byte_size: Some(16),
                    fields: vec![
                        DebugField {
                            name: "magic".into(),
                            type_name: "uint32_t".into(),
                            offset: Some(0),
                            byte_size: Some(4),
                        },
                        DebugField {
                            name: "payload".into(),
                            type_name: "uint8_t *".into(),
                            offset: Some(8),
                            byte_size: Some(8),
                        },
                    ],
                    variants: Vec::new(),
                },
                DebugType {
                    name: "Status".into(),
                    kind: "enum".into(),
                    byte_size: Some(4),
                    fields: Vec::new(),
                    variants: vec![
                        DebugEnumVariant {
                            name: "OK".into(),
                            value: 0,
                        },
                        DebugEnumVariant {
                            name: "ERR".into(),
                            value: -1,
                        },
                    ],
                },
            ],
        };
        let mut lib = TypeLibrary::default();
        assert_eq!(import_debug_info(&info, &mut lib), 2);
        let ty = lib.get("Packet").unwrap();
        let layout = compute_layout(ty, &lib, 8).unwrap();
        assert_eq!(layout.size, 16);
        assert_eq!(layout.fields[1].offset, 8);
        assert!(matches!(
            lib.get("Status"),
            Some(TypeKind::Enum { variants, .. }) if variants.len() == 2
        ));
    }
}
