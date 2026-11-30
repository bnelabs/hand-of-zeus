use crate::{CallingConvention, Field, FunctionSignature, ScalarAbi, TypeKind, TypeLibrary};
use std::collections::{BTreeMap, BTreeSet};
use zeus_formats::debuginfo::{DebugEnumVariant, DebugField, DebugInfo, DebugType};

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
        lib.insert(ty.name.clone(), type_definition(ty));
        imported += 1;
    }
    imported
}

/// Promote complete embedded layouts only when all definitions of a name agree.
pub fn embedded_dwarf_types(info: &DebugInfo) -> TypeLibrary {
    let mut declarations = BTreeMap::new();
    for ty in &info.types {
        let complete = match ty.kind.as_str() {
            "enum" => !ty.variants.is_empty(),
            "struct" | "union" => !ty.fields.is_empty(),
            _ => false,
        };
        let Some(byte_size) = ty.byte_size.filter(|_| complete) else {
            continue;
        };
        let supported = ty.fields.iter().all(|field| {
            field.byte_size.is_some()
                && field.bit_size.is_none()
                && !field.array_lengths.contains(&0)
                && (field.offset.is_some() || ty.kind == "union")
        });
        let definition = supported.then(|| (byte_size, type_definition(ty)));
        declarations
            .entry(ty.name.clone())
            .and_modify(|prior| {
                if *prior != definition {
                    *prior = None;
                }
            })
            .or_insert(definition);
    }
    TypeLibrary {
        definitions: declarations
            .into_iter()
            .filter_map(|(name, definition)| Some((name, definition?.1)))
            .collect(),
        ..TypeLibrary::default()
    }
}

fn type_definition(ty: &DebugType) -> TypeKind {
    match ty.kind.as_str() {
        "enum" => TypeKind::Enum {
            bits: ty
                .byte_size
                .unwrap_or(4)
                .saturating_mul(8)
                .min(u64::from(u16::MAX)) as u16,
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
    }
}

/// Bind embedded definitions by address. Keep unsupported signatures and
/// conflicting definitions out of the scalar ABI rather than guessing slots.
pub fn dwarf_prototypes(
    info: &DebugInfo,
    library: &TypeLibrary,
    convention: CallingConvention,
) -> BTreeMap<u64, FunctionSignature> {
    let mut known = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    for function in &info.functions {
        let Some(prototype) = &function.prototype else {
            continue;
        };
        let signature = FunctionSignature {
            convention,
            return_type: Box::new(map_debug_type(&prototype.result.0, prototype.result.1)),
            params: prototype
                .parameters
                .iter()
                .map(|param| {
                    (
                        param.name.clone(),
                        map_debug_type(&param.type_name, param.byte_size),
                    )
                })
                .collect(),
            variadic: prototype.variadic,
        };
        if ScalarAbi::classify(&signature, library, convention).is_none() {
            continue;
        }
        if known
            .get(&function.low_pc)
            .is_some_and(|prior| prior != &signature)
        {
            conflicts.insert(function.low_pc);
        }
        known.insert(function.low_pc, signature);
    }
    known.retain(|address, _| !conflicts.contains(address));
    known
}

fn convert_fields(raw: &[DebugField]) -> Vec<Field> {
    raw.iter()
        .map(|f| Field {
            name: f.name.clone(),
            ty: f.array_lengths.iter().rev().fold(
                map_debug_type(&f.type_name, f.byte_size),
                |elem, &len| TypeKind::Array {
                    elem: Box::new(elem),
                    len: usize::try_from(len).unwrap_or(0),
                },
            ),
            offset: f.offset,
            bit_width: None,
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
        "int" | "int32_t" | "i32" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "unsigned int" | "unsigned" | "uint32_t" | "u32" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "long" | "long int" | "unsigned long" | "unsigned long int" | "long unsigned int" => {
            TypeKind::Int {
                bits: (byte_size.unwrap_or(4).clamp(1, 8) * 8) as u16,
                signed: !trimmed.contains("unsigned"),
            }
        }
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
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                        DebugField {
                            name: "payload".into(),
                            type_name: "uint8_t *".into(),
                            offset: Some(8),
                            byte_size: Some(8),
                            array_lengths: Vec::new(),
                            bit_size: None,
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
