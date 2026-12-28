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

/// Promote complete embedded layouts only when definitions of a name agree.
/// Self-referential typedefs (`typedef struct Foo { ... } Foo;`) never erase `struct Foo`.
pub fn embedded_dwarf_types(info: &DebugInfo) -> TypeLibrary {
    let mut primary_defs: BTreeMap<String, Option<(u64, TypeKind)>> = BTreeMap::new();
    let mut typedef_defs: BTreeMap<String, Option<(u64, TypeKind)>> = BTreeMap::new();

    for ty in &info.types {
        if ty.name.is_empty() {
            continue;
        }
        match ty.kind.as_str() {
            "typedef" => {
                let Some(target) = ty.underlying_type.as_deref() else {
                    continue;
                };
                if target.trim() == ty.name.trim() {
                    continue;
                }
                let byte_size = ty.byte_size.unwrap_or(0);
                let definition = Some((byte_size, type_definition(ty)));
                typedef_defs
                    .entry(ty.name.clone())
                    .and_modify(|prior| {
                        if *prior != definition {
                            *prior = None;
                        }
                    })
                    .or_insert(definition);
            }
            "enum" | "struct" | "union" => {
                let complete = if ty.kind == "enum" {
                    !ty.variants.is_empty()
                } else {
                    !ty.fields.is_empty()
                };
                let Some(byte_size) = ty.byte_size.filter(|_| complete) else {
                    continue;
                };
                let supported = ty
                    .fields
                    .iter()
                    .all(|field| field.offset.is_some() || ty.kind == "union");
                let definition = supported.then(|| (byte_size, type_definition(ty)));
                primary_defs
                    .entry(ty.name.clone())
                    .and_modify(|prior| {
                        let compatible = match (prior.as_ref(), definition.as_ref()) {
                            (Some((sz_a, ty_a)), Some((sz_b, ty_b))) if sz_a == sz_b => {
                                if ty_a == ty_b {
                                    true
                                } else {
                                    match (ty_a, ty_b) {
                                        (
                                            TypeKind::Struct { fields: fa, .. },
                                            TypeKind::Struct { fields: fb, .. },
                                        )
                                        | (
                                            TypeKind::Union { fields: fa },
                                            TypeKind::Union { fields: fb },
                                        ) => {
                                            fa.len() == fb.len()
                                                && fa.iter().zip(fb.iter()).all(|(a, b)| {
                                                    a.offset == b.offset && a.name == b.name
                                                })
                                        }
                                        _ => false,
                                    }
                                }
                            }
                            _ => false,
                        };
                        if !compatible {
                            *prior = None;
                        }
                    })
                    .or_insert(definition);
            }
            _ => continue,
        }
    }

    let mut definitions = BTreeMap::new();
    for (name, def) in primary_defs {
        if let Some((_, ty)) = def {
            definitions.insert(name, ty);
        }
    }
    for (name, def) in typedef_defs {
        if !definitions.contains_key(&name)
            && let Some((_, ty)) = def
        {
            definitions.insert(name, ty);
        }
    }

    let mut library = TypeLibrary {
        definitions,
        ..TypeLibrary::default()
    };

    for global in &info.globals {
        if global.address == 0 {
            continue;
        }
        let ty = map_debug_type(&global.type_name, global.byte_size);
        let is_agg = matches!(
            library.resolve_alias(&ty),
            Some(TypeKind::Struct { .. } | TypeKind::Union { .. } | TypeKind::Array { .. })
        );
        if is_agg {
            library
                .data_object_types
                .entry(global.address)
                .or_insert(ty);
        }
    }

    library
}

fn type_definition(ty: &DebugType) -> TypeKind {
    match ty.kind.as_str() {
        "typedef" => ty
            .underlying_type
            .as_deref()
            .map(|target| map_debug_type(target, ty.byte_size))
            .unwrap_or_else(|| TypeKind::Struct {
                fields: Vec::new(),
                packed: false,
                pack: None,
                align: None,
            }),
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
            pack: None,
            align: None,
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
            noreturn: false,
            format_arg_index: None,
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
            bit_width: f.bit_size.and_then(|b| u16::try_from(b).ok()),
            align: None,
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
        "short" | "short int" | "signed short" | "signed short int" | "int16_t" | "i16" => {
            TypeKind::Int {
                bits: 16,
                signed: true,
            }
        }
        "unsigned short" | "unsigned short int" | "short unsigned int" | "uint16_t" | "u16" => {
            TypeKind::Int {
                bits: 16,
                signed: false,
            }
        }
        "int" | "signed int" | "signed" | "int32_t" | "i32" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "unsigned int" | "unsigned" | "uint32_t" | "u32" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "long" | "long int" | "signed long" | "signed long int" | "unsigned long"
        | "unsigned long int" | "long unsigned int" => TypeKind::Int {
            bits: (byte_size.unwrap_or(4).clamp(1, 8) * 8) as u16,
            signed: !trimmed.contains("unsigned"),
        },
        "long long"
        | "long long int"
        | "signed long long"
        | "signed long long int"
        | "int64_t"
        | "i64"
        | "ssize_t"
        | "isize" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        "unsigned long long"
        | "unsigned long long int"
        | "long long unsigned int"
        | "uint64_t"
        | "u64"
        | "size_t"
        | "usize"
        | "uintptr_t" => TypeKind::Int {
            bits: 64,
            signed: false,
        },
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
            line_rows: Vec::new(),
            globals: Vec::new(),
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
                    underlying_type: None,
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
                    underlying_type: None,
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

    #[test]
    fn embedded_dwarf_types_preserves_self_typedef_bitfields_and_globals() {
        let info = DebugInfo {
            format: "DWARF".into(),
            functions: Vec::new(),
            source_files: Vec::new(),
            line_rows: Vec::new(),
            globals: vec![zeus_formats::debuginfo::DebugGlobal {
                name: "config".into(),
                address: 0x2000_0380,
                type_name: "LocalConfig".into(),
                byte_size: Some(8),
            }],
            types: vec![
                DebugType {
                    name: "_onexit_table_t".into(),
                    kind: "struct".into(),
                    byte_size: Some(24),
                    fields: vec![
                        DebugField {
                            name: "_first".into(),
                            type_name: "void *".into(),
                            offset: Some(0),
                            byte_size: Some(8),
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                        DebugField {
                            name: "_last".into(),
                            type_name: "void *".into(),
                            offset: Some(8),
                            byte_size: Some(8),
                            array_lengths: Vec::new(),
                            bit_size: None,
                        },
                    ],
                    variants: Vec::new(),
                    underlying_type: None,
                },
                // Self-referential typedef must NOT erase the struct above!
                DebugType {
                    name: "_onexit_table_t".into(),
                    kind: "typedef".into(),
                    byte_size: Some(24),
                    fields: Vec::new(),
                    variants: Vec::new(),
                    underlying_type: Some("_onexit_table_t".into()),
                },
                DebugType {
                    name: "LocalConfig".into(),
                    kind: "struct".into(),
                    byte_size: Some(8),
                    fields: vec![
                        DebugField {
                            name: "role".into(),
                            type_name: "unsigned int".into(),
                            offset: Some(0),
                            byte_size: Some(4),
                            array_lengths: Vec::new(),
                            bit_size: Some(4),
                        },
                        DebugField {
                            name: "tail".into(),
                            type_name: "uint8_t".into(),
                            offset: Some(4),
                            byte_size: Some(0),
                            array_lengths: vec![0],
                            bit_size: None,
                        },
                    ],
                    variants: Vec::new(),
                    underlying_type: None,
                },
            ],
        };
        let lib = embedded_dwarf_types(&info);
        assert!(matches!(
            lib.get("_onexit_table_t"),
            Some(TypeKind::Struct { fields, .. }) if fields.len() == 2
        ));
        assert!(matches!(
            lib.get("LocalConfig"),
            Some(TypeKind::Struct { fields, .. })
                if fields.len() == 2 && fields[0].bit_width == Some(4)
        ));
        assert_eq!(
            lib.data_object_types.get(&0x2000_0380),
            Some(&TypeKind::Named("LocalConfig".into()))
        );
    }
}
