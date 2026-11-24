use crate::{TypeKind, TypeLibrary};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldLayout {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub align: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TypeLayout {
    pub size: u64,
    pub align: u64,
    pub fields: Vec<FieldLayout>,
}

/// Compute exact ABI size, alignment, and field byte offsets for any `TypeKind`.
pub fn compute_layout(
    ty: &TypeKind,
    lib: &TypeLibrary,
    pointer_bytes: u64,
) -> Result<TypeLayout, String> {
    compute_depth(ty, lib, pointer_bytes, 0)
}

fn compute_depth(
    ty: &TypeKind,
    lib: &TypeLibrary,
    ptr_size: u64,
    depth: usize,
) -> Result<TypeLayout, String> {
    if depth > 32 {
        return Err("Cyclic type reference exceeded maximum layout depth.".into());
    }
    match ty {
        TypeKind::Void => Ok(TypeLayout {
            size: 0,
            align: 1,
            fields: vec![],
        }),
        TypeKind::Bool => Ok(TypeLayout {
            size: 1,
            align: 1,
            fields: vec![],
        }),
        TypeKind::Int { bits, .. } | TypeKind::Float { bits } => {
            let bytes = u64::from((*bits).div_ceil(8)).max(1);
            Ok(TypeLayout {
                size: bytes,
                align: bytes.min(ptr_size.max(1)),
                fields: vec![],
            })
        }
        TypeKind::Enum { bits, .. } => {
            let bytes = u64::from((*bits).div_ceil(8)).max(1);
            Ok(TypeLayout {
                size: bytes,
                align: bytes.min(ptr_size.max(1)),
                fields: vec![],
            })
        }
        TypeKind::Pointer(_) | TypeKind::Function(_) => Ok(TypeLayout {
            size: ptr_size,
            align: ptr_size,
            fields: vec![],
        }),
        TypeKind::Array { elem, len } => {
            let inner = compute_depth(elem, lib, ptr_size, depth + 1)?;
            Ok(TypeLayout {
                size: inner.size.saturating_mul(*len as u64),
                align: inner.align,
                fields: vec![],
            })
        }
        TypeKind::Named(name) => {
            let resolved = lib
                .get(name)
                .ok_or_else(|| format!("Unknown type `{name}`."))?;
            compute_depth(resolved, lib, ptr_size, depth + 1)
        }
        TypeKind::Struct { fields, packed } => {
            let mut offset = 0u64;
            let mut max_align = 1u64;
            let mut out_fields = Vec::with_capacity(fields.len());
            for field in fields {
                let fl = compute_depth(&field.ty, lib, ptr_size, depth + 1)?;
                let align = if *packed { 1 } else { fl.align.max(1) };
                max_align = max_align.max(align);
                let field_offset = field.offset.unwrap_or_else(|| align_up(offset, align));
                out_fields.push(FieldLayout {
                    name: field.name.clone(),
                    offset: field_offset,
                    size: fl.size,
                    align,
                });
                offset = field_offset.saturating_add(fl.size);
            }
            let total_size = if *packed {
                offset
            } else {
                align_up(offset, max_align)
            };
            Ok(TypeLayout {
                size: total_size,
                align: max_align,
                fields: out_fields,
            })
        }
        TypeKind::Union { fields } => {
            let mut max_size = 0u64;
            let mut max_align = 1u64;
            let mut out_fields = Vec::with_capacity(fields.len());
            for field in fields {
                let fl = compute_depth(&field.ty, lib, ptr_size, depth + 1)?;
                max_size = max_size.max(fl.size);
                max_align = max_align.max(fl.align.max(1));
                out_fields.push(FieldLayout {
                    name: field.name.clone(),
                    offset: 0,
                    size: fl.size,
                    align: fl.align.max(1),
                });
            }
            Ok(TypeLayout {
                size: align_up(max_size, max_align),
                align: max_align,
                fields: out_fields,
            })
        }
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}
