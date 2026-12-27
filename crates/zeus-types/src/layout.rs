use crate::{TypeKind, TypeLibrary};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldLayout {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub align: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_width: Option<u16>,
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
        TypeKind::Struct {
            fields,
            packed,
            pack,
            align: struct_align_override,
        } => {
            let mut offset = 0u64;
            let mut max_align = 1u64;
            let mut out_fields = Vec::with_capacity(fields.len());
            let pack_cap = if *packed { Some(1) } else { *pack };
            // (unit_offset, unit_bytes, next_bit_cursor)
            let mut active_bitfield: Option<(u64, u64, u16)> = None;
            for field in fields {
                let fl = compute_depth(&field.ty, lib, ptr_size, depth + 1)?;
                let mut align = fl.align.max(1);
                if let Some(cap) = pack_cap {
                    align = align.min(cap.max(1));
                }
                if let Some(fa) = field.align {
                    align = align.max(fa.max(1));
                }
                max_align = max_align.max(align);
                if let Some(bw) = field.bit_width {
                    let unit_bytes = fl.size.max(1);
                    let unit_bits = u16::try_from(unit_bytes.saturating_mul(8)).unwrap_or(64);
                    if bw == 0 {
                        active_bitfield = None;
                        let field_offset = field.offset.unwrap_or_else(|| align_up(offset, align));
                        offset = offset.max(field_offset);
                        out_fields.push(FieldLayout {
                            name: field.name.clone(),
                            offset: field_offset,
                            size: 0,
                            align,
                            bit_offset: Some(0),
                            bit_width: Some(0),
                        });
                        continue;
                    }
                    if field.offset.is_none()
                        && let Some((unit_off, cur_bytes, bit_cursor)) = active_bitfield
                        && cur_bytes == unit_bytes
                        && bit_cursor.saturating_add(bw) <= unit_bits
                    {
                        out_fields.push(FieldLayout {
                            name: field.name.clone(),
                            offset: unit_off,
                            size: unit_bytes,
                            align,
                            bit_offset: Some(bit_cursor),
                            bit_width: Some(bw),
                        });
                        active_bitfield = Some((unit_off, cur_bytes, bit_cursor + bw));
                        continue;
                    }
                    let unit_off = field.offset.unwrap_or_else(|| align_up(offset, align));
                    offset = offset.max(unit_off.saturating_add(unit_bytes));
                    let clamped_bw = bw.min(unit_bits);
                    out_fields.push(FieldLayout {
                        name: field.name.clone(),
                        offset: unit_off,
                        size: unit_bytes,
                        align,
                        bit_offset: Some(0),
                        bit_width: Some(clamped_bw),
                    });
                    active_bitfield = Some((unit_off, unit_bytes, clamped_bw));
                    continue;
                }
                active_bitfield = None;
                let field_offset = field.offset.unwrap_or_else(|| align_up(offset, align));
                out_fields.push(FieldLayout {
                    name: field.name.clone(),
                    offset: field_offset,
                    size: fl.size,
                    align,
                    bit_offset: None,
                    bit_width: None,
                });
                offset = offset.max(field_offset.saturating_add(fl.size));
            }
            let effective_align = max_align.max(struct_align_override.unwrap_or(1));
            let total_size = if *packed && struct_align_override.is_none() {
                offset
            } else {
                align_up(offset, effective_align)
            };
            Ok(TypeLayout {
                size: total_size,
                align: effective_align,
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
                    bit_offset: field.bit_width.map(|_| 0),
                    bit_width: field.bit_width,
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
