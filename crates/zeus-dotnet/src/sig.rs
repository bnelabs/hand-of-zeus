//! ECMA-335 signature blob decoder, C# type formatter, and P/Invoke ABI converter.

use serde::{Deserialize, Serialize};
use zeus_types::{CallingConvention, FunctionSignature, TypeKind};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CilType {
    Void,
    Boolean,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    IntPtr,
    UIntPtr,
    String,
    Object,
    TypedByRef,
    Class(String),
    ValueType(String),
    Var(u32),
    MVar(u32),
    SzArray(Box<CilType>),
    Array(Box<CilType>, u32),
    ByRef(Box<CilType>),
    Ptr(Box<CilType>),
    GenericInst {
        is_value_type: bool,
        base: String,
        args: Vec<CilType>,
    },
    FnPtr,
    Unknown(u8),
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MethodSig {
    pub has_this: bool,
    pub explicit_this: bool,
    pub generic_param_count: u32,
    pub return_type: Option<CilType>,
    pub params: Vec<CilType>,
}

impl CilType {
    pub fn format_cs(&self) -> String {
        match self {
            Self::Void => "void".into(),
            Self::Boolean => "bool".into(),
            Self::Char => "char".into(),
            Self::I1 => "sbyte".into(),
            Self::U1 => "byte".into(),
            Self::I2 => "short".into(),
            Self::U2 => "ushort".into(),
            Self::I4 => "int".into(),
            Self::U4 => "uint".into(),
            Self::I8 => "long".into(),
            Self::U8 => "ulong".into(),
            Self::R4 => "float".into(),
            Self::R8 => "double".into(),
            Self::IntPtr => "nint".into(),
            Self::UIntPtr => "nuint".into(),
            Self::String => "string".into(),
            Self::Object => "object".into(),
            Self::TypedByRef => "TypedReference".into(),
            Self::Class(n) | Self::ValueType(n) => shorten_cs_type(n),
            Self::Var(i) => format!("T{i}"),
            Self::MVar(i) => format!("M{i}"),
            Self::SzArray(inner) => format!("{}[]", inner.format_cs()),
            Self::Array(inner, rank) => {
                let commas = ",".repeat(rank.saturating_sub(1) as usize);
                format!("{}[{commas}]", inner.format_cs())
            }
            Self::ByRef(inner) => format!("ref {}", inner.format_cs()),
            Self::Ptr(inner) => format!("{}*", inner.format_cs()),
            Self::GenericInst { base, args, .. } => {
                let clean = shorten_cs_type(base);
                let clean_base = if let Some((outer, nested)) = clean.split_once('+') {
                    let o = outer.split('`').next().unwrap_or(outer);
                    format!("{o}+{nested}")
                } else {
                    clean.split('`').next().unwrap_or(&clean).to_owned()
                };
                let arg_str: Vec<String> = args.iter().map(Self::format_cs).collect();
                if clean_base == "Nullable" && arg_str.len() == 1 {
                    format!("{}?", arg_str[0])
                } else {
                    format!("{clean_base}<{}>", arg_str.join(", "))
                }
            }
            Self::FnPtr => "delegate*<void>".into(),
            Self::Unknown(b) => format!("/* elem_0x{b:02X} */ object"),
        }
    }

    pub fn to_native_type_kind(&self, ptr_bits: u16) -> TypeKind {
        match self {
            Self::Void => TypeKind::Void,
            Self::Boolean => TypeKind::Bool,
            Self::I1 => TypeKind::Int {
                bits: 8,
                signed: true,
            },
            Self::U1 => TypeKind::Int {
                bits: 8,
                signed: false,
            },
            Self::I2 => TypeKind::Int {
                bits: 16,
                signed: true,
            },
            Self::U2 | Self::Char => TypeKind::Int {
                bits: 16,
                signed: false,
            },
            Self::I4 => TypeKind::Int {
                bits: 32,
                signed: true,
            },
            Self::U4 => TypeKind::Int {
                bits: 32,
                signed: false,
            },
            Self::I8 => TypeKind::Int {
                bits: 64,
                signed: true,
            },
            Self::U8 => TypeKind::Int {
                bits: 64,
                signed: false,
            },
            Self::R4 => TypeKind::Float { bits: 32 },
            Self::R8 => TypeKind::Float { bits: 64 },
            Self::IntPtr | Self::UIntPtr => TypeKind::Int {
                bits: ptr_bits.max(32),
                signed: matches!(self, Self::IntPtr),
            },
            Self::String => TypeKind::Pointer(Box::new(TypeKind::Int {
                bits: 8,
                signed: true,
            })),
            Self::ByRef(inner) | Self::Ptr(inner) => {
                TypeKind::Pointer(Box::new(inner.to_native_type_kind(ptr_bits)))
            }
            Self::SzArray(inner) | Self::Array(inner, _) => {
                TypeKind::Pointer(Box::new(inner.to_native_type_kind(ptr_bits)))
            }
            _ => TypeKind::Pointer(Box::new(TypeKind::Void)),
        }
    }
}

fn shorten_cs_type(name: &str) -> String {
    match name {
        "System.Void" => "void".into(),
        "System.Boolean" => "bool".into(),
        "System.Byte" => "byte".into(),
        "System.SByte" => "sbyte".into(),
        "System.Int16" => "short".into(),
        "System.UInt16" => "ushort".into(),
        "System.Int32" => "int".into(),
        "System.UInt32" => "uint".into(),
        "System.Int64" => "long".into(),
        "System.UInt64" => "ulong".into(),
        "System.Single" => "float".into(),
        "System.Double" => "double".into(),
        "System.String" => "string".into(),
        "System.Object" => "object".into(),
        _ => name
            .strip_prefix("System.Threading.Tasks.")
            .or_else(|| name.strip_prefix("System.Collections.Generic."))
            .or_else(|| name.strip_prefix("System.Linq."))
            .or_else(|| name.strip_prefix("System."))
            .unwrap_or(name)
            .to_owned(),
    }
}

pub fn decode_compressed_uint(blob: &[u8], pos: &mut usize) -> Option<u32> {
    let b0 = *blob.get(*pos)?;
    *pos += 1;
    if (b0 & 0x80) == 0 {
        Some(u32::from(b0))
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *blob.get(*pos)?;
        *pos += 1;
        Some((u32::from(b0 & 0x3F) << 8) | u32::from(b1))
    } else if (b0 & 0xE0) == 0xC0 {
        let b1 = *blob.get(*pos)?;
        let b2 = *blob.get(*pos + 1)?;
        let b3 = *blob.get(*pos + 2)?;
        *pos += 3;
        Some(
            (u32::from(b0 & 0x1F) << 24)
                | (u32::from(b1) << 16)
                | (u32::from(b2) << 8)
                | u32::from(b3),
        )
    } else {
        None
    }
}

pub fn decode_type_def_or_ref_token(coded: u32) -> u32 {
    let tag = coded & 0x3;
    let row = coded >> 2;
    let table = match tag {
        0 => 0x0200_0000, // TypeDef
        1 => 0x0100_0000, // TypeRef
        2 => 0x1B00_0000, // TypeSpec
        _ => 0x0100_0000,
    };
    table | row
}

pub fn decode_cil_type<F>(blob: &[u8], pos: &mut usize, resolve_type: &F) -> Option<CilType>
where
    F: Fn(u32) -> String,
{
    let elem = *blob.get(*pos)?;
    *pos += 1;
    match elem {
        0x01 => Some(CilType::Void),
        0x02 => Some(CilType::Boolean),
        0x03 => Some(CilType::Char),
        0x04 => Some(CilType::I1),
        0x05 => Some(CilType::U1),
        0x06 => Some(CilType::I2),
        0x07 => Some(CilType::U2),
        0x08 => Some(CilType::I4),
        0x09 => Some(CilType::U4),
        0x0A => Some(CilType::I8),
        0x0B => Some(CilType::U8),
        0x0C => Some(CilType::R4),
        0x0D => Some(CilType::R8),
        0x0E => Some(CilType::String),
        0x0F => Some(CilType::Ptr(Box::new(decode_cil_type(
            blob,
            pos,
            resolve_type,
        )?))),
        0x10 => Some(CilType::ByRef(Box::new(decode_cil_type(
            blob,
            pos,
            resolve_type,
        )?))),
        0x11 => {
            let coded = decode_compressed_uint(blob, pos)?;
            let tok = decode_type_def_or_ref_token(coded);
            Some(CilType::ValueType(resolve_type(tok)))
        }
        0x12 => {
            let coded = decode_compressed_uint(blob, pos)?;
            let tok = decode_type_def_or_ref_token(coded);
            Some(CilType::Class(resolve_type(tok)))
        }
        0x13 => Some(CilType::Var(decode_compressed_uint(blob, pos)?)),
        0x14 => {
            let inner = decode_cil_type(blob, pos, resolve_type)?;
            let rank = decode_compressed_uint(blob, pos).unwrap_or(1);
            let num_sizes = decode_compressed_uint(blob, pos).unwrap_or(0);
            for _ in 0..num_sizes {
                let _ = decode_compressed_uint(blob, pos);
            }
            let num_lo = decode_compressed_uint(blob, pos).unwrap_or(0);
            for _ in 0..num_lo {
                let _ = decode_compressed_uint(blob, pos);
            }
            Some(CilType::Array(Box::new(inner), rank))
        }
        0x15 => {
            let tag = *blob.get(*pos)?;
            *pos += 1;
            let is_value_type = tag == 0x11;
            let coded = decode_compressed_uint(blob, pos)?;
            let tok = decode_type_def_or_ref_token(coded);
            let base = resolve_type(tok);
            let count = (decode_compressed_uint(blob, pos)? as usize).min(32);
            let mut args = Vec::with_capacity(count);
            for _ in 0..count {
                args.push(decode_cil_type(blob, pos, resolve_type)?);
            }
            Some(CilType::GenericInst {
                is_value_type,
                base,
                args,
            })
        }
        0x16 => Some(CilType::TypedByRef),
        0x18 => Some(CilType::IntPtr),
        0x19 => Some(CilType::UIntPtr),
        0x1B => {
            let _sig = decode_method_sig(blob, pos, resolve_type);
            Some(CilType::FnPtr)
        }
        0x1C => Some(CilType::Object),
        0x1D => Some(CilType::SzArray(Box::new(decode_cil_type(
            blob,
            pos,
            resolve_type,
        )?))),
        0x1E => Some(CilType::MVar(decode_compressed_uint(blob, pos)?)),
        0x1F | 0x20 => {
            // CMOD_REQD / CMOD_OPT
            let _coded = decode_compressed_uint(blob, pos)?;
            decode_cil_type(blob, pos, resolve_type)
        }
        0x45 => decode_cil_type(blob, pos, resolve_type), // PINNED
        other => Some(CilType::Unknown(other)),
    }
}

pub fn decode_method_sig<F>(blob: &[u8], pos: &mut usize, resolve_type: &F) -> Option<MethodSig>
where
    F: Fn(u32) -> String,
{
    let cc = *blob.get(*pos)?;
    *pos += 1;
    let has_this = (cc & 0x20) != 0;
    let explicit_this = (cc & 0x40) != 0;
    let generic = (cc & 0x10) != 0;
    let generic_param_count = if generic {
        decode_compressed_uint(blob, pos).unwrap_or(0)
    } else {
        0
    };
    let param_count = (decode_compressed_uint(blob, pos)? as usize).min(128);
    let return_type = decode_cil_type(blob, pos, resolve_type);
    let mut params = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        if let Some(ty) = decode_cil_type(blob, pos, resolve_type) {
            params.push(ty);
        }
    }
    Some(MethodSig {
        has_this,
        explicit_this,
        generic_param_count,
        return_type,
        params,
    })
}

pub fn decode_field_sig<F>(blob: &[u8], resolve_type: &F) -> Option<CilType>
where
    F: Fn(u32) -> String,
{
    let mut pos = 0usize;
    let cc = *blob.get(pos)?;
    if (cc & 0x0F) != 0x06 {
        return None;
    }
    pos += 1;
    decode_cil_type(blob, &mut pos, resolve_type)
}

pub fn decode_local_var_sig<F>(blob: &[u8], resolve_type: &F) -> Vec<CilType>
where
    F: Fn(u32) -> String,
{
    let mut pos = 0usize;
    if blob.get(pos).copied() != Some(0x07) {
        return Vec::new();
    }
    pos += 1;
    let count = (decode_compressed_uint(blob, &mut pos).unwrap_or(0) as usize).min(512);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if let Some(ty) = decode_cil_type(blob, &mut pos, resolve_type) {
            out.push(ty);
        }
    }
    out
}

pub fn method_sig_to_native_signature(
    sig: &MethodSig,
    param_names: &[String],
    convention: CallingConvention,
    ptr_bits: u16,
) -> FunctionSignature {
    let return_type = sig
        .return_type
        .as_ref()
        .map_or(TypeKind::Void, |t| t.to_native_type_kind(ptr_bits));
    let params = sig
        .params
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let name = param_names
                .get(idx)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("arg{idx}"));
            (name, t.to_native_type_kind(ptr_bits))
        })
        .collect();
    FunctionSignature {
        convention,
        return_type: Box::new(return_type),
        params,
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    }
}
