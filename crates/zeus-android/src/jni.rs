//! JNI signature parsing, C name mangling, native ABI synthesis, and Native -> Java callback discovery.

use serde::{Deserialize, Serialize};
use zeus_core::arch::{Layout, SymbolKind};
use zeus_types::{CallingConvention, FunctionSignature, TypeKind};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeJniCallback {
    pub native_addr: u64,
    pub class_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    pub kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JvmType {
    Void,
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    Object(String),
    Array(Box<JvmType>),
}

impl JvmType {
    pub fn to_type_kind(&self, ptr_bits: u16) -> TypeKind {
        match self {
            Self::Void => TypeKind::Void,
            Self::Boolean | Self::Byte => TypeKind::Int {
                bits: 8,
                signed: matches!(self, Self::Byte),
            },
            Self::Char | Self::Short => TypeKind::Int {
                bits: 16,
                signed: matches!(self, Self::Short),
            },
            Self::Int => TypeKind::Int {
                bits: 32,
                signed: true,
            },
            Self::Long => TypeKind::Int {
                bits: 64,
                signed: true,
            },
            Self::Float => TypeKind::Float { bits: 32 },
            Self::Double => TypeKind::Float { bits: 64 },
            Self::Object(cls) => match cls.as_str() {
                "java.lang.String" => {
                    TypeKind::Pointer(Box::new(TypeKind::Named("jstring".into())))
                }
                "java.lang.Class" => TypeKind::Pointer(Box::new(TypeKind::Named("jclass".into()))),
                _ => TypeKind::Pointer(Box::new(TypeKind::Named("jobject".into()))),
            },
            Self::Array(inner) => {
                let tag = match inner.as_ref() {
                    Self::Byte => "jbyteArray",
                    Self::Int => "jintArray",
                    Self::Long => "jlongArray",
                    _ => "jarray",
                };
                if ptr_bits == 0 {
                    TypeKind::Pointer(Box::new(TypeKind::Void))
                } else {
                    TypeKind::Pointer(Box::new(TypeKind::Named(tag.into())))
                }
            }
        }
    }
}

pub fn parse_jvm_method_descriptor(desc: &str) -> Option<(Vec<JvmType>, JvmType)> {
    let rest = desc.strip_prefix('(')?;
    let (params_str, ret_str) = rest.split_once(')')?;
    let mut params = Vec::new();
    let mut s = params_str;
    while !s.is_empty() {
        let (ty, next) = parse_jvm_type(s)?;
        params.push(ty);
        s = next;
    }
    let (ret, _) = parse_jvm_type(ret_str)?;
    Some((params, ret))
}

fn parse_jvm_type(s: &str) -> Option<(JvmType, &str)> {
    let first = s.as_bytes().first().copied()?;
    let rest = &s[1..];
    match first {
        b'V' => Some((JvmType::Void, rest)),
        b'Z' => Some((JvmType::Boolean, rest)),
        b'B' => Some((JvmType::Byte, rest)),
        b'C' => Some((JvmType::Char, rest)),
        b'S' => Some((JvmType::Short, rest)),
        b'I' => Some((JvmType::Int, rest)),
        b'J' => Some((JvmType::Long, rest)),
        b'F' => Some((JvmType::Float, rest)),
        b'D' => Some((JvmType::Double, rest)),
        b'[' => {
            let (inner, tail) = parse_jvm_type(rest)?;
            Some((JvmType::Array(Box::new(inner)), tail))
        }
        b'L' => {
            let (cls, tail) = rest.split_once(';')?;
            Some((JvmType::Object(cls.replace('/', ".")), tail))
        }
        _ => None,
    }
}

/// Synthesize a C/JNI `FunctionSignature` (`JNIEnv* env, jobject/jclass, ...`) from a JVM descriptor.
pub fn jni_function_signature(
    is_static: bool,
    desc: &str,
    convention: CallingConvention,
    ptr_bits: u16,
) -> Option<FunctionSignature> {
    let (jvm_params, jvm_ret) = parse_jvm_method_descriptor(desc)?;
    let mut params = Vec::with_capacity(jvm_params.len() + 2);
    params.push((
        "env".into(),
        TypeKind::Pointer(Box::new(TypeKind::Named("JNIEnv".into()))),
    ));
    params.push((
        if is_static { "clazz" } else { "thiz" }.into(),
        TypeKind::Pointer(Box::new(TypeKind::Named(
            if is_static { "jclass" } else { "jobject" }.into(),
        ))),
    ));
    for (idx, jp) in jvm_params.iter().enumerate() {
        params.push((format!("arg{idx}"), jp.to_type_kind(ptr_bits)));
    }
    Some(FunctionSignature {
        convention,
        return_type: Box::new(jvm_ret.to_type_kind(ptr_bits)),
        params,
        variadic: false,
        noreturn: false,
        format_arg_index: None,
    })
}

pub fn mangle_jni_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '.' | '/' => out.push('_'),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => {
                use std::fmt::Write;
                let _ = write!(out, "_0{:04x}", u32::from(c));
            }
        }
    }
    out
}

pub fn mangle_jni_symbol(class_name: &str, method_name: &str, params_desc: Option<&str>) -> String {
    let cls = mangle_jni_component(class_name);
    let mth = mangle_jni_component(method_name);
    if let Some(p) = params_desc {
        format!("Java_{cls}_{mth}__{}", mangle_jni_component(p))
    } else {
        format!("Java_{cls}_{mth}")
    }
}

/// Scan a native `.so` image for reverse `Native -> Java` JNI callback references
/// (`FindClass`, `GetMethodID`, `GetFieldID`) matching known DEX classes or `com/...` descriptors.
pub fn scan_native_jni_callbacks(
    bytes: &[u8],
    layout: &Layout,
    known_classes: &[String],
) -> Vec<NativeJniCallback> {
    let mut strings_by_va: Vec<(u64, String)> = Vec::new();
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    for sec in &layout.sections {
        if sec.executable {
            continue;
        }
        let sec_bytes = sec.bytes(payload);
        let mut i = 0usize;
        while i < sec_bytes.len() {
            if let Some(nul) = sec_bytes[i..].iter().position(|&b| b == 0) {
                if (3..=192).contains(&nul)
                    && let Ok(s) = std::str::from_utf8(&sec_bytes[i..i + nul])
                    && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
                {
                    strings_by_va.push((sec.address + i as u64, s.to_owned()));
                }
                i += nul + 1;
            } else {
                break;
            }
        }
    }

    let known_slash: Vec<String> = known_classes.iter().map(|c| c.replace('.', "/")).collect();
    let mut callbacks = Vec::new();
    let mut seen_classes = Vec::new();
    for (va, s) in &strings_by_va {
        let is_known = known_slash.iter().any(|k| k == s)
            || (s.contains('/')
                && !s.contains(' ')
                && known_slash
                    .iter()
                    .any(|k| k.ends_with(s) || s.ends_with(k.as_str())));
        if is_known && !seen_classes.contains(s) {
            seen_classes.push(s.clone());
            // Find nearby descriptor `(..)..` or member name in the same rodata window.
            let near_sig = strings_by_va
                .iter()
                .find(|(sva, txt)| {
                    *sva != *va
                        && sva.abs_diff(*va) <= 256
                        && txt.starts_with('(')
                        && txt.contains(')')
                })
                .map(|(_, txt)| txt.clone());
            let near_member = strings_by_va
                .iter()
                .find(|(sva, txt)| {
                    *sva != *va
                        && sva.abs_diff(*va) <= 256
                        && !txt.contains('/')
                        && !txt.starts_with('(')
                        && !txt.is_empty()
                        && txt
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'<')
                })
                .map(|(_, txt)| txt.clone());
            let owner_fn = layout
                .symbols
                .iter()
                .find(|sym| {
                    sym.kind == SymbolKind::Function
                        && sym.address.is_some_and(|a| a != 0)
                        && sym.name != "JNI_OnLoad"
                })
                .and_then(|sym| sym.address)
                .or_else(|| layout.function_starts.first().copied())
                .unwrap_or(*va);
            callbacks.push(NativeJniCallback {
                native_addr: owner_fn,
                class_name: s.replace('/', "."),
                member_name: near_member,
                descriptor: near_sig,
                kind: "FindClass/GetMethodID".into(),
            });
        }
    }
    callbacks
}
