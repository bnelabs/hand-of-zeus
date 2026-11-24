//! Foundational type-system model for structs, enums, prototypes, and ABIs.
//!
//! Phase 2 expands this crate with a pure-Rust C header parser, DWARF/PDB type import,
//! constraint-based type inference, and stack-frame layout recovery.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum CallingConvention {
    SysVAmd64,
    Win64,
    Aapcs64,
    Aapcs32,
    RiscVLp64,
    Cdecl,
    Stdcall,
    Fastcall,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TypeKind {
    Void,
    Bool,
    Int {
        bits: u16,
        signed: bool,
    },
    Float {
        bits: u16,
    },
    Pointer(Box<TypeKind>),
    Array {
        elem: Box<TypeKind>,
        len: usize,
    },
    Struct {
        fields: Vec<Field>,
        packed: bool,
    },
    Union {
        fields: Vec<Field>,
    },
    Enum {
        bits: u16,
        signed: bool,
        variants: Vec<(String, i128)>,
    },
    Function(FunctionSignature),
    Named(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub ty: TypeKind,
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionSignature {
    pub convention: CallingConvention,
    pub return_type: Box<TypeKind>,
    pub params: Vec<(String, TypeKind)>,
    pub variadic: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TypeLibrary {
    pub definitions: BTreeMap<String, TypeKind>,
}

impl TypeLibrary {
    pub fn insert(&mut self, name: impl Into<String>, ty: TypeKind) {
        self.definitions.insert(name.into(), ty);
    }

    pub fn get(&self, name: &str) -> Option<&TypeKind> {
        self.definitions.get(name)
    }
}
