pub mod abi;
pub mod constraints;
pub mod importer;
pub mod layout;
pub mod objc;
pub mod pack;
pub mod parser;
pub mod stdlib;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use abi::{
    AbiArgument, AbiLocation, AbiRegister, CallingConvention, ScalarAbi, default_convention,
    floating_registers, param_registers, return_register,
};
pub use constraints::{TypeConstraints, TypeFact, TypeVariable};
pub use importer::import_debug_info;
pub use layout::{FieldLayout, TypeLayout, compute_layout};
pub use objc::{
    parse_objc_block_signature, parse_objc_method_signature, parse_objc_type_encoding,
    synthesize_objc_stub_signature_from_selector,
};
pub use parser::parse_c_declarations;
pub use stdlib::{builtin_stdlib_prototypes, normalize_symbol_name};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_width: Option<u16>,
}

impl Field {
    pub fn new(name: impl Into<String>, ty: TypeKind, offset: Option<u64>) -> Self {
        Self {
            name: name.into(),
            ty,
            offset,
            bit_width: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionSignature {
    pub convention: CallingConvention,
    pub return_type: Box<TypeKind>,
    pub params: Vec<(String, TypeKind)>,
    pub variadic: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FingerprintedPrototype {
    pub prefix: [u8; 12],
    pub source_symbol: String,
    pub signature: FunctionSignature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized: Option<NormalizedFingerprint>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NormalizedFingerprint {
    pub prefix: [u8; 12],
    pub digest: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TypeLibrary {
    pub definitions: BTreeMap<String, TypeKind>,
    pub functions: BTreeMap<String, FunctionSignature>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fingerprints: BTreeMap<String, FingerprintedPrototype>,
}

impl TypeLibrary {
    pub fn with_builtins() -> Self {
        Self {
            functions: builtin_stdlib_prototypes(),
            ..Self::default()
        }
    }

    pub fn insert(&mut self, name: impl Into<String>, ty: TypeKind) {
        self.definitions.insert(name.into(), ty);
    }

    pub fn insert_function(&mut self, name: impl Into<String>, sig: FunctionSignature) {
        self.functions.insert(name.into(), sig);
    }

    pub fn get(&self, name: &str) -> Option<&TypeKind> {
        self.definitions.get(name)
    }

    pub fn resolve_alias<'a>(&'a self, mut ty: &'a TypeKind) -> Option<&'a TypeKind> {
        for _ in 0..32 {
            match ty {
                TypeKind::Named(name) => ty = self.get(name)?,
                _ => return Some(ty),
            }
        }
        None
    }

    pub fn get_function(&self, name: &str) -> Option<&FunctionSignature> {
        let stripped = normalize_symbol_name(name);
        self.functions
            .get(name)
            .or_else(|| name.strip_prefix('_').and_then(|s| self.functions.get(s)))
            .or_else(|| self.functions.get(stripped))
    }

    pub fn get_function_with_builtins(&self, name: &str) -> Option<&FunctionSignature> {
        if let Some(sig) = self.get_function(name) {
            return Some(sig);
        }
        let builtins = stdlib::builtin_map();
        let stripped = normalize_symbol_name(name);
        builtins
            .get(name)
            .or_else(|| name.strip_prefix('_').and_then(|s| builtins.get(s)))
            .or_else(|| builtins.get(stripped))
    }

    /// Parse C declarations (`struct`, `union`, `enum`, `typedef`, prototypes) into this library.
    pub fn load_c_header(&mut self, source: &str) -> Result<usize, String> {
        let parsed = parser::parse_c_declarations(source)?;
        let count = parsed.definitions.len() + parsed.functions.len();
        self.definitions.extend(parsed.definitions);
        self.functions.extend(parsed.functions);
        Ok(count)
    }
}
