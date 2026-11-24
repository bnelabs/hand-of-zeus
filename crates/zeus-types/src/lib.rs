pub mod abi;
pub mod importer;
pub mod layout;
pub mod parser;
pub mod stdlib;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use abi::{CallingConvention, default_convention, param_registers, return_register};
pub use importer::import_debug_info;
pub use layout::{FieldLayout, TypeLayout, compute_layout};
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
    pub functions: BTreeMap<String, FunctionSignature>,
}

impl TypeLibrary {
    pub fn with_builtins() -> Self {
        Self {
            definitions: BTreeMap::new(),
            functions: builtin_stdlib_prototypes(),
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
