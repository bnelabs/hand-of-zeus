#![forbid(unsafe_code)]

pub mod abi;
pub mod constraints;
pub mod importer;
pub mod layout;
pub mod objc;
pub mod pack;
pub mod parser;
pub mod shards;
pub mod stdlib;
pub mod uefi;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

pub use abi::{
    AbiArgument, AbiLocation, AbiRegister, CallingConvention, ScalarAbi, default_convention,
    float_return_register, floating_registers, param_registers, return_register,
};
pub use constraints::{
    CalleeTypeSummary, FieldEvidence, SignednessVotes, TypeConstraints, TypeEvidence, TypeFact,
    TypeVariable,
};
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        align: Option<u64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub align: Option<u64>,
}

impl Field {
    pub fn new(name: impl Into<String>, ty: TypeKind, offset: Option<u64>) -> Self {
        Self {
            name: name.into(),
            ty,
            offset,
            bit_width: None,
            align: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionSignature {
    pub convention: CallingConvention,
    pub return_type: Box<TypeKind>,
    pub params: Vec<(String, TypeKind)>,
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub noreturn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_arg_index: Option<u8>,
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

/// Shared tokenizer lookup tables built once per `TypeLibrary` version.
#[derive(Clone, Debug, Default)]
pub struct TypeTokenIndex {
    pub type_names: BTreeSet<String>,
    pub field_names: BTreeMap<String, String>,
    pub function_names: BTreeSet<String>,
}

type CachedTokenEntry = (usize, usize, Arc<TypeTokenIndex>);

#[derive(Clone, Debug, Default)]
struct CachedTokenIndex(Arc<RwLock<Option<CachedTokenEntry>>>);

impl PartialEq for CachedTokenIndex {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for CachedTokenIndex {}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TypeLibrary {
    pub definitions: BTreeMap<String, TypeKind>,
    pub functions: BTreeMap<String, FunctionSignature>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fingerprints: BTreeMap<String, FingerprintedPrototype>,
    /// Pointee types known at specific image addresses for this analysis.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data_object_types: BTreeMap<u64, TypeKind>,
    #[serde(skip)]
    token_index: CachedTokenIndex,
}

fn collect_type_fields(owner: &str, ty: &TypeKind, field_names: &mut BTreeMap<String, String>) {
    match ty {
        TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
            for field in fields {
                field_names
                    .entry(field.name.clone())
                    .or_insert_with(|| owner.to_owned());
            }
        }
        _ => {}
    }
}

impl TypeLibrary {
    pub fn with_builtins() -> Self {
        let std = stdlib::builtin_lib();
        Self {
            definitions: std.definitions.clone(),
            functions: std.functions.clone(),
            ..Self::default()
        }
    }

    pub fn token_index(&self) -> Arc<TypeTokenIndex> {
        let key = (self.definitions.len(), self.functions.len());
        if let Ok(guard) = self.token_index.0.read()
            && let Some((defs, fns, idx)) = guard.as_ref()
            && (*defs, *fns) == key
        {
            return Arc::clone(idx);
        }
        let mut type_names = BTreeSet::new();
        let mut field_names = BTreeMap::new();
        for (name, ty) in &self.definitions {
            type_names.insert(name.clone());
            collect_type_fields(name, ty, &mut field_names);
        }
        let function_names: BTreeSet<String> = self.functions.keys().cloned().collect();
        let built = Arc::new(TypeTokenIndex {
            type_names,
            field_names,
            function_names,
        });
        if let Ok(mut guard) = self.token_index.0.write() {
            *guard = Some((key.0, key.1, Arc::clone(&built)));
        }
        built
    }

    pub fn insert(&mut self, name: impl Into<String>, ty: TypeKind) {
        self.definitions.insert(name.into(), ty);
        self.token_index = CachedTokenIndex::default();
    }

    pub fn insert_function(&mut self, name: impl Into<String>, sig: FunctionSignature) {
        self.functions.insert(name.into(), sig);
        self.token_index = CachedTokenIndex::default();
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
        let bare = name
            .rsplit_once('!')
            .map_or(name, |(_, sym)| sym)
            .split('@')
            .next()
            .unwrap_or(name);
        builtins
            .get(name)
            .or_else(|| builtins.get(bare))
            .or_else(|| name.strip_prefix('_').and_then(|s| builtins.get(s)))
            .or_else(|| builtins.get(stripped))
    }

    /// Parse C declarations (`struct`, `union`, `enum`, `typedef`, prototypes) into this library.
    pub fn load_c_header(&mut self, source: &str) -> Result<usize, String> {
        let parsed = parser::parse_c_declarations(source)?;
        let count = parsed.definitions.len() + parsed.functions.len();
        self.definitions.extend(parsed.definitions);
        self.functions.extend(parsed.functions);
        self.token_index = CachedTokenIndex::default();
        Ok(count)
    }
}
