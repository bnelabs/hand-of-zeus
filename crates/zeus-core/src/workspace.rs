use crate::arch::{Architecture, Endian};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const WORKSPACE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageOrigin {
    File {
        path: PathBuf,
    },
    DscDylib {
        cache_path: PathBuf,
        install_name: String,
        header_address: u64,
    },
    ApkMember {
        apk_path: PathBuf,
        member_path: String,
        abi: String,
    },
    Memory {
        label: String,
    },
    EcuFlash,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountedImageMeta {
    pub id: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_name: Option<String>,
    pub origin: ImageOrigin,
    pub format: String,
    pub architecture: Architecture,
    pub endian: Endian,
    pub bits: u8,
    pub preferred_base: u64,
    pub mapped_base: u64,
    pub mapped_size: u64,
    pub slide: i64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub is_primary: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossXrefKind {
    DirectCall,
    StubCall,
    GotImport,
    IatImport,
    ExportForward,
    ObjcSelector,
    ObjcSuperclass,
    ObjcProtocol,
    ObjcBlock,
    SwiftConformance,
    SwiftWitness,
    SwiftAsyncResume,
    DataPtr,
    JniStaticExport,
    JniRegisterNatives,
    JniNativeCallback,
    PInvokeImport,
    R2RPrecompiled,
    NativeAotMethod,
    Il2CppMethod,
    OatPrecompiled,
    SocIpc,
}

impl CrossXrefKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::DirectCall => "DirectCall",
            Self::StubCall => "StubCall",
            Self::GotImport => "GotImport",
            Self::IatImport => "IatImport",
            Self::ExportForward => "ExportForward",
            Self::ObjcSelector => "ObjcSelector",
            Self::ObjcSuperclass => "ObjcSuperclass",
            Self::ObjcProtocol => "ObjcProtocol",
            Self::ObjcBlock => "ObjcBlock",
            Self::SwiftConformance => "SwiftConformance",
            Self::SwiftWitness => "SwiftWitness",
            Self::SwiftAsyncResume => "SwiftAsyncResume",
            Self::DataPtr => "DataPtr",
            Self::JniStaticExport => "JniStaticExport",
            Self::JniRegisterNatives => "JniRegisterNatives",
            Self::JniNativeCallback => "JniNativeCallback",
            Self::PInvokeImport => "PInvokeImport",
            Self::R2RPrecompiled => "R2RPrecompiled",
            Self::NativeAotMethod => "NativeAotMethod",
            Self::Il2CppMethod => "Il2CppMethod",
            Self::OatPrecompiled => "OatPrecompiled",
            Self::SocIpc => "SocIpc",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedKind {
    Apk,
    Dex,
    Odex,
    Vdex,
    Oat,
    DotNet,
    NativeAot,
    Il2CppMetadata,
}

impl ManagedKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Apk => "APK",
            Self::Dex => "DEX",
            Self::Odex => "ODEX",
            Self::Vdex => "VDEX",
            Self::Oat => "OAT",
            Self::DotNet => ".NET",
            Self::NativeAot => "NativeAOT",
            Self::Il2CppMetadata => "IL2CPP",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "origin_kind", rename_all = "snake_case")]
pub enum ManagedOrigin {
    File {
        path: PathBuf,
        kind: ManagedKind,
    },
    ApkArchive {
        apk_path: PathBuf,
    },
    Il2CppOverlay {
        metadata_path: PathBuf,
        target_image_id: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManagedModuleMeta {
    pub id: u32,
    pub name: String,
    pub kind: ManagedKind,
    pub origin: ManagedOrigin,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManagedNativeBridge {
    pub managed_module: String,
    pub managed_class: String,
    pub managed_method: String,
    pub managed_signature: String,
    pub native_image_id: u32,
    pub native_image_name: String,
    pub native_addr: u64,
    pub native_symbol: String,
    pub kind: CrossXrefKind,
    pub direction: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct CrossImageXref {
    pub from_image: u32,
    pub from_addr: u64,
    pub to_image: u32,
    pub to_addr: u64,
    pub kind: CrossXrefKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub schema_version: u32,
    pub primary_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsc_cache_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_abi: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_dirs: Vec<PathBuf>,
    pub images: Vec<MountedImageMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_modules: Vec<ManagedModuleMeta>,
}

impl WorkspaceManifest {
    pub fn new(primary_id: u32, images: Vec<MountedImageMeta>) -> Self {
        Self {
            schema_version: WORKSPACE_SCHEMA_VERSION,
            primary_id,
            dsc_cache_path: None,
            apk_path: None,
            apk_abi: None,
            search_dirs: Vec::new(),
            images,
            managed_modules: Vec::new(),
        }
    }
}
