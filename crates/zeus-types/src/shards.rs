//! Embedded import- and content-scoped binary type library shards (`.ztsh.zlib`).
//!
//! Each shard is compressed with zlib and decoded lazily on first use via `OnceLock`.
//! Cold triage never touches this module, so zero decompression happens during triage.

use crate::{CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary};
use flate2::read::ZlibDecoder;
use std::io::Read;
use std::sync::OnceLock;
use zeus_core::arch::{Architecture, Layout};

const ZTSH_MAGIC: &[u8; 4] = b"ZTSH";
const ZTSH_VERSION: u16 = 1;
const MAX_SNIFF_BYTES: usize = 4 * 1024 * 1024;

static WIN32_CORE_BYTES: &[u8] = include_bytes!("../data/shards/win32_core.ztsh.zlib");
static WIN32_GUI_BYTES: &[u8] = include_bytes!("../data/shards/win32_gui.ztsh.zlib");
static OPENSSL_BYTES: &[u8] = include_bytes!("../data/shards/openssl.ztsh.zlib");
static POSIX_LIBC_BYTES: &[u8] = include_bytes!("../data/shards/posix_libc.ztsh.zlib");
static COMMON_C_LIBS_BYTES: &[u8] = include_bytes!("../data/shards/common_c_libs.ztsh.zlib");
static IOT_RTOS_BYTES: &[u8] = include_bytes!("../data/shards/iot_rtos.ztsh.zlib");
static TELCO_NET_BYTES: &[u8] = include_bytes!("../data/shards/telco_net.ztsh.zlib");
static AUTO_ECU_BYTES: &[u8] = include_bytes!("../data/shards/auto_ecu.ztsh.zlib");
static MACOS_SDK_BYTES: &[u8] = include_bytes!("../data/shards/macos_sdk.ztsh.zlib");

static WIN32_CORE_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static WIN32_GUI_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static OPENSSL_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static POSIX_LIBC_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static COMMON_C_LIBS_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static IOT_RTOS_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static TELCO_NET_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static AUTO_ECU_LIB: OnceLock<TypeLibrary> = OnceLock::new();
static MACOS_SDK_LIB: OnceLock<TypeLibrary> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EmbeddedShard {
    Win32Core,
    Win32Gui,
    OpenSsl,
    PosixLibc,
    CommonCLibs,
    IotRtos,
    TelcoNet,
    AutoEcu,
    MacosSdk,
}

impl EmbeddedShard {
    pub const ALL: [Self; 9] = [
        Self::Win32Core,
        Self::Win32Gui,
        Self::OpenSsl,
        Self::PosixLibc,
        Self::CommonCLibs,
        Self::IotRtos,
        Self::TelcoNet,
        Self::AutoEcu,
        Self::MacosSdk,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Win32Core => "win32_core",
            Self::Win32Gui => "win32_gui",
            Self::OpenSsl => "openssl",
            Self::PosixLibc => "posix_libc",
            Self::CommonCLibs => "common_c_libs",
            Self::IotRtos => "iot_rtos",
            Self::TelcoNet => "telco_net",
            Self::AutoEcu => "auto_ecu",
            Self::MacosSdk => "macos_sdk",
        }
    }

    pub fn compressed_bytes(self) -> &'static [u8] {
        match self {
            Self::Win32Core => WIN32_CORE_BYTES,
            Self::Win32Gui => WIN32_GUI_BYTES,
            Self::OpenSsl => OPENSSL_BYTES,
            Self::PosixLibc => POSIX_LIBC_BYTES,
            Self::CommonCLibs => COMMON_C_LIBS_BYTES,
            Self::IotRtos => IOT_RTOS_BYTES,
            Self::TelcoNet => TELCO_NET_BYTES,
            Self::AutoEcu => AUTO_ECU_BYTES,
            Self::MacosSdk => MACOS_SDK_BYTES,
        }
    }

    /// Lazily decompress and decode this shard once per process.
    pub fn load(self) -> &'static TypeLibrary {
        let (cell, bytes) = match self {
            Self::Win32Core => (&WIN32_CORE_LIB, WIN32_CORE_BYTES),
            Self::Win32Gui => (&WIN32_GUI_LIB, WIN32_GUI_BYTES),
            Self::OpenSsl => (&OPENSSL_LIB, OPENSSL_BYTES),
            Self::PosixLibc => (&POSIX_LIBC_LIB, POSIX_LIBC_BYTES),
            Self::CommonCLibs => (&COMMON_C_LIBS_LIB, COMMON_C_LIBS_BYTES),
            Self::IotRtos => (&IOT_RTOS_LIB, IOT_RTOS_BYTES),
            Self::TelcoNet => (&TELCO_NET_LIB, TELCO_NET_BYTES),
            Self::AutoEcu => (&AUTO_ECU_LIB, AUTO_ECU_BYTES),
            Self::MacosSdk => (&MACOS_SDK_LIB, MACOS_SDK_BYTES),
        };
        cell.get_or_init(|| decode_ztsh_zlib(bytes).unwrap_or_default())
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    if haystack.len() < needle.len() {
        return false;
    }
    let limit = haystack.len() - needle.len() + 1;
    let mut i = 0usize;
    while i < limit {
        if haystack[i] == first && &haystack[i + 1..i + needle.len()] == rest {
            return true;
        }
        i += 1;
    }
    false
}

fn contains_any(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains_bytes(haystack, n))
}

fn has_lib(layout: &Layout, patterns: &[&str]) -> bool {
    layout.libraries.iter().any(|lib| {
        let low = lib.to_ascii_lowercase();
        patterns.iter().any(|p| low.contains(p))
    })
}

fn has_import_prefix(layout: &Layout, prefixes: &[&str]) -> bool {
    layout.symbols.iter().any(|sym| {
        let bare = sym
            .name
            .rsplit_once('!')
            .map_or(sym.name.as_str(), |(_, s)| s);
        prefixes.iter().any(|p| bare.starts_with(p))
    }) || layout
        .elf_got_imports
        .values()
        .any(|name| prefixes.iter().any(|p| name.starts_with(p)))
}

/// Select only the embedded type shards relevant to `layout` and (for static/raw firmware)
/// high-specificity content markers inside `bytes`.
pub fn select_shards_for_layout(layout: &Layout, bytes: &[u8]) -> Vec<EmbeddedShard> {
    let mut selected = Vec::new();
    let push_unique = |list: &mut Vec<EmbeddedShard>, s: EmbeddedShard| {
        if !list.contains(&s) {
            list.push(s);
        }
    };

    let fmt = layout.format;
    if fmt.eq_ignore_ascii_case("PE") || fmt.eq_ignore_ascii_case("COFF") {
        push_unique(&mut selected, EmbeddedShard::Win32Core);
        if has_lib(
            layout,
            &[
                "user32", "gdi32", "shell32", "comctl32", "comdlg32", "ole32", "oleaut32",
                "uxtheme", "dwmapi", "winmm",
            ],
        ) || has_import_prefix(
            layout,
            &[
                "CreateWindow",
                "MessageBox",
                "SendMessage",
                "DefWindowProc",
                "BeginPaint",
                "ShellExecute",
                "CoCreateInstance",
            ],
        ) {
            push_unique(&mut selected, EmbeddedShard::Win32Gui);
        }
    } else if fmt.eq_ignore_ascii_case("Mach-O") {
        push_unique(&mut selected, EmbeddedShard::MacosSdk);
        push_unique(&mut selected, EmbeddedShard::PosixLibc);
    } else if fmt.eq_ignore_ascii_case("ELF") {
        push_unique(&mut selected, EmbeddedShard::PosixLibc);
    }

    // Import-scoped library shards (ELF/Mach-O/PE).
    if has_lib(layout, &["libcrypto", "libssl"])
        || has_import_prefix(
            layout,
            &["EVP_", "X509_", "BIO_", "SSL_", "ASN1_", "OSSL_", "ERR_"],
        )
    {
        push_unique(&mut selected, EmbeddedShard::OpenSsl);
    }
    if has_lib(
        layout,
        &["libz.", "libzstd", "libsqlite", "libcurl", "zlib"],
    ) || has_import_prefix(
        layout,
        &[
            "ZSTD_",
            "sqlite3_",
            "curl_easy_",
            "deflateInit",
            "inflateInit",
        ],
    ) {
        push_unique(&mut selected, EmbeddedShard::CommonCLibs);
    }
    if has_lib(layout, &["libubus", "libuci", "libubox", "libnl"])
        || has_import_prefix(layout, &["ubus_", "uci_", "blobmsg_", "nl_socket_"])
    {
        push_unique(&mut selected, EmbeddedShard::TelcoNet);
    }
    if layout
        .elf_notes
        .iter()
        .any(|n| n.name.eq_ignore_ascii_case("QNX"))
        || has_lib(layout, &["procmgr", "libslog2"])
        || has_import_prefix(
            layout,
            &["MsgSend", "MsgReceive", "ChannelCreate", "procmgr_"],
        )
    {
        push_unique(&mut selected, EmbeddedShard::AutoEcu);
    }

    // Automotive MCU architectures trigger `auto_ecu` directly.
    if matches!(
        layout.architecture,
        Architecture::TriCore
            | Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::TiC28x
            | Architecture::C166
            | Architecture::Rl78
            | Architecture::Hcs12
    ) {
        push_unique(&mut selected, EmbeddedShard::AutoEcu);
    }

    // Static / raw firmware / embedded ELF content sniff (bounded to 4 MiB).
    let needs_content_sniff = layout.libraries.is_empty()
        || fmt.eq_ignore_ascii_case("Raw")
        || fmt.eq_ignore_ascii_case("Firmware")
        || matches!(
            layout.architecture,
            Architecture::Arm
                | Architecture::Thumb
                | Architecture::Mips32
                | Architecture::Mips64
                | Architecture::RiscV32
                | Architecture::RiscV64
                | Architecture::Xtensa
                | Architecture::Avr
                | Architecture::Hexagon
                | Architecture::TriCore
                | Architecture::PowerPc32
                | Architecture::PowerPcVle
                | Architecture::Rh850
        );
    if needs_content_sniff && !bytes.is_empty() {
        let slice = &bytes[..bytes.len().min(MAX_SNIFF_BYTES)];
        const IOT_MARKERS: &[&[u8]] = &[
            b"FreeRTOS",
            b"pxCurrentTCB",
            b"xTaskCreate",
            b"xQueueGenericSend",
            b"Zephyr",
            b"k_thread_create",
            b"LWIP_ASSERT",
            b"mbedtls_",
            b"ESP-IDF",
            b"esp_wifi_",
            b"OP-TEE",
            b"TEE_OpenTASession",
            b"U-Boot",
        ];
        const TELCO_MARKERS: &[&[u8]] = &[
            b"dropbear",
            b"ubus_",
            b"uci_alloc",
            b"3GPP",
            b"SNOW 3G",
            b"KASUMI",
            b"MILENAGE",
            b"QMI_",
            b"NGAP",
            b"S1AP",
            // ZUC S0 box head
            &[
                0x3E, 0x72, 0x5B, 0x47, 0xCA, 0xE0, 0x00, 0x33, 0x04, 0xD1, 0x54, 0x98,
            ],
            // SNOW 3G S_Q box head
            &[
                0x25, 0x24, 0x73, 0x67, 0xD7, 0xAE, 0x5C, 0x30, 0xA4, 0xEE, 0x6E, 0xCB,
            ],
        ];
        const AUTO_MARKERS: &[&[u8]] = &[
            b"AUTOSAR",
            b"Dcm_SecurityAccess",
            b"CanIf_Transmit",
            b"Dem_ReportErrorStatus",
            b"NvM_ReadBlock",
            b"E2E_P01",
            b"E2E_P04",
            b"DoIP",
            b"SOME/IP",
            b"MsgSend",
            b"ChannelCreate",
            b"procmgr_ability",
            // AUTOSAR CRC-8H2F (0x2F) table head
            &[
                0x00, 0x2F, 0x5E, 0x71, 0xBC, 0x93, 0xE2, 0xCD, 0x57, 0x78, 0x09, 0x26,
            ],
            // AUTOSAR CRC-32P4 reflected (0xC8DF352F) table head
            &[
                0x00, 0x00, 0x00, 0x00, 0xF5, 0x0F, 0x85, 0x30, 0xEA, 0x1F, 0x0A, 0x61,
            ],
        ];
        if contains_any(slice, IOT_MARKERS) {
            push_unique(&mut selected, EmbeddedShard::IotRtos);
        }
        if contains_any(slice, TELCO_MARKERS) {
            push_unique(&mut selected, EmbeddedShard::TelcoNet);
        }
        if contains_any(slice, AUTO_MARKERS) {
            push_unique(&mut selected, EmbeddedShard::AutoEcu);
        }
    }

    selected
}

/// Merge only the matching embedded shards into `dst` without overwriting existing entries.
/// Returns `(shards_loaded, items_added)`.
pub fn merge_scoped_shards(dst: &mut TypeLibrary, layout: &Layout, bytes: &[u8]) -> (usize, usize) {
    let shards = select_shards_for_layout(layout, bytes);
    let builtins = crate::stdlib::builtin_map();
    let before = dst.definitions.len() + dst.functions.len();
    for shard in &shards {
        let lib = shard.load();
        for (name, ty) in &lib.definitions {
            dst.definitions
                .entry(name.clone())
                .or_insert_with(|| ty.clone());
        }
        for (name, sig) in &lib.functions {
            if !builtins.contains_key(name) {
                dst.functions
                    .entry(name.clone())
                    .or_insert_with(|| sig.clone());
            }
        }
    }
    let after = dst.definitions.len() + dst.functions.len();
    (shards.len(), after.saturating_sub(before))
}

/// Build a scoped `TypeLibrary` seeded with curated builtins first (highest precedence)
/// followed by only the embedded shards matching `layout` and `bytes`.
pub fn build_scoped_library(layout: &Layout, bytes: &[u8]) -> TypeLibrary {
    let mut lib = TypeLibrary::with_builtins();
    let _ = merge_scoped_shards(&mut lib, layout, bytes);
    lib
}

// --- Compact ZTSH binary decoder ---
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("ZTSH truncated u8")?;
        self.pos += 1;
        Ok(b)
    }

    fn u16_le(&mut self) -> Result<u16, String> {
        let s = self
            .buf
            .get(self.pos..self.pos + 2)
            .ok_or("ZTSH truncated u16")?;
        self.pos += 2;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, String> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or("ZTSH truncated u32")?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn uleb(&mut self) -> Result<u64, String> {
        let mut out = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            out |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
            if shift >= 64 {
                return Err("ZTSH uleb overflow".into());
            }
        }
    }

    fn sleb_zz(&mut self) -> Result<i128, String> {
        let u = self.uleb()?;
        let val = (u >> 1) as i128 ^ -((u & 1) as i128);
        Ok(val)
    }

    fn str_idx(&mut self, table: &[String]) -> Result<String, String> {
        let idx = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad string index")?;
        table
            .get(idx)
            .cloned()
            .ok_or_else(|| "ZTSH string index out of range".into())
    }

    fn convention(code: u8) -> CallingConvention {
        match code {
            1 => CallingConvention::SysVAmd64,
            2 => CallingConvention::Win64,
            3 => CallingConvention::Cdecl,
            4 => CallingConvention::Stdcall,
            5 => CallingConvention::Fastcall,
            6 => CallingConvention::Thiscall,
            7 => CallingConvention::Aapcs64,
            8 => CallingConvention::Aapcs32,
            9 => CallingConvention::MipsO32,
            _ => CallingConvention::Unknown,
        }
    }

    fn fn_sig(&mut self, table: &[String], depth: usize) -> Result<FunctionSignature, String> {
        let conv = Self::convention(self.u8()?);
        let flags = self.u8()?;
        let variadic = (flags & 1) != 0;
        let noreturn = (flags & 2) != 0;
        let format_arg_index = if (flags & 4) != 0 {
            Some(self.u8()?)
        } else {
            None
        };
        let ret = self.type_kind(table, depth + 1)?;
        let pcount = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad param count")?;
        let mut params = Vec::with_capacity(pcount.min(64));
        for _ in 0..pcount {
            let pname = self.str_idx(table)?;
            let pty = self.type_kind(table, depth + 1)?;
            params.push((pname, pty));
        }
        Ok(FunctionSignature {
            convention: conv,
            return_type: Box::new(ret),
            params,
            variadic,
            noreturn,
            format_arg_index,
        })
    }

    fn type_kind(&mut self, table: &[String], depth: usize) -> Result<TypeKind, String> {
        if depth > 16 {
            return Err("ZTSH nesting too deep".into());
        }
        match self.u8()? {
            0 => Ok(TypeKind::Void),
            1 => Ok(TypeKind::Bool),
            2 => {
                let bits = self.u16_le()?;
                let signed = self.u8()? != 0;
                Ok(TypeKind::Int { bits, signed })
            }
            3 => Ok(TypeKind::Float {
                bits: self.u16_le()?,
            }),
            4 => Ok(TypeKind::Pointer(Box::new(
                self.type_kind(table, depth + 1)?,
            ))),
            5 => {
                let elem = self.type_kind(table, depth + 1)?;
                let len = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad array len")?;
                Ok(TypeKind::Array {
                    elem: Box::new(elem),
                    len,
                })
            }
            6 => {
                let packed = self.u8()? != 0;
                let fcount = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad field count")?;
                let mut fields = Vec::with_capacity(fcount.min(128));
                for _ in 0..fcount {
                    let name = self.str_idx(table)?;
                    let has_off = self.u8()? != 0;
                    let offset = if has_off { Some(self.uleb()?) } else { None };
                    let ty = self.type_kind(table, depth + 1)?;
                    fields.push(Field::new(name, ty, offset));
                }
                Ok(TypeKind::Struct {
                    fields,
                    packed,
                    pack: None,
                    align: None,
                })
            }
            7 => {
                let fcount = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad union count")?;
                let mut fields = Vec::with_capacity(fcount.min(128));
                for _ in 0..fcount {
                    let name = self.str_idx(table)?;
                    let has_off = self.u8()? != 0;
                    let offset = if has_off { Some(self.uleb()?) } else { None };
                    let ty = self.type_kind(table, depth + 1)?;
                    fields.push(Field::new(name, ty, offset));
                }
                Ok(TypeKind::Union { fields })
            }
            8 => {
                let bits = self.u16_le()?;
                let signed = self.u8()? != 0;
                let vcount = usize::try_from(self.uleb()?).map_err(|_| "ZTSH bad enum count")?;
                let mut variants = Vec::with_capacity(vcount.min(128));
                for _ in 0..vcount {
                    let name = self.str_idx(table)?;
                    let val = self.sleb_zz()?;
                    variants.push((name, val));
                }
                Ok(TypeKind::Enum {
                    bits,
                    signed,
                    variants,
                })
            }
            9 => Ok(TypeKind::Named(self.str_idx(table)?)),
            10 => Ok(TypeKind::Function(self.fn_sig(table, depth)?)),
            other => Err(format!("ZTSH unknown TypeKind tag {other}")),
        }
    }
}

pub fn decode_ztsh_zlib(compressed: &[u8]) -> Result<TypeLibrary, String> {
    let mut decoder = ZlibDecoder::new(compressed);
    let mut raw = Vec::new();
    decoder
        .read_to_end(&mut raw)
        .map_err(|e| format!("ZTSH zlib decode failed: {e}"))?;
    let mut cur = Cursor::new(&raw);
    let magic = raw.get(..4).ok_or("ZTSH missing magic")?;
    if magic != ZTSH_MAGIC {
        return Err("ZTSH bad magic".into());
    }
    cur.pos = 4;
    let ver = cur.u16_le()?;
    if ver != ZTSH_VERSION {
        return Err(format!("ZTSH unsupported version {ver}"));
    }
    let _flags = cur.u16_le()?;
    let str_count = cur.u32_le()? as usize;
    let mut strings = Vec::with_capacity(str_count.min(65536));
    for _ in 0..str_count {
        let len = usize::try_from(cur.uleb()?).map_err(|_| "ZTSH bad string len")?;
        let end = cur.pos.checked_add(len).ok_or("ZTSH string len overflow")?;
        let slice = raw.get(cur.pos..end).ok_or("ZTSH truncated string")?;
        let s = std::str::from_utf8(slice)
            .map_err(|e| format!("ZTSH invalid utf8: {e}"))?
            .to_owned();
        cur.pos = end;
        strings.push(s);
    }
    let mut lib = TypeLibrary::default();
    let def_count = cur.u32_le()? as usize;
    for _ in 0..def_count {
        let name = cur.str_idx(&strings)?;
        let ty = cur.type_kind(&strings, 0)?;
        lib.definitions.insert(name, ty);
    }
    let fn_count = cur.u32_le()? as usize;
    for _ in 0..fn_count {
        let name = cur.str_idx(&strings)?;
        let sig = cur.fn_sig(&strings, 0)?;
        lib.functions.insert(name, sig);
    }
    Ok(lib)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_embedded_shards_decode_cleanly_with_no_dangling_named_types() {
        fn check_ty(ty: &TypeKind, defs: &std::collections::BTreeMap<String, TypeKind>) {
            match ty {
                TypeKind::Pointer(inner) | TypeKind::Array { elem: inner, .. } => {
                    check_ty(inner, defs);
                }
                TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
                    for f in fields {
                        check_ty(&f.ty, defs);
                    }
                }
                TypeKind::Function(sig) => {
                    check_ty(&sig.return_type, defs);
                    for (_, pt) in &sig.params {
                        check_ty(pt, defs);
                    }
                }
                TypeKind::Named(nm) => {
                    assert!(defs.contains_key(nm), "dangling Named type `{nm}`");
                }
                _ => {}
            }
        }

        let mut total_fns = 0usize;
        let mut total_composite = 0usize;
        for shard in EmbeddedShard::ALL {
            let lib = shard.load();
            assert!(!lib.functions.is_empty(), "empty shard {}", shard.name());
            for ty in lib.definitions.values() {
                check_ty(ty, &lib.definitions);
                if matches!(
                    ty,
                    TypeKind::Struct { .. } | TypeKind::Union { .. } | TypeKind::Enum { .. }
                ) {
                    total_composite += 1;
                }
            }
            for sig in lib.functions.values() {
                check_ty(&sig.return_type, &lib.definitions);
                for (_, pt) in &sig.params {
                    check_ty(pt, &lib.definitions);
                }
            }
            total_fns += lib.functions.len();
        }
        assert!(total_fns >= 10_000, "total_fns={total_fns}");
        assert!(
            total_composite >= 1_000,
            "total_composite={total_composite}"
        );
        let ossl = EmbeddedShard::OpenSsl.load();
        assert_eq!(ossl.functions["BIO_printf"].format_arg_index, Some(1));
        assert!(ossl.functions.contains_key("X509_get_issuer_name"));
        assert!(ossl.functions.contains_key("X509_NAME_cmp"));
        assert!(ossl.functions.contains_key("ASN1_INTEGER_cmp"));
    }

    #[test]
    fn shard_selection_is_import_and_content_scoped() {
        let mut pe = Layout::new(
            "PE",
            Architecture::X86_64,
            zeus_core::arch::Endian::Little,
            64,
        );
        pe.libraries.push("KERNEL32.dll".into());
        assert_eq!(
            select_shards_for_layout(&pe, &[]),
            vec![EmbeddedShard::Win32Core]
        );
        pe.libraries.push("USER32.dll".into());
        assert_eq!(
            select_shards_for_layout(&pe, &[]),
            vec![EmbeddedShard::Win32Core, EmbeddedShard::Win32Gui]
        );

        let raw = Layout::new(
            "Raw",
            Architecture::Arm,
            zeus_core::arch::Endian::Little,
            32,
        );
        let auto_blob = b"ECU Dcm_SecurityAccess CanIf_Transmit E2E_P04";
        assert_eq!(
            select_shards_for_layout(&raw, auto_blob),
            vec![EmbeddedShard::AutoEcu]
        );
        let iot_blob = b"FreeRTOS pxCurrentTCB xTaskCreate";
        assert_eq!(
            select_shards_for_layout(&raw, iot_blob),
            vec![EmbeddedShard::IotRtos]
        );
        let unrelated = b"hello world plain data buffer 12345";
        assert!(select_shards_for_layout(&raw, unrelated).is_empty());
    }
}
