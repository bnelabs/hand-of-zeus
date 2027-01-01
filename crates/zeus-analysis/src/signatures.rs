//! Pure-Rust FLIRT-style masked byte-pattern matcher (`.zsig`) and
//! compiler / runtime / packer fingerprinting.

use memchr::memchr_iter;
use serde::{Deserialize, Serialize};
use zeus_core::arch::{Architecture, Layout};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureRule {
    pub name: String,
    pub category: String,
    pub pattern: String,
    pub bytes: Vec<Option<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureHit {
    pub name: String,
    pub category: String,
    pub file_offset: usize,
    pub address: Option<u64>,
    pub length: usize,
    /// The hit maps into a non-executable section (data/rodata). Byte-level
    /// scans cannot know instruction boundaries, so data-region hits are
    /// labelled rather than silently mixed with real code matches (issue #14).
    #[serde(default)]
    pub in_data: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BinaryFingerprint {
    pub languages: Vec<String>,
    pub compilers: Vec<String>,
    pub packers: Vec<String>,
    pub mitigations: Vec<String>,
}

impl SignatureRule {
    /// Parse a space-separated hex pattern with `??` wildcards, e.g. `"55 48 89 E5 ?? ?? 48 83 EC"`.
    pub fn parse(
        name: impl Into<String>,
        category: impl Into<String>,
        pattern: &str,
    ) -> Result<Self, String> {
        let mut bytes = Vec::new();
        for token in pattern.split_whitespace() {
            if token == "??" || token == "?" {
                bytes.push(None);
            } else if token.len() == 2 {
                let value = u8::from_str_radix(token, 16)
                    .map_err(|_| format!("Invalid hex byte `{token}` in signature pattern."))?;
                bytes.push(Some(value));
            } else {
                return Err(format!(
                    "Invalid pattern token `{token}` (expected 2 hex chars or `??`)."
                ));
            }
        }
        if bytes.is_empty() || bytes.iter().all(Option::is_none) {
            return Err("Signature pattern must include at least one concrete byte.".into());
        }
        Ok(Self {
            name: name.into(),
            category: category.into(),
            pattern: pattern.trim().to_owned(),
            bytes,
        })
    }
}

/// Built-in `.zsig` signature database for crypto constants, prologues, formats, runtimes, and packers.
pub fn builtin_signatures() -> Vec<SignatureRule> {
    let defs = [
        // --- Prologues, CFI, Syscalls & Frame Patterns (18) ---
        ("x86_64.sysv_frame_prologue", "prologue", "55 48 89 E5"),
        (
            "x86_64.cet_endbr64_prologue",
            "prologue",
            "F3 0F 1E FA 55 48 89 E5",
        ),
        ("x86_64.cet_endbr64", "prologue", "F3 0F 1E FA"),
        (
            "x86_64.msvc_hotpatch_prologue",
            "prologue",
            "48 89 5C 24 ?? 57 48 83 EC ??",
        ),
        (
            "x86_64.msvc_push_regs_sub_rsp",
            "prologue",
            "40 53 48 83 EC ??",
        ),
        ("x86_64.gcc_push_rbx_sub_rsp", "prologue", "53 48 83 EC ??"),
        ("x86_64.syscall", "syscall", "0F 05"),
        (
            "x86_64.win64_peb_access",
            "prologue",
            "65 48 8B 04 25 60 00 00 00",
        ),
        ("x86.cdecl_frame_prologue", "prologue", "55 89 E5"),
        ("x86.hotpatch_nop_frame", "prologue", "8B FF 55 8B EC"),
        (
            "arm64.stp_fp_lr_prologue",
            "prologue",
            "FD 7B ?? A9 FD ?? 00 91",
        ),
        (
            "arm64.stp_preindex_prologue",
            "prologue",
            "FD 7B BF A9 FD 03 00 91",
        ),
        ("arm64.pacibsp_prologue", "prologue", "7F 23 03 D5"),
        ("arm64.bti_c", "prologue", "5F 24 03 D5"),
        ("arm64.svc_zero", "syscall", "01 00 00 D4"),
        ("arm32.stmfd_fp_lr", "prologue", "?? ?? 2D E9"),
        ("thumb.push_lr_prologue", "prologue", "?? B5"),
        (
            "riscv64.addi_sp_sd_ra",
            "prologue",
            "?? ?? 01 11 ?? ?? ?? E3",
        ),
        ("mips32.addiu_sp_sw_ra", "prologue", "27 BD FF ?? AF BF"),
        // --- Symmetric & Hash Cryptographic Constants (20) ---
        ("crypto.aes_sbox_head", "crypto", "63 7C 77 7B F2 6B 6F C5"),
        (
            "crypto.aes_invsbox_head",
            "crypto",
            "52 09 6A D5 30 36 A5 38",
        ),
        ("crypto.aes_rcon", "crypto", "01 02 04 08 10 20 40 80 1B 36"),
        ("crypto.aes_te0_le", "crypto", "A5 63 63 C6 84 7C 7C F8"),
        (
            "crypto.sha1_iv_le",
            "crypto",
            "01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10",
        ),
        (
            "crypto.sha1_iv_be",
            "crypto",
            "67 45 23 01 EF CD AB 89 98 BA DC FE 10 32 54 76",
        ),
        (
            "crypto.sha256_h0_be",
            "crypto",
            "6A 09 E6 67 BB 67 AE 85 3C 6E F3 72",
        ),
        (
            "crypto.sha256_h0_le",
            "crypto",
            "67 E6 09 6A 85 AE 67 BB 72 F3 6E 3C",
        ),
        ("crypto.sha256_k0_be", "crypto", "42 8A 2F 98 71 37 44 91"),
        ("crypto.sha256_k0_le", "crypto", "98 2F 8A 42 91 44 37 71"),
        ("crypto.sha512_h0_le", "crypto", "08 C9 BC F3 67 E6 09 6A"),
        (
            "crypto.md5_k_le",
            "crypto",
            "78 A4 6A D7 56 B7 C7 E8 DB 70 20 24",
        ),
        (
            "crypto.crc32_ieee_le",
            "crypto",
            "00 00 00 00 96 30 07 77 2C 61 0E EE",
        ),
        ("crypto.crc32_poly_le", "crypto", "20 83 B8 ED"),
        ("crypto.crc32c_poly_le", "crypto", "F6 3B 78 82"),
        (
            "crypto.chacha20_sigma",
            "crypto",
            "65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B",
        ),
        (
            "crypto.salsa20_tau",
            "crypto",
            "65 78 70 61 6E 64 20 31 36 2D 62 79 74 65 20 6B",
        ),
        (
            "crypto.blake2s_iv_le",
            "crypto",
            "67 E6 09 6A 85 AE 67 BB 72 F3 6E 3C 3A F5 4F A5",
        ),
        ("crypto.tea_delta_le", "crypto", "B9 79 37 9E"),
        ("crypto.tea_delta_be", "crypto", "9E 37 79 B9"),
        // Hardware crypto instructions (x86 AES-NI / SHA-NI)
        ("crypto.aesni_aesenc", "crypto", "66 0F 38 DC"),
        ("crypto.aesni_aesenclast", "crypto", "66 0F 38 DD"),
        ("crypto.aesni_aesdec", "crypto", "66 0F 38 DE"),
        ("crypto.aesni_aesdeclast", "crypto", "66 0F 38 DF"),
        ("crypto.aesni_aesimc", "crypto", "66 0F 38 DB"),
        ("crypto.aesni_aeskeygenassist", "crypto", "66 0F 3A DF"),
        ("crypto.shani_sha256rnds2", "crypto", "0F 38 CB"),
        (
            "crypto.blowfish_pi_be",
            "crypto",
            "24 3F 6A 88 85 A3 08 D3 13 19 8A 2E",
        ),
        (
            "crypto.curve25519_p_le",
            "crypto",
            "ED FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
        ),
        // --- 3GPP Telecom & Baseband Crypto Constants (Public Specs) ---
        (
            "crypto.snow3g_sq_sbox",
            "crypto",
            "25 24 73 67 D7 AE 5C 30 A4 EE 6E CB 7D B5 82 DB",
        ),
        (
            "crypto.zuc_s0_sbox",
            "crypto",
            "3E 72 5B 47 CA E0 00 33 04 D1 54 98 09 B9 6D CB",
        ),
        (
            "crypto.zuc_s1_sbox",
            "crypto",
            "55 C2 63 71 3B C8 47 86 9F 3C 83 5B 29 AA FD 77",
        ),
        (
            "crypto.zuc_ek_d_le",
            "crypto",
            "D7 44 BC 26 6B 62 5E 13 89 57 E2 35 35 71 AF 09",
        ),
        (
            "crypto.zuc_ek_d_be",
            "crypto",
            "44 D7 26 BC 62 6B 13 5E 57 89 35 E2 71 35 09 AF",
        ),
        (
            "crypto.kasumi_s7_u8",
            "crypto",
            "36 32 3E 38 16 22 5E 60 26 06 3F 5D 02 12 7B 21",
        ),
        (
            "crypto.kasumi_s7_u16_le",
            "crypto",
            "36 00 32 00 3E 00 38 00 16 00 22 00 5E 00 60 00",
        ),
        (
            "crypto.kasumi_s7_u16_be",
            "crypto",
            "00 36 00 32 00 3E 00 38 00 16 00 22 00 5E 00 60",
        ),
        (
            "crypto.kasumi_s9_u16_le",
            "crypto",
            "A7 00 EF 00 A1 00 7B 01 87 01 4E 01 09 00 52 01",
        ),
        (
            "crypto.kasumi_s9_u16_be",
            "crypto",
            "00 A7 00 EF 00 A1 01 7B 01 87 01 4E 00 09 01 52",
        ),
        // --- AUTOSAR E2E CRC Lookup Tables (Public Specs) ---
        (
            "crypto.autosar_crc8_sae_j1850",
            "crypto",
            "00 1D 3A 27 74 69 4E 53 E8 F5 D2 CF 9C 81 A6 BB",
        ),
        (
            "crypto.autosar_crc8h2f",
            "crypto",
            "00 2F 5E 71 BC 93 E2 CD 57 78 09 26 EB C4 B5 9A",
        ),
        (
            "crypto.autosar_crc16_ccitt_le",
            "crypto",
            "00 00 21 10 42 20 63 30 84 40 A5 50 C6 60 E7 70",
        ),
        (
            "crypto.autosar_crc16_ccitt_be",
            "crypto",
            "00 00 10 21 20 42 30 63 40 84 50 A5 60 C6 70 E7",
        ),
        (
            "crypto.autosar_crc32p4_le",
            "crypto",
            "00 00 00 00 F5 0F 85 30 EA 1F 0A 61 1F 10 8F 51",
        ),
        (
            "crypto.autosar_crc32p4_be",
            "crypto",
            "00 00 00 00 30 85 0F F5 61 0A 1F EA 51 8F 10 1F",
        ),
        (
            "crypto.autosar_crc64_ecma_le",
            "crypto",
            "00 00 00 00 00 00 00 00 93 36 EA A9 EB E1 F0 42",
        ),
        (
            "crypto.autosar_crc64_ecma_be",
            "crypto",
            "00 00 00 00 00 00 00 00 42 F0 E1 EB A9 EA 36 93",
        ),
        (
            "crypto.autosar_crc64_ecma_ref_le",
            "crypto",
            "00 00 00 00 00 00 00 00 6F 5F A7 03 BE 4C 2E B3",
        ),
        (
            "crypto.autosar_crc64_ecma_ref_be",
            "crypto",
            "00 00 00 00 00 00 00 00 B3 2E 4C BE 03 A7 5F 6F",
        ),
        // --- Compression, Archive & Filesystem Signatures (16) ---
        ("format.gzip_deflate", "compression", "1F 8B 08"),
        ("format.zlib_default", "compression", "78 9C"),
        ("format.zlib_best", "compression", "78 DA"),
        ("format.zstd_frame", "compression", "28 B5 2F FD"),
        ("format.lz4_frame", "compression", "04 22 4D 18"),
        ("format.xz_stream", "compression", "FD 37 7A 58 5A 00"),
        (
            "format.bzip2_stream",
            "compression",
            "42 5A 68 ?? 31 41 59 26 53 59",
        ),
        ("format.squashfs_le", "filesystem", "68 73 71 73"),
        ("format.cramfs_magic", "filesystem", "45 3D CD 28"),
        (
            "format.romfs_magic",
            "filesystem",
            "2D 72 6F 6D 31 66 73 2D",
        ),
        ("format.jffs2_dirent_le", "filesystem", "85 19 01 E0"),
        (
            "format.android_bootimg",
            "firmware",
            "41 4E 44 52 4F 49 44 21",
        ),
        ("format.android_sparse", "firmware", "3A FF 26 ED"),
        ("format.ubi_ec_header", "filesystem", "55 42 49 23"),
        (
            "format.sqlite3_header",
            "database",
            "53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00",
        ),
        (
            "format.pem_begin",
            "certificate",
            "2D 2D 2D 2D 2D 42 45 47 49 4E 20",
        ),
        ("format.der_seq_oid", "certificate", "30 82 ?? ?? 30 82"),
        // --- Packers, Bundlers & Runtime Markers (14) ---
        ("packer.upx_magic", "packer", "55 50 58 21"),
        (
            "packer.pyinstaller_cookie",
            "packer",
            "4D 45 49 0C 0B 0A 0B 0E",
        ),
        ("packer.mpress_marker", "packer", "4D 50 52 45 53 53"),
        ("packer.aspack_section", "packer", "2E 61 73 70 61 63 6B"),
        ("packer.nuitka_marker", "packer", "4E 75 69 74 6B 61"),
        (
            "runtime.go_buildinfo",
            "runtime",
            "FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A",
        ),
        (
            "runtime.rust_panic_core",
            "runtime",
            "63 6F 72 65 3A 3A 70 61 6E 69 63 6B 69 6E 67",
        ),
        (
            "runtime.objc_msgsend",
            "runtime",
            "6F 62 6A 63 5F 6D 73 67 53 65 6E 64",
        ),
        (
            "runtime.swift_alloc",
            "runtime",
            "73 77 69 66 74 5F 61 6C 6C 6F 63 4F 62 6A 65 63 74",
        ),
        ("runtime.dotnet_bsjb", "runtime", "42 53 4A 42"),
        (
            "runtime.hermes_bytecode",
            "runtime",
            "C6 1F BC 03 C1 03 19 1F",
        ),
        (
            "runtime.electron_asar",
            "runtime",
            "7B 22 66 69 6C 65 73 22 3A 7B",
        ),
        ("runtime.macho_64_le", "executable", "CF FA ED FE"),
        ("runtime.elf_header", "executable", "7F 45 4C 46"),
    ];
    defs.into_iter()
        .filter_map(|(name, cat, pat)| SignatureRule::parse(name, cat, pat).ok())
        .collect()
}

/// Whether a name-prefixed signature family applies to `arch`. Untagged
/// families (crypto/runtime/executable constants) apply everywhere; the
/// prefix rules keep e.g. the Thumb prologue pack out of a pure x86-64
/// report (issue #14).
fn rule_matches_arch(name: &str, arch: Architecture) -> bool {
    match name.split('.').next().unwrap_or("") {
        "x86_64" => matches!(arch, Architecture::X86_64),
        "x86" => matches!(arch, Architecture::X86),
        "arm64" => matches!(arch, Architecture::Arm64),
        // arm32/thumb byte patterns also appear in mixed ARM images.
        "arm32" | "arm" | "thumb" => matches!(arch, Architecture::Arm | Architecture::Thumb),
        "riscv64" => matches!(arch, Architecture::RiscV64),
        "riscv32" => matches!(arch, Architecture::RiscV32),
        "mips32" => matches!(arch, Architecture::Mips32),
        "mips64" => matches!(arch, Architecture::Mips64),
        _ => true,
    }
}

/// Scan `bytes` for all occurrences of `rules` (bounded to `max_hits` total hits).
pub fn scan_signatures(
    bytes: &[u8],
    layout: Option<&Layout>,
    rules: &[SignatureRule],
    max_hits: usize,
) -> Vec<SignatureHit> {
    let mut hits = Vec::new();
    for rule in rules {
        if hits.len() >= max_hits {
            break;
        }
        if let Some(l) = layout
            && !rule_matches_arch(&rule.name, l.architecture)
        {
            continue;
        }
        let Some((anchor_pos, anchor_byte)) = rule
            .bytes
            .iter()
            .enumerate()
            .find_map(|(idx, b)| b.map(|v| (idx, v)))
        else {
            continue;
        };
        let pat_len = rule.bytes.len();
        if bytes.len() < pat_len {
            continue;
        }
        for found in memchr_iter(anchor_byte, bytes) {
            if found < anchor_pos {
                continue;
            }
            let start = found - anchor_pos;
            if start + pat_len > bytes.len() {
                break;
            }
            let matched = rule
                .bytes
                .iter()
                .enumerate()
                .all(|(i, expected)| expected.is_none_or(|b| bytes[start + i] == b));
            if matched {
                let address = layout.and_then(|l| l.address_at(start));
                let in_data = layout.is_some_and(|l| {
                    address.is_some_and(|addr| {
                        l.section(addr).is_some_and(|section| !section.executable)
                    })
                });
                hits.push(SignatureHit {
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    file_offset: start,
                    address,
                    length: pat_len,
                    in_data,
                });
                if hits.len() >= max_hits {
                    break;
                }
            }
        }
    }
    hits.sort_by_key(|h| (h.file_offset, h.name.clone()));
    hits
}

/// Fingerprint source language, toolchain, packer, and basic hardening indicators.
pub fn fingerprint_binary(bytes: &[u8], layout: &Layout) -> BinaryFingerprint {
    let mut fp = BinaryFingerprint::default();
    let has_section = |needle: &str| layout.sections.iter().any(|s| s.name.contains(needle));
    let has_symbol = |needle: &str| layout.symbols.iter().any(|s| s.name.contains(needle));
    // Scan only loadable / non-debug regions so huge unstripped `.debug_*` mmap pages stay untouched.
    let scan_slices: Vec<&[u8]> = if layout.sections.is_empty() {
        vec![&bytes[..bytes.len().min(8 * 1024 * 1024)]]
    } else {
        let mut slices = Vec::new();
        let hdr_len = bytes.len().min(64 * 1024);
        if hdr_len > 0 {
            slices.push(&bytes[..hdr_len]);
        }
        let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
        for sec in &layout.sections {
            if sec.name.starts_with(".debug") || sec.name.starts_with("__debug") {
                continue;
            }
            let sb = sec.bytes(payload);
            if !sb.is_empty() {
                slices.push(&sb[..sb.len().min(4 * 1024 * 1024)]);
            }
        }
        slices
    };
    let has_bytes = |needle: &[u8]| {
        scan_slices
            .iter()
            .any(|s| memchr::memmem::find(s, needle).is_some())
    };

    // Languages & runtimes
    if has_section(".rustc")
        || has_symbol("rust_begin_unwind")
        || has_bytes(b"core::panicking")
        || has_bytes(b"rustc/")
    {
        fp.languages.push("Rust".into());
    }
    if has_section("gopclntab") || has_bytes(b"Go buildinfo") || has_bytes(b"go.buildid") {
        fp.languages.push("Go".into());
    }
    if has_section("swift5_") || has_symbol("swift_allocObject") {
        fp.languages.push("Swift".into());
    }
    if has_section("objc_") || has_symbol("objc_msgSend") {
        fp.languages.push("Objective-C".into());
    }
    if layout
        .symbols
        .iter()
        .any(|s| s.name.starts_with("_Z") || s.name.starts_with("__Z") || s.name.starts_with('?'))
    {
        fp.languages.push("C++".into());
    }
    if fp.languages.is_empty() && layout.bits > 0 {
        fp.languages.push("C / Native".into());
    }

    // Compilers
    if has_bytes(b"Apple clang") || has_bytes(b"clang version") {
        fp.compilers.push("Clang / LLVM".into());
    }
    if has_bytes(b"GCC: (") {
        fp.compilers.push("GCC".into());
    }
    if has_bytes(b"Rich") && layout.format == "PE" {
        fp.compilers.push("MSVC (Rich header)".into());
    }

    // Packers & bundlers
    if has_section("UPX") || has_bytes(b"UPX!") {
        fp.packers.push("UPX".into());
    }
    if has_bytes(b"MEI\x0c\x0b\x0a\x0b\x0e") {
        fp.packers.push("PyInstaller".into());
    }

    // Hardening indicators — evidence-backed (issue #26): format-declared
    // notes/flags first, byte patterns only as a labelled last resort.
    let endbr64 = has_bytes(&[0xf3, 0x0f, 0x1e, 0xfa]);
    let paciasp = has_bytes(&[0x7f, 0x23, 0x03, 0xd5]);
    fp.mitigations
        .extend(crate::mitigations::detect_mitigations(
            layout,
            has_symbol("__stack_chk_fail") || has_symbol("__security_check_cookie"),
            endbr64,
            paciasp,
        ));
    if layout
        .sections
        .iter()
        .all(|s| !(s.executable && s.writable))
        && layout.sections.iter().any(|s| s.executable)
    {
        fp.mitigations.push("W^X Segments".into());
    }

    fp
}

/// An unnamed function identified via a direct cross-reference to a high-specificity
/// anchor string or public cryptographic/CRC constant table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IdentifiedFunction {
    pub address: u64,
    pub current_name: String,
    pub suggested_name: String,
    /// Strictly `"anchor_string"` or `"crypto_constant"`.
    pub origin: String,
    /// Domain family: `"iot_rtos"`, `"telco_net"`, `"auto_ecu"`, or `"crypto"`.
    pub domain: String,
    pub evidence: String,
    pub evidence_address: u64,
}

const ANCHOR_STRING_RULES: &[(&str, &str, &str)] = &[
    // IoT / RTOS
    ("xTaskCreate", "xTaskCreate", "iot_rtos"),
    ("xQueueGenericSend", "xQueueGenericSend", "iot_rtos"),
    ("vTaskStartScheduler", "vTaskStartScheduler", "iot_rtos"),
    (
        "vApplicationStackOverflowHook",
        "vApplicationStackOverflowHook",
        "iot_rtos",
    ),
    ("FreeRTOS", "freertos_assert", "iot_rtos"),
    ("k_thread_create", "k_thread_create", "iot_rtos"),
    ("k_panic", "k_panic", "iot_rtos"),
    ("LWIP_ASSERT", "lwip_assert_handler", "iot_rtos"),
    ("mbedtls_aes_crypt", "mbedtls_aes_crypt_cbc", "iot_rtos"),
    ("mbedtls_ssl_handshake", "mbedtls_ssl_handshake", "iot_rtos"),
    (
        "mbedtls_x509_crt_parse",
        "mbedtls_x509_crt_parse",
        "iot_rtos",
    ),
    ("TEE_OpenTASession", "TEE_OpenTASession", "iot_rtos"),
    ("TEE_InvokeTACommand", "TEE_InvokeTACommand", "iot_rtos"),
    ("esp_wifi_init", "esp_wifi_init", "iot_rtos"),
    ("esp_wifi_start", "esp_wifi_start", "iot_rtos"),
    ("nvs_flash_init", "nvs_flash_init", "iot_rtos"),
    // Telecom / OpenWrt / Baseband
    ("ubus_connect", "ubus_connect", "telco_net"),
    ("ubus_invoke", "ubus_invoke", "telco_net"),
    ("uci_alloc_context", "uci_alloc_context", "telco_net"),
    ("dropbear_exit", "dropbear_exit", "telco_net"),
    ("dropbear_log", "dropbear_log", "telco_net"),
    (
        "qmi_client_send_msg_sync",
        "qmi_client_send_msg_sync",
        "telco_net",
    ),
    ("snow3g_", "snow3g_init", "telco_net"),
    ("zuc_eea3", "zuc_eea3", "telco_net"),
    // Automotive ECU / SDV / QNX
    ("Dcm_SecurityAccess", "Dcm_SecurityAccess", "auto_ecu"),
    ("Dcm_SetNegResponse", "Dcm_SetNegResponse", "auto_ecu"),
    ("CanIf_Transmit", "CanIf_Transmit", "auto_ecu"),
    ("CanIf_RxIndication", "CanIf_RxIndication", "auto_ecu"),
    ("PduR_ComTransmit", "PduR_ComTransmit", "auto_ecu"),
    ("Dem_ReportErrorStatus", "Dem_ReportErrorStatus", "auto_ecu"),
    ("NvM_ReadBlock", "NvM_ReadBlock", "auto_ecu"),
    ("NvM_WriteBlock", "NvM_WriteBlock", "auto_ecu"),
    ("E2E_P01Protect", "E2E_P01Protect", "auto_ecu"),
    ("E2E_P04Protect", "E2E_P04Protect", "auto_ecu"),
    ("E2E_P04Check", "E2E_P04Check", "auto_ecu"),
    ("DoIP_IfTransmit", "DoIP_IfTransmit", "auto_ecu"),
    ("SOME/IP", "someip_dispatch", "auto_ecu"),
    ("MsgSend", "MsgSend", "auto_ecu"),
    ("ChannelCreate", "ChannelCreate", "auto_ecu"),
    ("ConnectAttach", "ConnectAttach", "auto_ecu"),
    ("procmgr_ability", "procmgr_ability", "auto_ecu"),
];

fn crypto_rule_mapping(rule_name: &str) -> Option<(&'static str, &'static str)> {
    match rule_name {
        "crypto.snow3g_sq_sbox" => Some(("snow3g_generate_keystream", "telco_net")),
        "crypto.zuc_s0_sbox" | "crypto.zuc_s1_sbox" | "crypto.zuc_ek_d_le"
        | "crypto.zuc_ek_d_be" => Some(("zuc_generate_keystream", "telco_net")),
        "crypto.kasumi_s7_u8"
        | "crypto.kasumi_s7_u16_le"
        | "crypto.kasumi_s7_u16_be"
        | "crypto.kasumi_s9_u16_le"
        | "crypto.kasumi_s9_u16_be" => Some(("kasumi_f8", "telco_net")),
        "crypto.autosar_crc8_sae_j1850" => Some(("Crc_CalculateCRC8", "auto_ecu")),
        "crypto.autosar_crc8h2f" => Some(("Crc_CalculateCRC8H2F", "auto_ecu")),
        "crypto.autosar_crc16_ccitt_le" | "crypto.autosar_crc16_ccitt_be" => {
            Some(("Crc_CalculateCRC16", "auto_ecu"))
        }
        "crypto.autosar_crc32p4_le" | "crypto.autosar_crc32p4_be" => {
            Some(("Crc_CalculateCRC32P4", "auto_ecu"))
        }
        "crypto.autosar_crc64_ecma_le"
        | "crypto.autosar_crc64_ecma_be"
        | "crypto.autosar_crc64_ecma_ref_le"
        | "crypto.autosar_crc64_ecma_ref_be" => Some(("Crc_CalculateCRC64", "auto_ecu")),
        "crypto.aes_sbox_head" => Some(("aes_crypt_block", "crypto")),
        "crypto.sha256_h0_be"
        | "crypto.sha256_h0_le"
        | "crypto.sha256_k0_be"
        | "crypto.sha256_k0_le" => Some(("sha256_transform", "crypto")),
        "crypto.chacha20_sigma" => Some(("chacha20_block", "crypto")),
        "crypto.crc32_ieee_le" => Some(("crc32_ieee", "crypto")),
        _ => None,
    }
}

fn is_unnamed_fn_name(name: &str) -> bool {
    name.starts_with("sub_")
        || name.starts_with("fn_")
        || name.starts_with("func_")
        || name.starts_with("FUN_")
}

/// ISA-independently identify unnamed functions via direct code->data xrefs to
/// high-specificity anchor strings (`origin: "anchor_string"`) or cryptographic/CRC
/// constant tables (`origin: "crypto_constant"`).
pub fn identify_functions_by_anchors_and_crypto(
    analysis: &crate::analysis::Analysis,
    hits: &[SignatureHit],
) -> Vec<IdentifiedFunction> {
    let mut crypto_ranges: Vec<(u64, u64, &str, &'static str, &'static str)> = Vec::new();
    for hit in hits {
        if hit.category != "crypto" {
            continue;
        }
        if let (Some(addr), Some((suggested, domain))) =
            (hit.address, crypto_rule_mapping(&hit.name))
        {
            // Match the table start or offsets within the matched signature length (minimum 16 B)
            // so adjacent small tables in .rodata do not cross-match unrelated functions.
            let span = (hit.length as u64).max(16);
            crypto_ranges.push((
                addr,
                addr.saturating_add(span),
                &hit.name,
                suggested,
                domain,
            ));
        }
    }

    let mut anchor_vas: Vec<(u64, &'static str, &'static str, &str)> = Vec::new();
    for s in &analysis.strings {
        for &(needle, suggested, domain) in ANCHOR_STRING_RULES {
            if s.text.contains(needle) {
                anchor_vas.push((s.address, suggested, domain, s.text.as_str()));
                break;
            }
        }
    }
    if crypto_ranges.is_empty() && anchor_vas.is_empty() {
        return Vec::new();
    }

    let anchor_map: std::collections::HashMap<u64, (&'static str, &'static str, &str)> = anchor_vas
        .into_iter()
        .map(|(va, sug, dom, txt)| (va, (sug, dom, txt)))
        .collect();

    let mut out = Vec::new();
    for func in &analysis.functions {
        if !is_unnamed_fn_name(&func.name) || func.end <= func.start {
            continue;
        }
        let Ok(refs) = analysis.query_references(false, func.start..=func.end.saturating_sub(1))
        else {
            continue;
        };
        let mut best_crypto: Option<IdentifiedFunction> = None;
        let mut best_anchor: Option<IdentifiedFunction> = None;
        for r in refs.iter() {
            let tgt = r.to;
            if best_crypto.is_none()
                && let Some(&(start, _, rule, suggested, domain)) = crypto_ranges
                    .iter()
                    .find(|&&(s, e, _, _, _)| tgt >= s && tgt < e)
            {
                best_crypto = Some(IdentifiedFunction {
                    address: func.start,
                    current_name: func.name.clone(),
                    suggested_name: suggested.to_owned(),
                    origin: "crypto_constant".to_owned(),
                    domain: domain.to_owned(),
                    evidence: rule.to_owned(),
                    evidence_address: start,
                });
            }
            if best_anchor.is_none()
                && let Some(&(suggested, domain, txt)) = anchor_map.get(&tgt)
            {
                let snippet: String = txt.chars().take(96).collect();
                best_anchor = Some(IdentifiedFunction {
                    address: func.start,
                    current_name: func.name.clone(),
                    suggested_name: suggested.to_owned(),
                    origin: "anchor_string".to_owned(),
                    domain: domain.to_owned(),
                    evidence: snippet,
                    evidence_address: tgt,
                });
            }
            if best_crypto.is_some() && best_anchor.is_some() {
                break;
            }
        }
        if let Some(id) = best_crypto.or(best_anchor) {
            out.push(id);
        }
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HardwareCryptoHit {
    pub algorithm: String,
    pub instruction: String,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

/// Scan decoded instructions across analyzed functions for hardware crypto ISA extensions
/// (x86 AES-NI/VAES, x86 SHA-NI, and ARMv8 Cryptography Extensions).
pub fn detect_hardware_crypto(analysis: &crate::analysis::Analysis) -> Vec<HardwareCryptoHit> {
    let mut hits = Vec::new();
    let max_funcs = analysis.functions.len().min(4096);
    for func in analysis.functions.iter().take(max_funcs) {
        if func.end <= func.start {
            continue;
        }
        let rows = analysis.decode_range(func.start, func.end);
        for row in rows.iter() {
            let mnem = row.mnemonic.trim().to_ascii_lowercase();
            let algo = match mnem.as_str() {
                "aesenc" | "aesenclast" | "aesdec" | "aesdeclast" | "aesimc"
                | "aeskeygenassist" | "vaesenc" | "vaesenclast" | "vaesdec" | "vaesdeclast"
                | "vaesimc" => Some("AES-NI"),
                "sha256rnds2" | "sha256msg1" | "sha256msg2" | "sha1rnds4" | "sha1nexte"
                | "sha1msg1" | "sha1msg2" => Some("SHA-NI"),
                "aese" | "aesd" | "aesmc" => Some("ARMv8-AES"),
                "sha256h" | "sha256h2" | "sha256su0" | "sha256su1" | "sha1c" | "sha1p"
                | "sha1m" | "sha1h" => Some("ARMv8-SHA"),
                _ => None,
            };
            if let Some(algorithm) = algo {
                hits.push(HardwareCryptoHit {
                    algorithm: algorithm.to_owned(),
                    instruction: mnem,
                    address: row.address,
                    function: Some(func.name.clone()),
                });
                if hits.len() >= 256 {
                    return hits;
                }
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_zsig_matches_wildcards_with_exact_offsets() {
        let rule = SignatureRule::parse("demo.sig", "test", "55 ?? 89 E5").unwrap();
        let data = [0x00, 0x55, 0x48, 0x89, 0xE5, 0xC3, 0x55, 0x99, 0x89, 0xE5];
        let hits = scan_signatures(&data, None, &[rule], 16);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].file_offset, 1);
        assert_eq!(hits[1].file_offset, 6);
    }

    #[test]
    fn signature_families_are_scoped_to_the_target_architecture() {
        use zeus_core::arch::{Architecture, Endian};
        let rules = builtin_signatures();
        let thumb = rules
            .iter()
            .find(|r| r.name == "thumb.push_lr_prologue")
            .unwrap()
            .clone();
        // "?? B5" matches anywhere in an ARM/Thumb image ...
        let data = [0x00u8, 0xB5, 0x00];
        let arm = Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
        let hits = scan_signatures(&data, Some(&arm), std::slice::from_ref(&thumb), 16);
        assert_eq!(hits.len(), 1);
        // ... but never in a pure x86-64 report (issue #14).
        let x64 = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        let hits = scan_signatures(&data, Some(&x64), std::slice::from_ref(&thumb), 16);
        assert!(hits.is_empty(), "{hits:?}");
        // Untagged families (crypto constants) stay architecture-agnostic.
        let aes = rules
            .iter()
            .find(|r| r.name == "crypto.aes_sbox_head")
            .unwrap()
            .clone();
        let aes_data: Vec<u8> = [0x63u8, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5].to_vec();
        let hits = scan_signatures(&aes_data, Some(&x64), &[aes], 16);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].in_data, "no sections -> unlabelled");
    }

    #[test]
    fn builtin_signature_database_exceeds_60_unique_valid_rules() {
        let sigs = builtin_signatures();
        assert!(sigs.len() >= 60, "got only {} signatures", sigs.len());
        let names: std::collections::BTreeSet<&str> =
            sigs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names.len(), sigs.len());
        for required in [
            "crypto.snow3g_sq_sbox",
            "crypto.zuc_s0_sbox",
            "crypto.zuc_s1_sbox",
            "crypto.kasumi_s7_u8",
            "crypto.autosar_crc8_sae_j1850",
            "crypto.autosar_crc8h2f",
            "crypto.autosar_crc16_ccitt_le",
            "crypto.autosar_crc32p4_le",
            "crypto.autosar_crc64_ecma_le",
        ] {
            assert!(names.contains(required), "missing rule {required}");
        }
    }
}
