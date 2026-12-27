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
    }
}
