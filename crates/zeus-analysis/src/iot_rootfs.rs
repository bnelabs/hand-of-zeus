#![forbid(unsafe_code)]

//! Whole-rootfs Linux embedded multi-binary indexer & ELF hardening auditor.
//!
//! Indexes unpacked SquashFS/UBIFS/ext4 trees into a single `.zeusdb` (`redb`),
//! recovering SysV/`procd` `/etc/init.d/*`, `rcS`, `inittab`, `systemd` units,
//! UCI/ubus/rpcd configs, `uhttpd`/`lighttpd`/`nginx` endpoints, service-to-binary
//! mappings, and per-ELF hardening posture (`NX`, `PIE`, `RELRO`, canary, FORTIFY,
//! setuid/setgid) by streaming one ELF header/dynamic table at a time (`< 50 MiB` RSS).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use zeus_core::db::{ProjectMeta, ZeusDb};
use zeus_core::sha256_hex;

const SCHEMA_TAG: &str = "zeus.iot.rootfs.v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElfHardeningPosture {
    pub path: String,
    pub architecture: String,
    pub bits: u8,
    pub endian: String,
    pub elf_type: String,
    pub nx: String,
    pub pie: String,
    pub relro: String,
    pub canary: String,
    pub fortify: String,
    pub setuid: bool,
    pub setgid: bool,
    pub mode_octal: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub needed: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsIpcEdge {
    pub kind: String,
    pub channel: String,
    pub producer: String,
    pub consumer: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsServiceEntry {
    pub name: String,
    pub kind: String,
    pub source_file: String,
    pub command: String,
    pub resolved_binary: Option<String>,
    pub user: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsWebEndpoint {
    pub server: String,
    pub config_file: String,
    pub listens: Vec<String>,
    pub document_root: Option<String>,
    pub prefixes: Vec<String>,
    pub target_binaries: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsUciPackage {
    pub package: String,
    pub config_file: String,
    pub sections: BTreeMap<String, Vec<(String, String)>>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsUbusEntry {
    pub name: String,
    pub kind: String,
    pub source_file: String,
    pub objects: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootfsIndexSummary {
    pub schema: String,
    pub firmware_name: String,
    pub rootfs_path: String,
    pub db_path: String,
    pub total_files_scanned: usize,
    pub elf_count: usize,
    pub service_count: usize,
    pub uci_package_count: usize,
    pub ubus_entry_count: usize,
    pub web_endpoint_count: usize,
    #[serde(default)]
    pub ipc_edge_count: usize,
    pub setuid_count: usize,
    pub hardening_stats: RootfsHardeningStats,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootfsHardeningStats {
    pub nx_enabled: usize,
    pub nx_disabled: usize,
    pub pie_enabled: usize,
    pub no_pie: usize,
    pub relro_full: usize,
    pub relro_partial: usize,
    pub relro_none: usize,
    pub canary_enabled: usize,
    pub no_canary: usize,
    pub fortify_enabled: usize,
}

#[derive(Clone, Debug, Default)]
pub struct RootfsQuery {
    pub kind: String,
    pub search: Option<String>,
    pub filter: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

fn rel_posix(root: &Path, full: &Path) -> String {
    let rel = full.strip_prefix(root).unwrap_or(full);
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        "/".into()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn normalize_virtual_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .split_whitespace()
        .next()?;
    if trimmed.is_empty() {
        return None;
    }
    let mut stack = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            seg => stack.push(seg),
        }
    }
    Some(format!("/{}", stack.join("/")))
}

fn extract_binary_token(cmd: &str, elf_paths: &BTreeSet<String>) -> Option<String> {
    let cleaned = cmd
        .replace("${PROG}", "")
        .replace("$PROG", "")
        .replace('`', " ");
    for tok in cleaned.split_whitespace() {
        let tok = tok.trim_matches(|c| matches!(c, '\'' | '"' | ';' | ','));
        if tok.starts_with('-') || tok.is_empty() {
            continue;
        }
        if tok.starts_with('/')
            && let Some(norm) = normalize_virtual_path(tok)
        {
            if elf_paths.contains(&norm) {
                return Some(norm);
            }
            if let Some(base) = norm.rsplit('/').next()
                && let Some(found) = elf_paths
                    .iter()
                    .find(|p| p.rsplit('/').next() == Some(base))
            {
                return Some(found.clone());
            }
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if base.len() >= 2
            && !matches!(
                base,
                "sh" | "ash" | "bash" | "env" | "exec" | "command" | "procd_set_param"
            )
            && let Some(found) = elf_paths
                .iter()
                .find(|p| p.rsplit('/').next() == Some(base))
        {
            return Some(found.clone());
        }
    }
    None
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    })
}

fn read_at_bounded(file: &mut File, offset: u64, len: usize, cap: usize) -> Option<Vec<u8>> {
    if len == 0 || len > cap {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn elf_machine_name(e_machine: u16) -> &'static str {
    match e_machine {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        40 => "ARM",
        62 => "x86_64",
        183 => "AArch64",
        243 => "RISC-V",
        94 => "Xtensa",
        _ => "UnknownELF",
    }
}

fn classify_hardening_sym(s: &str, has_canary: &mut bool, has_fortify: &mut bool) {
    if s == "__stack_chk_fail"
        || s == "__stack_chk_guard"
        || s == "__stack_chk_fail_local"
        || s.starts_with("__stack_chk_fail@")
    {
        *has_canary = true;
    }
    if s.starts_with("__")
        && (s.contains("_chk@") || s.ends_with("_chk"))
        && !s.contains("stack_chk")
    {
        *has_fortify = true;
    }
}

fn scan_elf_symbols_for_hardening(dynstr: &[u8]) -> (bool, bool) {
    let mut has_canary = false;
    let mut has_fortify = false;
    for sym in dynstr.split(|&b| b == 0) {
        if sym.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(sym);
        classify_hardening_sym(&s, &mut has_canary, &mut has_fortify);
        if has_canary && has_fortify {
            break;
        }
    }
    (has_canary, has_fortify)
}

fn cstr_from_tab(tab: &[u8], off: usize) -> Option<String> {
    let slice = tab.get(off..)?;
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if nul == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
}

fn va_to_file_off(loads: &[(u64, u64, u64)], va: u64) -> Option<u64> {
    loads.iter().find_map(|&(vaddr, off, filesz)| {
        let end = vaddr.saturating_add(filesz);
        (va >= vaddr && va < end).then(|| off.saturating_add(va - vaddr))
    })
}

fn audit_elf_streaming(
    root: &Path,
    path: &Path,
    file_size: u64,
    mode_bits: u32,
) -> Option<ElfHardeningPosture> {
    let mut file = File::open(path).ok()?;
    let mut ehdr = [0u8; 64];
    let n = file.read(&mut ehdr).ok()?;
    if n < 52 || &ehdr[0..4] != b"\x7fELF" {
        return None;
    }
    let class = ehdr[4];
    let data = ehdr[5];
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    if is_64 && n < 64 {
        return None;
    }

    let e_type = read_u16(&ehdr, 16, le)?;
    let e_machine = read_u16(&ehdr, 18, le)?;
    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is_64 {
        (
            read_u64(&ehdr, 32, le)?,
            read_u64(&ehdr, 40, le)?,
            read_u16(&ehdr, 54, le)? as usize,
            read_u16(&ehdr, 56, le)? as usize,
            read_u16(&ehdr, 58, le)? as usize,
            read_u16(&ehdr, 60, le)? as usize,
        )
    } else {
        (
            u64::from(read_u32(&ehdr, 28, le)?),
            u64::from(read_u32(&ehdr, 32, le)?),
            read_u16(&ehdr, 42, le)? as usize,
            read_u16(&ehdr, 44, le)? as usize,
            read_u16(&ehdr, 46, le)? as usize,
            read_u16(&ehdr, 48, le)? as usize,
        )
    };

    let mut has_interp = false;
    let mut gnu_stack_flags: Option<u32> = None;
    let mut has_relro = false;
    let mut pt_dynamic: Option<(u64, u64)> = None;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();

    if e_phoff > 0
        && e_phnum > 0
        && e_phnum <= 256
        && (e_phentsize == 32 || e_phentsize == 56)
        && let Some(phdrs) = read_at_bounded(&mut file, e_phoff, e_phnum * e_phentsize, 64 * 1024)
    {
        for i in 0..e_phnum {
            let p = &phdrs[i * e_phentsize..(i + 1) * e_phentsize];
            let p_type = read_u32(p, 0, le).unwrap_or(0);
            let (p_offset, p_vaddr, p_filesz, p_flags) = if is_64 {
                (
                    read_u64(p, 8, le).unwrap_or(0),
                    read_u64(p, 16, le).unwrap_or(0),
                    read_u64(p, 32, le).unwrap_or(0),
                    read_u32(p, 4, le).unwrap_or(0),
                )
            } else {
                (
                    u64::from(read_u32(p, 4, le).unwrap_or(0)),
                    u64::from(read_u32(p, 8, le).unwrap_or(0)),
                    u64::from(read_u32(p, 16, le).unwrap_or(0)),
                    read_u32(p, 24, le).unwrap_or(0),
                )
            };
            match p_type {
                1 => loads.push((p_vaddr, p_offset, p_filesz)), // PT_LOAD
                3 => has_interp = true,                         // PT_INTERP
                2 => pt_dynamic = Some((p_offset, p_filesz)),   // PT_DYNAMIC
                0x6474_E551 => gnu_stack_flags = Some(p_flags), // PT_GNU_STACK
                0x6474_E552 => has_relro = true,                // PT_GNU_RELRO
                _ => {}
            }
        }
    }

    let mut bind_now = false;
    let mut df1_pie = false;
    let mut needed_offs: Vec<usize> = Vec::new();
    let mut hash_va: Option<u64> = None;
    let mut strtab_va: Option<u64> = None;
    let mut symtab_va: Option<u64> = None;
    let mut strsz: Option<usize> = None;
    let mut syment: Option<usize> = None;
    let mut gnu_hash_va: Option<u64> = None;
    let mut mips_symtabno: Option<usize> = None;

    if let Some((dyn_off, dyn_sz)) = pt_dynamic
        && let Some(dyn_bytes) = read_at_bounded(&mut file, dyn_off, dyn_sz as usize, 512 * 1024)
    {
        let esz = if is_64 { 16 } else { 8 };
        for chunk in dyn_bytes.chunks_exact(esz) {
            let (tag, val) = if is_64 {
                (
                    read_u64(chunk, 0, le).unwrap_or(0),
                    read_u64(chunk, 8, le).unwrap_or(0),
                )
            } else {
                (
                    u64::from(read_u32(chunk, 0, le).unwrap_or(0)),
                    u64::from(read_u32(chunk, 4, le).unwrap_or(0)),
                )
            };
            match tag {
                0 => break, // DT_NULL
                1 => {
                    if let Ok(off) = usize::try_from(val) {
                        needed_offs.push(off);
                    }
                }
                4 => hash_va = (val != 0).then_some(val),
                5 => strtab_va = (val != 0).then_some(val),
                6 => symtab_va = (val != 0).then_some(val),
                10 => {
                    strsz = usize::try_from(val)
                        .ok()
                        .filter(|&n| n > 0 && n <= 4 * 1024 * 1024)
                }
                11 => syment = usize::try_from(val).ok(),
                24 => bind_now = true, // DT_BIND_NOW
                30 => {
                    // DT_FLAGS: DF_BIND_NOW = 0x8
                    if (val & 0x8) != 0 {
                        bind_now = true;
                    }
                }
                0x6FFF_FEF5 => gnu_hash_va = (val != 0).then_some(val), // DT_GNU_HASH
                0x6FFF_FFFB => {
                    // DT_FLAGS_1: DF_1_NOW = 0x1, DF_1_PIE = 0x0800_0000
                    if (val & 0x1) != 0 {
                        bind_now = true;
                    }
                    if (val & 0x0800_0000) != 0 {
                        df1_pie = true;
                    }
                }
                0x7000_0011 => mips_symtabno = usize::try_from(val).ok().filter(|&n| n > 0),
                _ => {}
            }
        }
    }

    let mut has_canary = false;
    let mut has_fortify = false;
    let mut needed = Vec::new();

    // Streaming `PT_DYNAMIC` -> `DT_STRTAB` + `DT_SYMTAB` resolution (accurate even when `sstrip`ped)
    if let Some(str_va) = strtab_va
        && let Some(str_off) = va_to_file_off(&loads, str_va)
    {
        let read_len = strsz.unwrap_or(64 * 1024).clamp(1, 4 * 1024 * 1024);
        if let Some(dynstr) = read_at_bounded(&mut file, str_off, read_len, 4 * 1024 * 1024) {
            for noff in &needed_offs {
                if let Some(lib) = cstr_from_tab(&dynstr, *noff) {
                    needed.push(lib);
                }
            }
            let sym_stride =
                syment
                    .unwrap_or(if is_64 { 24 } else { 16 })
                    .max(if is_64 { 24 } else { 16 });
            let mut nsyms = mips_symtabno.unwrap_or(0);
            if nsyms == 0
                && let Some(hva) = hash_va
                && let Some(hoff) = va_to_file_off(&loads, hva)
                && let Some(hb) = read_at_bounded(&mut file, hoff, 8, 64)
                && let Some(nchain) = read_u32(&hb, 4, le)
            {
                nsyms = nchain as usize;
            }
            if nsyms == 0
                && let Some(ghva) = gnu_hash_va
                && let Some(ghoff) = va_to_file_off(&loads, ghva)
                && let Some(gh) = read_at_bounded(&mut file, ghoff, 256 * 1024, 256 * 1024)
                    .or_else(|| read_at_bounded(&mut file, ghoff, 4096, 256 * 1024))
                && let (Some(nbuckets), Some(symoffset), Some(bloom_size)) = (
                    read_u32(&gh, 0, le),
                    read_u32(&gh, 4, le),
                    read_u32(&gh, 8, le),
                )
            {
                let ptr_sz = if is_64 { 8 } else { 4 };
                let buckets_rel =
                    16usize.saturating_add((bloom_size as usize).saturating_mul(ptr_sz));
                let chains_rel = buckets_rel.saturating_add((nbuckets as usize).saturating_mul(4));
                let mut max_sym = symoffset as usize;
                for b in 0..(nbuckets as usize).min(65_536) {
                    if let Some(idx) = read_u32(&gh, buckets_rel + b * 4, le)
                        && (idx as usize) >= symoffset as usize
                    {
                        for cur in (idx as usize..).take(4096) {
                            let cpos = chains_rel + (cur - symoffset as usize) * 4;
                            let Some(val) = read_u32(&gh, cpos, le) else {
                                break;
                            };
                            max_sym = max_sym.max(cur + 1);
                            if (val & 1) != 0 {
                                break;
                            }
                        }
                    }
                }
                nsyms = max_sym;
            }
            if nsyms == 0
                && let Some(sva) = symtab_va
                && str_va > sva
            {
                nsyms = usize::try_from(str_va - sva).unwrap_or(0) / sym_stride;
            }

            if let Some(sva) = symtab_va
                && nsyms > 0
                && let Some(soff) = va_to_file_off(&loads, sva)
                && let Some(sym_bytes) = read_at_bounded(
                    &mut file,
                    soff,
                    nsyms.min(65_536).saturating_mul(sym_stride),
                    4 * 1024 * 1024,
                )
            {
                for chunk in sym_bytes.chunks_exact(sym_stride) {
                    if let Some(st_name) = read_u32(chunk, 0, le)
                        && let Some(sym_name) = cstr_from_tab(&dynstr, st_name as usize)
                    {
                        classify_hardening_sym(&sym_name, &mut has_canary, &mut has_fortify);
                        if has_canary && has_fortify {
                            break;
                        }
                    }
                }
            } else {
                let (c, f) = scan_elf_symbols_for_hardening(&dynstr);
                has_canary |= c;
                has_fortify |= f;
            }
        }
    }

    if (!has_canary || !has_fortify)
        && e_shoff > 0
        && e_shnum > 0
        && e_shnum <= 1024
        && (e_shentsize == 40 || e_shentsize == 64)
        && let Some(shdrs) = read_at_bounded(&mut file, e_shoff, e_shnum * e_shentsize, 256 * 1024)
    {
        for i in 0..e_shnum {
            let s = &shdrs[i * e_shentsize..(i + 1) * e_shentsize];
            let sh_type = read_u32(s, 4, le).unwrap_or(0);
            // SHT_STRTAB (3) — fallback for static non-dynamic ELFs
            if sh_type == 3 {
                let (sh_off, sh_sz) = if is_64 {
                    (
                        read_u64(s, 24, le).unwrap_or(0),
                        read_u64(s, 32, le).unwrap_or(0),
                    )
                } else {
                    (
                        u64::from(read_u32(s, 16, le).unwrap_or(0)),
                        u64::from(read_u32(s, 20, le).unwrap_or(0)),
                    )
                };
                if let Some(strtab) =
                    read_at_bounded(&mut file, sh_off, sh_sz as usize, 4 * 1024 * 1024)
                {
                    let (c, f) = scan_elf_symbols_for_hardening(&strtab);
                    has_canary |= c;
                    has_fortify |= f;
                    if has_canary && has_fortify {
                        break;
                    }
                }
            }
        }
    }

    // Hash ELF incrementally (bounded memory, 64 KiB buffer)
    let mut sha_buf = vec![0u8; 64 * 1024];
    let mut hasher_sample = Vec::new();
    if file.seek(SeekFrom::Start(0)).is_ok() {
        while let Ok(rd) = file.read(&mut sha_buf) {
            if rd == 0 {
                break;
            }
            if hasher_sample.len() < 4 * 1024 * 1024 {
                hasher_sample.extend_from_slice(&sha_buf[..rd]);
            }
        }
    }
    let digest = if file_size <= 4 * 1024 * 1024 {
        sha256_hex(&hasher_sample)
    } else {
        // Note prefix hash when >4 MiB to stay memory-safe
        format!("prefix4m:{}", sha256_hex(&hasher_sample))
    };

    let nx = match gnu_stack_flags {
        Some(f) if (f & 0x1) == 0 => "enabled",
        Some(_) => "disabled",
        None => "unknown",
    };
    let elf_type = match e_type {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        _ => "OTHER",
    };
    let pie = if e_type == 3 && (has_interp || df1_pie) {
        "enabled"
    } else if e_type == 3 {
        "shared_object"
    } else {
        "disabled"
    };
    let relro = if has_relro && bind_now {
        "full"
    } else if has_relro {
        "partial"
    } else {
        "none"
    };

    Some(ElfHardeningPosture {
        path: rel_posix(root, path),
        architecture: elf_machine_name(e_machine).to_string(),
        bits: if is_64 { 64 } else { 32 },
        endian: if le { "LE".into() } else { "BE".into() },
        elf_type: elf_type.into(),
        nx: nx.into(),
        pie: pie.into(),
        relro: relro.into(),
        canary: if has_canary {
            "enabled".into()
        } else {
            "disabled".into()
        },
        fortify: if has_fortify {
            "enabled".into()
        } else {
            "disabled".into()
        },
        setuid: (mode_bits & 0o4000) != 0,
        setgid: (mode_bits & 0o2000) != 0,
        mode_octal: format!("{:04o}", mode_bits & 0o7777),
        size_bytes: file_size,
        sha256: digest,
        needed,
        services: Vec::new(),
    })
}

#[derive(Default)]
struct ElfIpcHints {
    sockets: Vec<String>,
    uses_ubus: bool,
    uses_uci: bool,
    uci_packages: Vec<String>,
    sets_nvram: bool,
    gets_nvram: bool,
}

fn scan_elf_ipc_hints(path: &Path, file_size: u64, needed: &[String]) -> ElfIpcHints {
    let mut hints = ElfIpcHints {
        uses_ubus: needed.iter().any(|n| n.starts_with("libubus")),
        uses_uci: needed.iter().any(|n| n.starts_with("libuci")),
        ..Default::default()
    };
    let read_len = file_size.min(2 * 1024 * 1024) as usize;
    let Ok(mut f) = File::open(path) else {
        return hints;
    };
    let mut buf = vec![0u8; read_len];
    let Ok(n) = f.read(&mut buf) else {
        return hints;
    };
    buf.truncate(n);

    for raw in buf.split(|&b| !(0x20..0x7F).contains(&b)) {
        if raw.len() < 4 || raw.len() > 160 {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            continue;
        };
        if ((s.starts_with("/var/run/") || s.starts_with("/tmp/")) && s.contains(".sock"))
            || (s.ends_with(".sock") && !s.contains('%'))
        {
            hints.sockets.push(s.to_string());
        }
        if s.contains("ubus.sock")
            || s.contains("ubus_connect")
            || s.contains("ubus_add_object")
            || s.contains("ubus_invoke")
            || s.contains("uhttpd_ubus.so")
            || s.contains("Failed to connect to ubus")
            || s.contains("ubus.object.")
        {
            hints.uses_ubus = true;
        }
        if s.contains("uci_load")
            || s.contains("uci_lookup_ptr")
            || s.contains("uci_set")
            || s.contains("uci_get")
        {
            hints.uses_uci = true;
        }
        if let Some(pkg) = s.strip_prefix("/etc/config/") {
            let pkg_clean = pkg.split('/').next().unwrap_or(pkg);
            if !pkg_clean.is_empty() && !pkg_clean.contains('%') {
                hints.uses_uci = true;
                hints.uci_packages.push(pkg_clean.to_string());
            }
        }
        if s == "nvram_set" || s.starts_with("nvram_set@") {
            hints.sets_nvram = true;
        }
        if matches!(s, "nvram_get" | "nvram_safe_get") || s.starts_with("nvram_get@") {
            hints.gets_nvram = true;
        }
    }
    hints.sockets.sort();
    hints.sockets.dedup();
    hints.uci_packages.sort();
    hints.uci_packages.dedup();
    hints
}

fn parse_init_script(
    rel_path: &str,
    text: &str,
    elf_paths: &BTreeSet<String>,
) -> Vec<RootfsServiceEntry> {
    let mut out = Vec::new();
    let svc_name = rel_path.rsplit('/').next().unwrap_or("init").to_string();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut commands = Vec::new();
    let mut notes = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && matches!(k.trim(), "PROG" | "BIN" | "DAEMON" | "COMMAND")
        {
            let val = v.trim().trim_matches(|c| c == '\'' || c == '"').to_string();
            if !val.is_empty() {
                vars.insert(k.trim().to_string(), val);
            }
        }
        if let Some(rest) = line.strip_prefix("procd_set_param") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.first() == Some(&"command") && parts.len() >= 2 {
                let mut cmd = parts[1..].join(" ");
                for (vk, vv) in &vars {
                    cmd = cmd
                        .replace(&format!("${{{vk}}}"), vv)
                        .replace(&format!("${vk}"), vv);
                }
                commands.push(("procd", cmd));
            } else if parts.first() == Some(&"respawn") {
                notes.push("procd respawn enabled".into());
            }
        } else if line.contains("start-stop-daemon")
            || line.contains("service_start")
            || line.starts_with('/')
        {
            commands.push(("sysv", line.to_string()));
        }
    }

    if commands.is_empty()
        && let Some(prog) = vars.get("PROG").or_else(|| vars.get("DAEMON")).cloned()
    {
        commands.push(("init_var", prog));
    }

    let mut seen_cmds = BTreeSet::new();
    for (kind, cmd) in commands {
        if !seen_cmds.insert(cmd.clone()) {
            continue;
        }
        let resolved = extract_binary_token(&cmd, elf_paths);
        if resolved.is_some() || kind == "procd" || kind == "init_var" {
            out.push(RootfsServiceEntry {
                name: svc_name.clone(),
                kind: kind.into(),
                source_file: rel_path.into(),
                command: cmd,
                resolved_binary: resolved,
                user: None,
                notes: notes.clone(),
            });
        }
    }
    out
}

fn parse_inittab(
    rel_path: &str,
    text: &str,
    elf_paths: &BTreeSet<String>,
) -> Vec<RootfsServiceEntry> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.splitn(4, ':').collect();
        if cols.len() == 4 {
            let cmd = cols[3].trim();
            if cmd.is_empty() {
                continue;
            }
            out.push(RootfsServiceEntry {
                name: if cols[0].is_empty() {
                    format!("inittab_{idx}")
                } else {
                    cols[0].trim().into()
                },
                kind: format!("inittab:{}", cols[2].trim()),
                source_file: rel_path.into(),
                command: cmd.into(),
                resolved_binary: extract_binary_token(cmd, elf_paths),
                user: None,
                notes: Vec::new(),
            });
        }
    }
    out
}

fn parse_systemd_unit(
    rel_path: &str,
    text: &str,
    elf_paths: &BTreeSet<String>,
) -> Option<RootfsServiceEntry> {
    let mut exec_start: Option<String> = None;
    let mut user: Option<String> = None;
    let mut notes = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ExecStart" => {
                    let clean = v.trim().trim_start_matches('-').trim();
                    exec_start = Some(clean.to_string());
                }
                "User" => user = Some(v.trim().to_string()),
                "Description" => notes.push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let cmd = exec_start?;
    let name = rel_path
        .rsplit('/')
        .next()
        .unwrap_or("systemd.service")
        .trim_end_matches(".service")
        .to_string();
    Some(RootfsServiceEntry {
        name,
        kind: "systemd".into(),
        source_file: rel_path.into(),
        resolved_binary: extract_binary_token(&cmd, elf_paths),
        command: cmd,
        user,
        notes,
    })
}

fn parse_uci_file(rel_path: &str, text: &str) -> RootfsUciPackage {
    let mut package = rel_path.rsplit('/').next().unwrap_or("uci").to_string();
    let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut current_sec = String::from("global");
    let mut notes = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.first().copied() {
            Some("package") if parts.len() >= 2 => {
                package = parts[1].trim_matches(|c| c == '\'' || c == '"').into();
            }
            Some("config") if parts.len() >= 2 => {
                let kind = parts[1].trim_matches(|c| c == '\'' || c == '"');
                let name = parts
                    .get(2)
                    .map(|s| s.trim_matches(|c| c == '\'' || c == '"'))
                    .unwrap_or("anon");
                current_sec = format!("{kind}.{name}");
                sections.entry(current_sec.clone()).or_default();
            }
            Some("option" | "list") if parts.len() >= 3 => {
                let key = parts[1].trim_matches(|c| c == '\'' || c == '"').to_string();
                let val = parts[2..]
                    .join(" ")
                    .trim_matches(|c| c == '\'' || c == '"')
                    .to_string();
                if key == "PasswordAuth" && val == "on" {
                    notes.push("SSH password auth enabled".into());
                } else if key == "encryption" && val == "none" {
                    notes.push("Open wireless encryption=none".into());
                } else if key == "listen_http" && !val.starts_with("127.0.0.1") {
                    notes.push(format!("Non-loopback HTTP listener {val}"));
                }
                sections
                    .entry(current_sec.clone())
                    .or_default()
                    .push((key, val));
            }
            _ => {}
        }
    }

    RootfsUciPackage {
        package,
        config_file: rel_path.into(),
        sections,
        notes,
    }
}

fn parse_ubus_or_rpcd(rel_path: &str, text: &str) -> Option<RootfsUbusEntry> {
    if rel_path.starts_with("/usr/share/rpcd/acl.d/") && rel_path.ends_with(".json") {
        let val: Value = serde_json::from_str(text).ok()?;
        let mut objects = Vec::new();
        if let Some(map) = val.as_object() {
            for (group, body) in map {
                if let Some(read) = body
                    .get("read")
                    .and_then(|v| v.get("ubus"))
                    .and_then(Value::as_object)
                {
                    for obj in read.keys() {
                        objects.push(format!("{group}:read:{obj}"));
                    }
                }
                if let Some(write) = body
                    .get("write")
                    .and_then(|v| v.get("ubus"))
                    .and_then(Value::as_object)
                {
                    for obj in write.keys() {
                        objects.push(format!("{group}:write:{obj}"));
                    }
                }
            }
        }
        return Some(RootfsUbusEntry {
            name: rel_path
                .rsplit('/')
                .next()
                .unwrap_or("acl")
                .trim_end_matches(".json")
                .into(),
            kind: "rpcd_acl".into(),
            source_file: rel_path.into(),
            objects,
        });
    }
    if rel_path.starts_with("/usr/libexec/rpcd/") {
        let mut objects = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("ubus") || trimmed.contains("\"methods\"") || trimmed.ends_with(")")
            {
                let tok =
                    trimmed.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
                if !tok.is_empty() && !matches!(tok, "case" | "esac" | "read" | "list" | "call") {
                    objects.push(tok.to_string());
                }
            }
        }
        objects.sort();
        objects.dedup();
        return Some(RootfsUbusEntry {
            name: rel_path.rsplit('/').next().unwrap_or("rpcd").into(),
            kind: "rpcd_plugin".into(),
            source_file: rel_path.into(),
            objects,
        });
    }
    None
}

fn parse_web_config(
    rel_path: &str,
    text: &str,
    elf_paths: &BTreeSet<String>,
) -> Option<RootfsWebEndpoint> {
    let mut listens = Vec::new();
    let mut document_root: Option<String> = None;
    let mut prefixes = Vec::new();
    let mut target_binaries = Vec::new();

    let server = if rel_path == "/etc/config/uhttpd" {
        for raw in text.lines() {
            let line = raw.trim();
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && matches!(parts[0], "list" | "option") {
                let k = parts[1].trim_matches(|c| c == '\'' || c == '"');
                let v = parts[2].trim_matches(|c| c == '\'' || c == '"');
                match k {
                    "listen_http" | "listen_https" => listens.push(v.into()),
                    "home" => document_root = Some(v.into()),
                    "cgi_prefix" | "lua_prefix" | "ubus_prefix" => {
                        prefixes.push(format!("{k}:{v}"))
                    }
                    "interpreter" => {
                        if let Some(bin) = extract_binary_token(v, elf_paths) {
                            target_binaries.push(bin);
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some(bin) = extract_binary_token("/usr/sbin/uhttpd", elf_paths) {
            target_binaries.push(bin);
        }
        "uhttpd"
    } else if rel_path.contains("lighttpd") && rel_path.ends_with(".conf") {
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let clean = v.trim().trim_matches(|c| c == '"' || c == '\'');
                match k.trim() {
                    "server.port" | "$SERVER[\"socket\"]" => listens.push(clean.into()),
                    "server.document-root" => document_root = Some(clean.into()),
                    "cgi.assign" | "alias.url" => prefixes.push(clean.into()),
                    _ => {}
                }
            }
        }
        if let Some(bin) = extract_binary_token("/usr/sbin/lighttpd", elf_paths) {
            target_binaries.push(bin);
        }
        "lighttpd"
    } else if rel_path.contains("nginx") && rel_path.ends_with(".conf") {
        for raw in text.lines() {
            let line = raw.trim().trim_end_matches(';');
            if line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.first().copied() {
                Some("listen") if parts.len() >= 2 => listens.push(parts[1].into()),
                Some("root") if parts.len() >= 2 => document_root = Some(parts[1].into()),
                Some("location") if parts.len() >= 2 => prefixes.push(parts[1].into()),
                Some("proxy_pass" | "fastcgi_pass" | "uwsgi_pass") if parts.len() >= 2 => {
                    prefixes.push(format!("{}:{}", parts[0], parts[1]));
                }
                _ => {}
            }
        }
        if let Some(bin) = extract_binary_token("/usr/sbin/nginx", elf_paths) {
            target_binaries.push(bin);
        }
        "nginx"
    } else {
        return None;
    };

    target_binaries.sort();
    target_binaries.dedup();
    Some(RootfsWebEndpoint {
        server: server.into(),
        config_file: rel_path.into(),
        listens,
        document_root,
        prefixes,
        target_binaries,
    })
}

pub(crate) fn resolve_effective_rootfs(rootfs_dir: &Path) -> PathBuf {
    let looks_like_root = |p: &Path| {
        p.join("etc").is_dir()
            || p.join("usr").is_dir()
            || p.join("sbin").is_dir()
            || p.join("bin").is_dir()
    };
    if looks_like_root(rootfs_dir) {
        return rootfs_dir.to_path_buf();
    }
    let nested = rootfs_dir.join("rootfs");
    if looks_like_root(&nested) {
        return nested;
    }
    if let Ok(rd) = fs::read_dir(rootfs_dir) {
        let mut dirs: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for d in dirs {
            if looks_like_root(&d) {
                return d;
            }
        }
    }
    rootfs_dir.to_path_buf()
}

/// Index an unpacked Linux embedded rootfs tree into one `.zeusdb` project database.
pub fn index_rootfs_to_db(
    rootfs_dir: &Path,
    db_path: &Path,
    firmware_name: Option<&str>,
) -> Result<RootfsIndexSummary, String> {
    if !rootfs_dir.is_dir() {
        return Err(format!(
            "Rootfs path is not a directory: {}",
            rootfs_dir.display()
        ));
    }
    let effective_root = resolve_effective_rootfs(rootfs_dir);

    let mut queue = VecDeque::new();
    queue.push_back(effective_root.clone());
    let mut files_scanned = 0usize;
    let mut elfs: Vec<ElfHardeningPosture> = Vec::new();
    let mut elf_hints: Vec<(String, ElfIpcHints)> = Vec::new();
    let mut elf_paths: BTreeSet<String> = BTreeSet::new();
    let mut text_configs: Vec<(String, PathBuf)> = Vec::new();

    while let Some(dir) = queue.pop_front() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for path in children {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                queue.push_back(path);
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            files_scanned += 1;
            let rel = rel_posix(&effective_root, &path);
            #[cfg(unix)]
            let mode_bits = meta.permissions().mode();
            #[cfg(not(unix))]
            let mode_bits = 0o755u32;

            if meta.len() >= 52
                && !rel.starts_with("/lib/modules/")
                && let Some(posture) =
                    audit_elf_streaming(&effective_root, &path, meta.len(), mode_bits)
            {
                let hints = scan_elf_ipc_hints(&path, meta.len(), &posture.needed);
                elf_hints.push((posture.path.clone(), hints));
                elf_paths.insert(posture.path.clone());
                elfs.push(posture);
                continue;
            }

            let is_relevant_cfg = rel.starts_with("/etc/init.d/")
                || rel == "/etc/rc.local"
                || rel == "/etc/inittab"
                || rel.starts_with("/etc/config/")
                || rel.starts_with("/etc/lighttpd/")
                || rel.starts_with("/etc/nginx/")
                || rel.starts_with("/etc/systemd/system/")
                || rel.starts_with("/lib/systemd/system/")
                || rel.starts_with("/usr/lib/systemd/system/")
                || rel.starts_with("/usr/share/rpcd/acl.d/")
                || rel.starts_with("/usr/libexec/rpcd/");
            if is_relevant_cfg && meta.len() <= 512 * 1024 {
                text_configs.push((rel, path));
            }
        }
    }

    let mut services = Vec::new();
    let mut uci_packages = Vec::new();
    let mut ubus_entries = Vec::new();
    let mut web_endpoints = Vec::new();

    for (rel, full) in text_configs {
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if rel.starts_with("/etc/init.d/") || rel == "/etc/rc.local" {
            services.extend(parse_init_script(&rel, &text, &elf_paths));
        } else if rel == "/etc/inittab" {
            services.extend(parse_inittab(&rel, &text, &elf_paths));
        } else if rel.ends_with(".service") {
            if let Some(svc) = parse_systemd_unit(&rel, &text, &elf_paths) {
                services.push(svc);
            }
        } else if rel.starts_with("/etc/config/") {
            uci_packages.push(parse_uci_file(&rel, &text));
        }
        if let Some(ubus) = parse_ubus_or_rpcd(&rel, &text) {
            ubus_entries.push(ubus);
        }
        if let Some(web) = parse_web_config(&rel, &text, &elf_paths) {
            web_endpoints.push(web);
        }
    }

    // Attach reverse service -> ELF links & compute hardening stats
    let mut bin_to_svcs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &services {
        if let Some(bin) = &s.resolved_binary {
            bin_to_svcs
                .entry(bin.clone())
                .or_default()
                .push(s.name.clone());
        }
    }
    let mut stats = RootfsHardeningStats::default();
    let mut setuid_count = 0usize;
    for elf in &mut elfs {
        if let Some(svcs) = bin_to_svcs.get(&elf.path) {
            let mut uniq = svcs.clone();
            uniq.sort();
            uniq.dedup();
            elf.services = uniq;
        }
        if elf.nx == "enabled" {
            stats.nx_enabled += 1;
        } else {
            stats.nx_disabled += 1;
        }
        if elf.pie == "enabled" {
            stats.pie_enabled += 1;
        } else if elf.pie == "disabled" {
            stats.no_pie += 1;
        }
        match elf.relro.as_str() {
            "full" => stats.relro_full += 1,
            "partial" => stats.relro_partial += 1,
            _ => stats.relro_none += 1,
        }
        if elf.canary == "enabled" {
            stats.canary_enabled += 1;
        } else {
            stats.no_canary += 1;
        }
        if elf.fortify == "enabled" {
            stats.fortify_enabled += 1;
        }
        if elf.setuid || elf.setgid {
            setuid_count += 1;
        }
    }

    // Build cross-binary IPC / config graph (`ubus`, `uci`, shared Unix sockets, `nvram`)
    let mut ipc_edges: Vec<RootfsIpcEdge> = Vec::new();
    let ubusd_bin = elf_paths
        .iter()
        .find(|p| p.ends_with("/ubusd"))
        .cloned()
        .unwrap_or_else(|| "/sbin/ubusd".into());
    let rpcd_bin = elf_paths.iter().find(|p| p.ends_with("/rpcd")).cloned();

    for (elf_path, hints) in &elf_hints {
        if hints.uses_ubus && *elf_path != ubusd_bin {
            ipc_edges.push(RootfsIpcEdge {
                kind: "ubus".into(),
                channel: "/var/run/ubus/ubus.sock".into(),
                producer: ubusd_bin.clone(),
                consumer: elf_path.clone(),
                evidence: "ubus socket / libubus client linkage".into(),
            });
        }
        for pkg_name in &hints.uci_packages {
            ipc_edges.push(RootfsIpcEdge {
                kind: "uci".into(),
                channel: format!("/etc/config/{pkg_name}"),
                producer: format!("/etc/config/{pkg_name}"),
                consumer: elf_path.clone(),
                evidence: format!("ELF references /etc/config/{pkg_name}"),
            });
        }
    }
    if let Some(rpcd) = &rpcd_bin {
        for u in &ubus_entries {
            ipc_edges.push(RootfsIpcEdge {
                kind: "ubus".into(),
                channel: u.name.clone(),
                producer: rpcd.clone(),
                consumer: ubusd_bin.clone(),
                evidence: u.source_file.clone(),
            });
        }
    }
    for pkg in &uci_packages {
        let svc_match = services
            .iter()
            .find(|s| s.name == pkg.package && s.resolved_binary.is_some())
            .and_then(|s| s.resolved_binary.clone());
        let daemon_match = elf_paths.iter().find(|p| {
            let base = p.rsplit('/').next().unwrap_or(p);
            base == pkg.package
                || (pkg.package == "network" && base == "netifd")
                || (pkg.package == "system" && base == "procd")
        });
        if let Some(target_bin) = svc_match.or_else(|| daemon_match.cloned()) {
            ipc_edges.push(RootfsIpcEdge {
                kind: "uci".into(),
                channel: pkg.config_file.clone(),
                producer: pkg.config_file.clone(),
                consumer: target_bin,
                evidence: format!("UCI package '{}'", pkg.package),
            });
        }
    }
    let mut sock_users: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (elf_path, hints) in &elf_hints {
        for sock in &hints.sockets {
            if !sock.contains("ubus.sock") {
                sock_users
                    .entry(sock.clone())
                    .or_default()
                    .push(elf_path.clone());
            }
        }
    }
    for (sock, users) in sock_users {
        if users.len() >= 2 {
            let srv = users
                .iter()
                .find(|p| p.ends_with('d') || p.contains("/sbin/"))
                .cloned()
                .unwrap_or_else(|| users[0].clone());
            for u in &users {
                if *u != srv {
                    ipc_edges.push(RootfsIpcEdge {
                        kind: "unix_socket".into(),
                        channel: sock.clone(),
                        producer: srv.clone(),
                        consumer: u.clone(),
                        evidence: format!("Shared Unix socket {sock}"),
                    });
                }
            }
        }
    }
    let nvram_producers: Vec<&String> = elf_hints
        .iter()
        .filter(|(_, h)| h.sets_nvram)
        .map(|(p, _)| p)
        .collect();
    let nvram_consumers: Vec<&String> = elf_hints
        .iter()
        .filter(|(_, h)| h.gets_nvram)
        .map(|(p, _)| p)
        .collect();
    for p in &nvram_producers {
        for c in &nvram_consumers {
            if p != c {
                ipc_edges.push(RootfsIpcEdge {
                    kind: "nvram".into(),
                    channel: "nvram".into(),
                    producer: (*p).clone(),
                    consumer: (*c).clone(),
                    evidence: "nvram_set -> nvram_get symbol linkage".into(),
                });
            }
        }
    }
    ipc_edges.sort_by(|a, b| {
        (&a.kind, &a.channel, &a.producer, &a.consumer).cmp(&(
            &b.kind,
            &b.channel,
            &b.producer,
            &b.consumer,
        ))
    });
    ipc_edges.dedup();

    let fw_name = firmware_name.map(str::to_string).unwrap_or_else(|| {
        rootfs_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "iot-rootfs".into())
    });

    let summary = RootfsIndexSummary {
        schema: SCHEMA_TAG.into(),
        firmware_name: fw_name.clone(),
        rootfs_path: rootfs_dir.display().to_string(),
        db_path: db_path.display().to_string(),
        total_files_scanned: files_scanned,
        elf_count: elfs.len(),
        service_count: services.len(),
        uci_package_count: uci_packages.len(),
        ubus_entry_count: ubus_entries.len(),
        web_endpoint_count: web_endpoints.len(),
        ipc_edge_count: ipc_edges.len(),
        setuid_count,
        hardening_stats: stats,
    };

    if db_path.exists() {
        let _ = fs::remove_file(db_path);
    }
    let db = ZeusDb::create(db_path)?;
    db.write_meta(&ProjectMeta {
        schema_version: 2,
        project_version: Some(1),
        binary: Some(fw_name.into()),
        sample: None,
        sha256: sha256_hex(summary.rootfs_path.as_bytes()),
        slice: 0,
        raw: None,
        firmware: None,
        banks: Vec::new(),
        address: 0,
        mapping_revision: 1,
    })?;
    db.set_kv(
        "iot.rootfs.summary",
        Some(&serde_json::to_string(&summary).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.elfs",
        Some(&serde_json::to_string(&elfs).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.services",
        Some(&serde_json::to_string(&services).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.uci",
        Some(&serde_json::to_string(&uci_packages).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.ubus",
        Some(&serde_json::to_string(&ubus_entries).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.web",
        Some(&serde_json::to_string(&web_endpoints).map_err(|e| e.to_string())?),
    )?;
    db.set_kv(
        "iot.rootfs.ipc_graph",
        Some(&serde_json::to_string(&ipc_edges).map_err(|e| e.to_string())?),
    )?;

    Ok(summary)
}

fn paginate_slice<T: Clone + Serialize>(
    items: &[T],
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<Value, String> {
    let off = offset.unwrap_or(0);
    let lim = limit.unwrap_or(64);
    if !(1..=64).contains(&lim) {
        return Err("`limit` must satisfy 1 <= limit <= 64.".into());
    }
    let total = items.len();
    let slice: Vec<T> = items.iter().skip(off).take(lim).cloned().collect();
    let next_offset = if off + slice.len() < total {
        Some(off + slice.len())
    } else {
        None
    };
    Ok(json!({
        "total": total,
        "offset": off,
        "limit": lim,
        "next_offset": next_offset,
        "items": slice,
    }))
}

/// Query an indexed rootfs `.zeusdb` with enforced `1 <= limit <= 64` pagination.
pub fn query_rootfs_db(db_path: &Path, query: &RootfsQuery) -> Result<Value, String> {
    let db = ZeusDb::open(db_path)?;
    let search_lower = query.search.as_deref().map(str::to_ascii_lowercase);
    let filter_lower = query.filter.as_deref().map(str::to_ascii_lowercase);
    let matches_search = |hay: &str| {
        search_lower
            .as_deref()
            .is_none_or(|needle| hay.to_ascii_lowercase().contains(needle))
    };

    match query.kind.as_str() {
        "summary" | "" => {
            let raw = db
                .get_kv("iot.rootfs.summary")?
                .ok_or("Missing iot.rootfs.summary in .zeusdb")?;
            serde_json::from_str(&raw).map_err(|e| e.to_string())
        }
        "elfs" | "unhardened" | "setuid" => {
            let raw = db
                .get_kv("iot.rootfs.elfs")?
                .ok_or("Missing iot.rootfs.elfs in .zeusdb")?;
            let elfs: Vec<ElfHardeningPosture> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<ElfHardeningPosture> = elfs
                .into_iter()
                .filter(|e| matches_search(&e.path) || e.services.iter().any(|s| matches_search(s)))
                .filter(|e| match query.kind.as_str() {
                    "setuid" => e.setuid || e.setgid,
                    "unhardened" => {
                        e.nx == "disabled"
                            || e.pie == "disabled"
                            || e.relro == "none"
                            || e.canary == "disabled"
                    }
                    _ => match filter_lower.as_deref() {
                        Some("no_nx") => e.nx == "disabled",
                        Some("no_pie") => e.pie == "disabled",
                        Some("no_relro") => e.relro == "none",
                        Some("no_canary") => e.canary == "disabled",
                        _ => true,
                    },
                })
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        "services" | "inittab" => {
            let raw = db
                .get_kv("iot.rootfs.services")?
                .ok_or("Missing iot.rootfs.services in .zeusdb")?;
            let svcs: Vec<RootfsServiceEntry> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<RootfsServiceEntry> = svcs
                .into_iter()
                .filter(|s| query.kind != "inittab" || s.kind.starts_with("inittab"))
                .filter(|s| {
                    matches_search(&s.name)
                        || matches_search(&s.command)
                        || s.resolved_binary.as_deref().is_some_and(matches_search)
                })
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        "uci" => {
            let raw = db
                .get_kv("iot.rootfs.uci")?
                .ok_or("Missing iot.rootfs.uci in .zeusdb")?;
            let pkgs: Vec<RootfsUciPackage> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<RootfsUciPackage> = pkgs
                .into_iter()
                .filter(|p| matches_search(&p.package) || matches_search(&p.config_file))
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        "ubus" => {
            let raw = db
                .get_kv("iot.rootfs.ubus")?
                .ok_or("Missing iot.rootfs.ubus in .zeusdb")?;
            let entries: Vec<RootfsUbusEntry> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<RootfsUbusEntry> = entries
                .into_iter()
                .filter(|u| matches_search(&u.name) || u.objects.iter().any(|o| matches_search(o)))
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        "web" => {
            let raw = db
                .get_kv("iot.rootfs.web")?
                .ok_or("Missing iot.rootfs.web in .zeusdb")?;
            let eps: Vec<RootfsWebEndpoint> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<RootfsWebEndpoint> = eps
                .into_iter()
                .filter(|w| matches_search(&w.server) || matches_search(&w.config_file))
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        "ipc" => {
            let raw = db
                .get_kv("iot.rootfs.ipc_graph")?
                .unwrap_or_else(|| "[]".into());
            let edges: Vec<RootfsIpcEdge> =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let filtered: Vec<RootfsIpcEdge> = edges
                .into_iter()
                .filter(|e| filter_lower.as_deref().is_none_or(|f| e.kind == f))
                .filter(|e| {
                    matches_search(&e.channel)
                        || matches_search(&e.producer)
                        || matches_search(&e.consumer)
                        || matches_search(&e.evidence)
                })
                .collect();
            paginate_slice(&filtered, query.offset, query.limit)
        }
        other => Err(format!(
            "Unknown rootfs query kind '{other}'. Expected summary, elfs, unhardened, setuid, services, inittab, uci, ubus, web, ipc."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64_le(e_type: u16, nx: bool, full_relro: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_phoff = 64, e_phnum = 4, e_phentsize = 56
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[40..48].copy_from_slice(&1024u64.to_le_bytes()); // e_shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&4u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum = 2

        let mut write_phdr =
            |idx: usize, p_type: u32, p_flags: u32, p_off: u64, p_vaddr: u64, p_sz: u64| {
                let off = 64 + idx * 56;
                buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
                buf[off + 8..off + 16].copy_from_slice(&p_off.to_le_bytes());
                buf[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
                buf[off + 32..off + 40].copy_from_slice(&p_sz.to_le_bytes());
            };
        // PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO (only if full_relro), PT_DYNAMIC
        write_phdr(0, 3, 4, 0, 0, 0);
        write_phdr(1, 0x6474_E551, if nx { 6 } else { 7 }, 0, 0, 0);
        write_phdr(2, if full_relro { 0x6474_E552 } else { 1 }, 4, 0, 0, 0);
        write_phdr(3, 2, 6, 512, 512, 48);

        // Dynamic table at 512
        if full_relro {
            buf[512..520].copy_from_slice(&24u64.to_le_bytes()); // DT_BIND_NOW
            buf[520..528].copy_from_slice(&0u64.to_le_bytes());
        }
        buf[528..536].copy_from_slice(&0x6FFF_FFFB_u64.to_le_bytes()); // DT_FLAGS_1
        buf[536..544].copy_from_slice(&0x0800_0000_u64.to_le_bytes()); // DF_1_PIE

        // Section 1: .dynstr at 2048
        let sh1 = 1024 + 64;
        buf[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[sh1 + 24..sh1 + 32].copy_from_slice(&2048u64.to_le_bytes());
        buf[sh1 + 32..sh1 + 40].copy_from_slice(&64u64.to_le_bytes());
        let strs = b"\0__stack_chk_fail\0__snprintf_chk\0";
        buf[2048..2048 + strs.len()].copy_from_slice(strs);
        buf
    }

    #[test]
    fn rootfs_indexer_audits_elf_hardening_services_uci_and_paginates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        fs::create_dir_all(root.join("usr/sbin")).unwrap();
        fs::create_dir_all(root.join("etc/init.d")).unwrap();
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("usr/share/rpcd/acl.d")).unwrap();

        let hardened = minimal_elf64_le(3, true, true);
        let unhardened = minimal_elf64_le(2, false, false);
        fs::write(root.join("usr/sbin/uhttpd"), hardened).unwrap();
        fs::write(root.join("usr/sbin/legacy_cgi"), unhardened).unwrap();

        fs::write(
            root.join("etc/init.d/uhttpd"),
            "#!/bin/sh /etc/rc.common\nPROG=/usr/sbin/uhttpd\nstart_service() {\n  procd_set_param command \"$PROG\" -f\n  procd_set_param respawn\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/uhttpd"),
            "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\toption home '/www'\n\toption cgi_prefix '/cgi-bin'\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/inittab"),
            "::sysinit:/etc/init.d/rcS S boot\n::respawn:/usr/sbin/legacy_cgi -d\n",
        )
        .unwrap();
        fs::write(
            root.join("usr/share/rpcd/acl.d/luci-base.json"),
            r#"{"luci-base":{"read":{"ubus":{"system":["info"]}}}}"#,
        )
        .unwrap();

        let db_path = dir.path().join("rootfs.zeusdb");
        let summary = index_rootfs_to_db(&root, &db_path, Some("openwrt-qa")).unwrap();
        assert_eq!(summary.elf_count, 2);
        assert_eq!(summary.hardening_stats.nx_enabled, 1);
        assert_eq!(summary.hardening_stats.nx_disabled, 1);
        assert_eq!(summary.hardening_stats.pie_enabled, 1);
        assert_eq!(summary.hardening_stats.relro_full, 1);
        assert_eq!(summary.hardening_stats.relro_none, 1);
        assert_eq!(summary.service_count, 3);
        assert_eq!(summary.web_endpoint_count, 1);
        assert_eq!(summary.ubus_entry_count, 1);

        let unhard = query_rootfs_db(
            &db_path,
            &RootfsQuery {
                kind: "unhardened".into(),
                limit: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(unhard["total"], 1);
        assert_eq!(unhard["items"][0]["path"], "/usr/sbin/legacy_cgi");

        let svcs = query_rootfs_db(
            &db_path,
            &RootfsQuery {
                kind: "services".into(),
                search: Some("uhttpd".into()),
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(svcs["items"][0]["resolved_binary"], "/usr/sbin/uhttpd");

        assert!(
            query_rootfs_db(
                &db_path,
                &RootfsQuery {
                    kind: "elfs".into(),
                    limit: Some(100),
                    ..Default::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn sstripped_elf_detects_pt_dynamic_canary_fortify_and_needed_without_section_headers() {
        // Construct a 64-bit sstrip'd ELF (e_shoff = 0, e_shnum = 0) with PT_LOAD + PT_DYNAMIC -> DT_SYMTAB + DT_STRTAB
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&4u16.to_le_bytes()); // 4 PHDRs; e_shoff=0, e_shnum=0

        let write_phdr =
            |b: &mut [u8], idx: usize, p_type: u32, p_flags: u32, off: u64, va: u64, sz: u64| {
                let p = 64 + idx * 56;
                b[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
                b[p + 4..p + 8].copy_from_slice(&p_flags.to_le_bytes());
                b[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
                b[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
                b[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
            };
        write_phdr(&mut buf, 0, 1, 5, 0, 0x400000, 4096); // PT_LOAD
        write_phdr(&mut buf, 1, 3, 4, 0, 0, 0); // PT_INTERP
        write_phdr(&mut buf, 2, 0x6474_E551, 6, 0, 0, 0); // PT_GNU_STACK (NX)
        write_phdr(&mut buf, 3, 2, 6, 512, 0x400200, 128); // PT_DYNAMIC

        let strs = b"\0libc.so.6\0__stack_chk_fail\0__printf_chk\0";
        buf[1024..1024 + strs.len()].copy_from_slice(strs);
        // .dynsym at 1280: 4 Elf64_Sym entries (0, libc string idx unrelated, stack_chk @11, printf_chk @28)
        buf[1280 + 24..1280 + 28].copy_from_slice(&11u32.to_le_bytes());
        buf[1280 + 48..1280 + 52].copy_from_slice(&28u32.to_le_bytes());
        // DT_HASH at 1536: nbucket=1, nchain=4
        buf[1536..1540].copy_from_slice(&1u32.to_le_bytes());
        buf[1540..1544].copy_from_slice(&4u32.to_le_bytes());

        let dyn_entries: &[(u64, u64)] = &[
            (1, 1), // DT_NEEDED -> libc.so.6
            (4, 0x400000 + 1536),
            (5, 0x400000 + 1024),
            (6, 0x400000 + 1280),
            (10, strs.len() as u64),
            (11, 24),
            (0, 0),
        ];
        for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
            let o = 512 + i * 16;
            buf[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        fs::create_dir_all(root.join("sbin")).unwrap();
        fs::write(root.join("sbin/demo"), &buf).unwrap();
        let db_path = dir.path().join("sstrip.zeusdb");
        let summary = index_rootfs_to_db(&root, &db_path, Some("sstrip-qa")).unwrap();
        assert_eq!(summary.hardening_stats.canary_enabled, 1);
        assert_eq!(summary.hardening_stats.fortify_enabled, 1);
        let elfs = query_rootfs_db(
            &db_path,
            &RootfsQuery {
                kind: "elfs".into(),
                limit: Some(8),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(elfs["items"][0]["needed"][0], "libc.so.6");
    }
}
