#![forbid(unsafe_code)]

use super::parse_tricore_bmhd;
use serde::{Deserialize, Serialize};
use zeus_core::arch::Architecture;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BootSecurityIssue {
    pub id: String,
    pub severity: String,
    pub address: u64,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AurixUcbInfo {
    pub slot_name: String,
    pub address: u64,
    pub offset: usize,
    pub variant: String,
    pub confirmation_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stad: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bmi: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc32_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc_complement_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsm_boot_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsm_boot_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsm_exclusive_pflash_mask: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dbg_interface_locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocds_disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_protected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_protection_word: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NxpBootHeaderInfo {
    pub kind: String,
    pub address: u64,
    pub offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hse_fw_ptr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbaf_ptr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<String>,
    pub vle_enabled: bool,
    pub hsm_boot_enabled: bool,
    pub debug_locked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Rh850OpbtInfo {
    pub address: u64,
    pub offset: usize,
    pub opbt_words: Vec<u32>,
    pub icu_enabled: bool,
    pub ocd_debug_locked: bool,
    pub serial_prog_disabled: bool,
    pub id_code_default_unlocked: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BootSecurityReport {
    pub aurix_ucbs: Vec<AurixUcbInfo>,
    pub nxp_boot: Vec<NxpBootHeaderInfo>,
    pub rh850_opbt: Vec<Rh850OpbtInfo>,
    pub issues: Vec<BootSecurityIssue>,
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

fn aurix_confirmation_state(word: u32) -> &'static str {
    match word {
        0x4321_1234 => "UNLOCKED",
        0x57B5_327F => "CONFIRMED",
        0x0000_0000 | 0xFFFF_FFFF => "UNCONFIRMED",
        _ => "ERRORED",
    }
}

/// Scan Infineon AURIX TC2xx/TC3xx/TC4xx UCB slots (`UCB_BMHD0..3`, `UCB_PFLASH`, `UCB_DFLASH`,
/// `UCB_DBG`, `UCB_HSMCFG`, `UCB_HSMCOTP`) and emit structured boot/debug posture findings.
pub fn scan_aurix_ucbs(
    bytes: &[u8],
    base_addr: u64,
) -> (Vec<AurixUcbInfo>, Vec<BootSecurityIssue>) {
    let mut ucbs = Vec::new();
    let mut issues = Vec::new();

    for bmhd in parse_tricore_bmhd(bytes, base_addr) {
        let slot_name = if (0xAF40_0000..=0xAF40_07FF).contains(&bmhd.address) {
            let slot_idx = ((bmhd.address - 0xAF40_0000) / 0x200).min(3);
            format!("UCB_BMHD{slot_idx}")
        } else if (0xAF40_1000..=0xAF40_17FF).contains(&bmhd.address) {
            let slot_idx = ((bmhd.address - 0xAF40_1000) / 0x200).min(3);
            format!("UCB_BMHD{slot_idx}_COPY")
        } else {
            format!("BMHD@{:#x}", bmhd.address)
        };
        let conf_state = match bmhd.debug_lock_state.as_str() {
            "CONFIRMED_LOCKED" => "CONFIRMED".to_owned(),
            "CONFIRMED_UNLOCKED" => "UNLOCKED".to_owned(),
            _ => {
                let slot_conf = read_u32_le(bytes, bmhd.offset + 0x1F0);
                slot_conf
                    .map(aurix_confirmation_state)
                    .unwrap_or("UNCONFIRMED")
                    .to_owned()
            }
        };
        if !bmhd.crc32_valid || !bmhd.crc_complement_valid || conf_state == "ERRORED" {
            issues.push(BootSecurityIssue {
                id: "aurix_ucb_corrupt_or_unconfirmed".into(),
                severity: "high".into(),
                address: bmhd.address,
                title: format!("{slot_name} integrity or confirmation error"),
                detail: format!(
                    "crc32_valid={}, crc_complement_valid={}, confirmation={conf_state}",
                    bmhd.crc32_valid, bmhd.crc_complement_valid
                ),
            });
        }
        ucbs.push(AurixUcbInfo {
            slot_name,
            address: bmhd.address,
            offset: bmhd.offset,
            variant: bmhd.variant,
            confirmation_state: conf_state,
            stad: Some(bmhd.stad),
            bmi: Some(bmhd.bmi),
            crc32_valid: Some(bmhd.crc32_valid),
            crc_complement_valid: Some(bmhd.crc_complement_valid),
            hsm_boot_enabled: None,
            hsm_boot_address: None,
            hsm_exclusive_pflash_mask: None,
            dbg_interface_locked: None,
            ocds_disabled: None,
            password_protected: None,
            flash_protection_word: None,
        });
    }

    // Scan 512-byte (0x200) UCB slots either at DFlash1 (`0xAF40_0000..`) or tagged in standalone dumps.
    let in_dflash1 = (0xAF40_0000..=0xAF40_5FFF).contains(&base_addr);
    let step = if bytes.len() >= 0x200 { 0x200 } else { 32 };
    for off in (0..bytes.len()).step_by(step) {
        if off + 32 > bytes.len() {
            break;
        }
        let slot = &bytes[off..bytes.len().min(off + 0x200)];
        let addr = base_addr.wrapping_add(off as u64);
        let tag = slot.get(0..8).unwrap_or(&[]);
        let slot_kind = if in_dflash1 && addr >= 0xAF40_0000 {
            match (addr - 0xAF40_0000) / 0x200 {
                16 => Some("UCB_PFLASH"),
                17 => Some("UCB_DFLASH"),
                18 => Some("UCB_DBG"),
                19 => Some("UCB_HSMCFG"),
                20 => Some("UCB_HSMCOTP"),
                _ => None,
            }
        } else if tag == b"UCB_PFLA" {
            Some("UCB_PFLASH")
        } else if tag == b"UCB_DFLA" {
            Some("UCB_DFLASH")
        } else if tag == b"UCB_DBG\0" {
            Some("UCB_DBG")
        } else if tag == b"UCB_HSMC" {
            Some("UCB_HSMCFG")
        } else if tag == b"UCB_HSMO" {
            Some("UCB_HSMCOTP")
        } else {
            None
        };
        let Some(slot_name) = slot_kind else {
            continue;
        };
        // Tagged standalone UCB slots place the payload after the 8-byte ASCII tag;
        // raw DFlash1 slots place registers starting at offset 0.
        let body_off = if in_dflash1 && !tag.starts_with(b"UCB_") {
            0
        } else {
            8
        };
        if body_off + 16 > slot.len() {
            continue;
        }
        let w0 = read_u32_le(slot, body_off).unwrap_or(0);
        let w1 = read_u32_le(slot, body_off + 4).unwrap_or(0);
        let w2 = read_u32_le(slot, body_off + 8).unwrap_or(0);
        let conf_word = if slot.len() >= 0x1F4 {
            read_u32_le(slot, 0x1F0).unwrap_or(0)
        } else {
            read_u32_le(slot, slot.len() - 4).unwrap_or(0)
        };
        let confirmation_state = aurix_confirmation_state(conf_word).to_owned();
        let all_erased = slot[body_off..slot.len().min(body_off + 16)]
            .iter()
            .all(|&b| b == 0xFF);
        if all_erased && confirmation_state == "UNCONFIRMED" {
            continue;
        }

        match slot_name {
            "UCB_DBG" => {
                let ocds_disabled = (w0 & 0x1) != 0;
                let dbg_locked = (w0 & 0x2) != 0;
                let pw_words = [
                    w1,
                    w2,
                    read_u32_le(slot, body_off + 12).unwrap_or(0),
                    read_u32_le(slot, body_off + 16).unwrap_or(0),
                ];
                let pw_set = pw_words.iter().any(|&w| w != 0 && w != 0xFFFF_FFFF);
                if !dbg_locked || confirmation_state == "UNLOCKED" {
                    issues.push(BootSecurityIssue {
                        id: "aurix_ucb_dbg_unlocked".into(),
                        severity: "critical".into(),
                        address: addr,
                        title: "AURIX UCB_DBG debug interface unlocked".into(),
                        detail: format!(
                            "PROCONDBG=0x{w0:08X} (dbg_locked={dbg_locked}, ocds_disabled={ocds_disabled}, confirmation={confirmation_state})"
                        ),
                    });
                }
                ucbs.push(AurixUcbInfo {
                    slot_name: slot_name.into(),
                    address: addr,
                    offset: off,
                    variant: "AURIX_UCB".into(),
                    confirmation_state,
                    stad: None,
                    bmi: None,
                    crc32_valid: None,
                    crc_complement_valid: None,
                    hsm_boot_enabled: None,
                    hsm_boot_address: None,
                    hsm_exclusive_pflash_mask: None,
                    dbg_interface_locked: Some(dbg_locked),
                    ocds_disabled: Some(ocds_disabled),
                    password_protected: Some(pw_set),
                    flash_protection_word: None,
                });
            }
            "UCB_HSMCFG" | "UCB_HSMCOTP" => {
                let hsm_boot_enabled = (w0 & 0x1) != 0;
                let hsm_dbg_disabled = (w0 & 0x2) != 0;
                let hsm_boot_addr = if w1 != 0 && w1 != 0xFFFF_FFFF {
                    Some(u64::from(w1))
                } else {
                    Some(0x8000_0000)
                };
                if !hsm_boot_enabled {
                    issues.push(BootSecurityIssue {
                        id: "aurix_hsm_boot_disabled".into(),
                        severity: "high".into(),
                        address: addr,
                        title: format!("{slot_name} disables hardware HSM boot"),
                        detail: format!(
                            "PROCONHSMCFG=0x{w0:08X} (HSMBOOTEN=0, confirmation={confirmation_state})"
                        ),
                    });
                } else if let Some(hsm_va) = hsm_boot_addr {
                    let in_pflash = (0x8000_0000..=0x80BF_FFFF).contains(&hsm_va)
                        || (0xA000_0000..=0xA0BF_FFFF).contains(&hsm_va);
                    if !hsm_va.is_multiple_of(4) || !in_pflash {
                        issues.push(BootSecurityIssue {
                            id: "aurix_hsm_boot_addr_invalid".into(),
                            severity: "high".into(),
                            address: addr,
                            title: format!(
                                "{slot_name} HSM boot address points outside mapped PFlash"
                            ),
                            detail: format!("HSMBOOTADDR=0x{hsm_va:08X} @ {slot_name}"),
                        });
                    }
                }
                ucbs.push(AurixUcbInfo {
                    slot_name: slot_name.into(),
                    address: addr,
                    offset: off,
                    variant: "AURIX_UCB".into(),
                    confirmation_state,
                    stad: None,
                    bmi: None,
                    crc32_valid: None,
                    crc_complement_valid: None,
                    hsm_boot_enabled: Some(hsm_boot_enabled),
                    hsm_boot_address: hsm_boot_addr,
                    hsm_exclusive_pflash_mask: Some(w2),
                    dbg_interface_locked: Some(hsm_dbg_disabled),
                    ocds_disabled: None,
                    password_protected: None,
                    flash_protection_word: None,
                });
            }
            "UCB_PFLASH" | "UCB_DFLASH" => {
                if w0 == 0 || confirmation_state == "UNLOCKED" {
                    issues.push(BootSecurityIssue {
                        id: "aurix_flash_unprotected".into(),
                        severity: "medium".into(),
                        address: addr,
                        title: format!("{slot_name} flash read/write protection disabled"),
                        detail: format!(
                            "Protection word=0x{w0:08X}, confirmation={confirmation_state}"
                        ),
                    });
                }
                ucbs.push(AurixUcbInfo {
                    slot_name: slot_name.into(),
                    address: addr,
                    offset: off,
                    variant: "AURIX_UCB".into(),
                    confirmation_state,
                    stad: None,
                    bmi: None,
                    crc32_valid: None,
                    crc_complement_valid: None,
                    hsm_boot_enabled: None,
                    hsm_boot_address: None,
                    hsm_exclusive_pflash_mask: None,
                    dbg_interface_locked: None,
                    ocds_disabled: None,
                    password_protected: None,
                    flash_protection_word: Some(w0),
                });
            }
            _ => {}
        }
    }

    // Cross-check UCB_BMHD{0..3} ORIG vs COPY consistency
    for idx in 0..4 {
        let orig_name = format!("UCB_BMHD{idx}");
        let copy_name = format!("UCB_BMHD{idx}_COPY");
        if let (Some(orig), Some(copy)) = (
            ucbs.iter().find(|u| u.slot_name == orig_name),
            ucbs.iter().find(|u| u.slot_name == copy_name),
        ) && (orig.stad != copy.stad
            || orig.crc32_valid != copy.crc32_valid
            || orig.confirmation_state != copy.confirmation_state)
        {
            issues.push(BootSecurityIssue {
                id: "aurix_ucb_orig_copy_mismatch".into(),
                severity: "high".into(),
                address: copy.address,
                title: format!("{orig_name} differs from {copy_name}"),
                detail: format!(
                    "orig(conf={}, crc={:?}) vs copy(conf={}, crc={:?})",
                    orig.confirmation_state,
                    orig.crc32_valid,
                    copy.confirmation_state,
                    copy.crc32_valid
                ),
            });
        }
    }

    (ucbs, issues)
}

/// Scan NXP MPC57xx (`RCHW`) and S32K3/S32G (`IVT` + `HSE`/SBAF) boot headers.
pub fn scan_nxp_boot_headers(
    bytes: &[u8],
    base_addr: u64,
) -> (Vec<NxpBootHeaderInfo>, Vec<BootSecurityIssue>) {
    let mut headers = Vec::new();
    let mut issues = Vec::new();
    let mut visited = Vec::new();
    for off in [0usize, 0x1000, 0x4000, 0x8000, 0x10000] {
        if off + 8 <= bytes.len() {
            visited.push(off);
        }
    }
    for off in (0..bytes.len().min(4096)).step_by(256) {
        if off + 8 <= bytes.len() && !visited.contains(&off) {
            visited.push(off);
        }
    }

    for off in visited {
        let addr = base_addr.wrapping_add(off as u64);
        // 1. MPC57xx RCHW: 16-bit BE word where low byte == 0x5A, upper bytes at +2..+4 are 0x0000,
        // and +4..+8 is a valid even non-zero entry pointer in flash.
        if off + 8 <= bytes.len() && bytes[off + 1] == 0x5A && bytes[off + 2..off + 4] == [0, 0] {
            let rchw = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
            let entry = read_u32_be(bytes, off + 4).unwrap_or(0);
            let entry_valid = entry != 0
                && entry != 0xFFFF_FFFF
                && entry.is_multiple_of(2)
                && ((0x0000_0000..=0x01FF_FFFF).contains(&entry)
                    || (u64::from(entry) >= base_addr
                        && u64::from(entry) < base_addr + bytes.len() as u64));
            if entry_valid && (rchw & 0x00FF) == 0x005A {
                let vle_enabled = (rchw & 0x0100) != 0;
                let hsm_boot_enabled = (rchw & 0x1000) != 0;
                let debug_locked = (rchw & 0x0200) != 0;
                if !debug_locked {
                    issues.push(BootSecurityIssue {
                        id: "nxp_rchw_debug_unlocked".into(),
                        severity: "high".into(),
                        address: addr,
                        title: "NXP MPC57xx RCHW JTAG/Nexus debug unlocked".into(),
                        detail: format!(
                            "RCHW=0x{rchw:04X}, entry=0x{entry:08X}, vle={vle_enabled}, hsm={hsm_boot_enabled}"
                        ),
                    });
                }
                headers.push(NxpBootHeaderInfo {
                    kind: "MPC57xx_RCHW".into(),
                    address: addr,
                    offset: off,
                    entry_point: Some(u64::from(entry)),
                    hse_fw_ptr: None,
                    sbaf_ptr: None,
                    lifecycle: None,
                    vle_enabled,
                    hsm_boot_enabled,
                    debug_locked,
                });
                continue;
            }
        }

        // 2. NXP S32K3 / S32G IVT: magic 0x5AA5_5AA5 (LE) or 0xD1 header tag.
        if off + 48 <= bytes.len() && read_u32_le(bytes, off) == Some(0x5AA5_5AA5) {
            let boot_cfg = read_u32_le(bytes, off + 4).unwrap_or(0);
            let app_boot = read_u32_le(bytes, off + 12).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
            let hse_fw = read_u32_le(bytes, off + 36).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
            let sbaf = read_u32_le(bytes, off + 40).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
            let lc_raw = read_u32_le(bytes, off + 44).unwrap_or(0);
            let lifecycle = match lc_raw {
                0 => "CUST_DEL",
                1 => "OEM_PROD",
                2 => "IN_FIELD",
                3 => "PRE_FA",
                4 => "FA",
                _ => "UNKNOWN",
            };
            let hsm_boot_enabled = hse_fw.is_some() || (boot_cfg & 0x0100) != 0;
            let debug_locked =
                matches!(lifecycle, "OEM_PROD" | "IN_FIELD") && (boot_cfg & 0x1) != 0;
            if hse_fw.is_none() {
                issues.push(BootSecurityIssue {
                    id: "nxp_hse_missing".into(),
                    severity: "high".into(),
                    address: addr,
                    title: "NXP S32K/S32G IVT omits HSE firmware pointer".into(),
                    detail: format!("boot_cfg=0x{boot_cfg:08X}, lifecycle={lifecycle}"),
                });
            }
            if !debug_locked {
                issues.push(BootSecurityIssue {
                    id: "nxp_debug_unlocked".into(),
                    severity: "high".into(),
                    address: addr,
                    title: "NXP S32K/S32G IVT debug/lifecycle not locked".into(),
                    detail: format!("lifecycle={lifecycle}, boot_cfg=0x{boot_cfg:08X}"),
                });
            }
            headers.push(NxpBootHeaderInfo {
                kind: "S32_IVT".into(),
                address: addr,
                offset: off,
                entry_point: app_boot.map(u64::from),
                hse_fw_ptr: hse_fw.map(u64::from),
                sbaf_ptr: sbaf.map(u64::from),
                lifecycle: Some(lifecycle.into()),
                vle_enabled: false,
                hsm_boot_enabled,
                debug_locked,
            });
        } else if off + 32 <= bytes.len()
            && bytes[off] == 0xD1
            && (matches!(bytes[off + 3], 0x40 | 0x41 | 0x60)
                || matches!(bytes[off + 1], 0x40 | 0x41 | 0x60))
        {
            let (ivt_len, ver_byte) = if matches!(bytes[off + 3], 0x40 | 0x41 | 0x60) {
                (
                    u16::from_be_bytes([bytes[off + 1], bytes[off + 2]]),
                    bytes[off + 3],
                )
            } else {
                (
                    u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]),
                    bytes[off + 1],
                )
            };
            let self_ptr = read_u32_le(bytes, off + 20).unwrap_or(0);
            let entry4 = read_u32_le(bytes, off + 4).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
            let entry12 = read_u32_le(bytes, off + 12).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
            let entry = entry4.or(entry12);
            let entry_plausible = entry.is_some_and(|e| e >= 0x100 && e.is_multiple_of(2));
            if (0x20..=0x100).contains(&ivt_len)
                && (u64::from(self_ptr) == addr
                    || ((self_ptr == 0 || self_ptr == 0xFFFF_FFFF) && entry_plausible))
            {
                let csf = read_u32_le(bytes, off + 24).filter(|&v| v != 0 && v != 0xFFFF_FFFF);
                if csf.is_none() {
                    issues.push(BootSecurityIssue {
                        id: "nxp_hse_missing".into(),
                        severity: "high".into(),
                        address: addr,
                        title: "NXP IVT has no CSF/HSE signature pointer".into(),
                        detail: format!("IVT version 0x{ver_byte:02X} @ 0x{addr:08X}"),
                    });
                    issues.push(BootSecurityIssue {
                        id: "nxp_debug_unlocked".into(),
                        severity: "high".into(),
                        address: addr,
                        title: "NXP IVT debug/secure-boot authentication unconfigured".into(),
                        detail: format!("IVT version 0x{ver_byte:02X} lacks CSF/HSE pointer"),
                    });
                }
                headers.push(NxpBootHeaderInfo {
                    kind: "NXP_HAB_IVT".into(),
                    address: addr,
                    offset: off,
                    entry_point: entry.map(u64::from),
                    hse_fw_ptr: csf.map(u64::from),
                    sbaf_ptr: None,
                    lifecycle: None,
                    vle_enabled: false,
                    hsm_boot_enabled: csf.is_some(),
                    debug_locked: csf.is_some(),
                });
            }
        }
    }

    (headers, issues)
}

fn looks_like_rh850_code(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(16)];
    let first_hw = head
        .get(0..2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0);
    // 6-byte RH850 `mov imm32, reg` at offset 0 or `jmp [lp]` (`0x007F`) in first 16 bytes
    (first_hw & 0xFFE0) == 0x0620
        || head
            .as_chunks::<2>()
            .0
            .iter()
            .any(|hw| u16::from_le_bytes(*hw) == 0x007F)
}

/// Scan Renesas RH850 `OPBT0..15` option-byte blocks and OCD/ICU-S/ICU-M lock posture.
pub fn scan_rh850_opbt(
    bytes: &[u8],
    base_addr: u64,
) -> (Vec<Rh850OpbtInfo>, Vec<BootSecurityIssue>) {
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let in_opbt_range = (0xFF32_0000..=0xFF32_01FF).contains(&base_addr)
        || (0xFFCD_0000..=0xFFCD_01FF).contains(&base_addr);

    let mut offsets = Vec::new();
    for pos in memchr::memmem::find_iter(bytes, b"RH850OPB") {
        if pos + 8 + 64 <= bytes.len() {
            offsets.push((pos, 8));
        }
    }
    let tagless_raw_dump = base_addr == 0
        && bytes.len() >= 64
        && bytes.len() <= 0x400
        && !bytes.iter().all(|&b| b == 0x00)
        && !bytes.iter().all(|&b| b == 0xFF)
        && !looks_like_rh850_code(bytes);
    if offsets.is_empty() && ((in_opbt_range && bytes.len() >= 64) || tagless_raw_dump) {
        offsets.push((0usize, 0usize));
    }

    for (off, header_skip) in offsets {
        let addr = base_addr.wrapping_add(off as u64);
        let mut words = Vec::with_capacity(16);
        for i in 0..16 {
            if let Some(w) = read_u32_le(bytes, off + header_skip + i * 4) {
                words.push(w);
            }
        }
        if words.len() < 8 {
            continue;
        }
        let opbt1 = words[1];
        let opbt2 = words[2];
        // RH850 conventions: bit 0 of OPBT1 enables ICU-S/ICU-M; OPBT2 bit 0 locks OCD debug,
        // bit 1 disables serial programming.
        let icu_enabled = (opbt1 & 0x1) != 0;
        let ocd_debug_locked = (opbt2 & 0x1) != 0;
        let serial_prog_disabled = (opbt2 & 0x2) != 0;
        let id_slice = bytes.get(off + header_skip + 64..off + header_skip + 80);
        let id_code_default_unlocked = id_slice
            .is_none_or(|id| id.iter().all(|&b| b == 0xFF) || id.iter().all(|&b| b == 0x00));

        if !ocd_debug_locked {
            issues.push(BootSecurityIssue {
                id: "rh850_ocd_unlocked".into(),
                severity: "high".into(),
                address: addr,
                title: "RH850 OPBT on-chip debugger (OCD) unlocked".into(),
                detail: format!("OPBT2=0x{opbt2:08X} (OCD lock bit unset)"),
            });
        }
        if !serial_prog_disabled {
            issues.push(BootSecurityIssue {
                id: "rh850_serial_prog_open".into(),
                severity: "medium".into(),
                address: addr,
                title: "RH850 OPBT serial flash programming permitted".into(),
                detail: format!("OPBT2=0x{opbt2:08X} (serial programming disable bit unset)"),
            });
        }
        if !icu_enabled {
            issues.push(BootSecurityIssue {
                id: "rh850_icu_disabled".into(),
                severity: "high".into(),
                address: addr,
                title: "RH850 ICU-S/ICU-M security module disabled in OPBT1".into(),
                detail: format!("OPBT1=0x{opbt1:08X}"),
            });
        }
        if id_code_default_unlocked {
            issues.push(BootSecurityIssue {
                id: "rh850_default_id_code".into(),
                severity: "high".into(),
                address: addr,
                title: "RH850 OCD ID-code is default (all-0xFF/0x00)".into(),
                detail: "Debug authentication accepts blank default ID code.".into(),
            });
        }

        out.push(Rh850OpbtInfo {
            address: addr,
            offset: off,
            opbt_words: words,
            icu_enabled,
            ocd_debug_locked,
            serial_prog_disabled,
            id_code_default_unlocked,
        });
    }

    (out, issues)
}

/// Scan a memory region for all supported automotive MCU boot/security configuration headers.
pub fn scan_boot_security_headers(
    bytes: &[u8],
    base_addr: u64,
    arch_hint: Option<Architecture>,
) -> BootSecurityReport {
    let mut report = BootSecurityReport::default();

    let scan_tricore = arch_hint.is_none_or(|a| a == Architecture::TriCore)
        || (0xAF40_0000..=0xAF40_5FFF).contains(&base_addr);
    if scan_tricore {
        let (ucbs, issues) = scan_aurix_ucbs(bytes, base_addr);
        report.aurix_ucbs.extend(ucbs);
        report.issues.extend(issues);
    }

    let scan_nxp = arch_hint.is_none_or(|a| {
        matches!(
            a,
            Architecture::PowerPc32
                | Architecture::PowerPcVle
                | Architecture::Arm
                | Architecture::Thumb
        )
    });
    if scan_nxp {
        let (nxp, issues) = scan_nxp_boot_headers(bytes, base_addr);
        report.nxp_boot.extend(nxp);
        report.issues.extend(issues);
    }

    let scan_rh850 = arch_hint.is_none_or(|a| a == Architecture::Rh850)
        || (0xFF32_0000..=0xFF32_01FF).contains(&base_addr);
    if scan_rh850 {
        let (opbt, issues) = scan_rh850_opbt(bytes, base_addr);
        report.rh850_opbt.extend(opbt);
        report.issues.extend(issues);
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_aurix_ucb_dbg_hsmcfg_and_pflash_posture() {
        let mut dflash = vec![0xFFu8; 21 * 0x200];
        // UCB_BMHD0 at 0xAF40_0000
        dflash[0..2].copy_from_slice(&0x000Bu16.to_le_bytes());
        dflash[2..4].copy_from_slice(&0xB359u16.to_le_bytes());
        dflash[4..8].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        let bmhd_crc = crc32fast::hash(&dflash[0..8]);
        dflash[8..12].copy_from_slice(&bmhd_crc.to_le_bytes());
        dflash[12..16].copy_from_slice(&(!bmhd_crc).to_le_bytes());
        dflash[16..20].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());

        // UCB_PFLASH at slot 16 (0xAF40_2000): unlocked/zero protection
        let pflash_off = 16 * 0x200;
        dflash[pflash_off..pflash_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dflash[pflash_off + 0x1F0..pflash_off + 0x1F4]
            .copy_from_slice(&0x4321_1234u32.to_le_bytes());

        // UCB_DBG at slot 18 (0xAF40_2400): unlocked debug
        let dbg_off = 18 * 0x200;
        dflash[dbg_off..dbg_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dflash[dbg_off + 0x1F0..dbg_off + 0x1F4].copy_from_slice(&0x4321_1234u32.to_le_bytes());

        // UCB_HSMCFG at slot 19 (0xAF40_2600): HSM disabled
        let hsm_off = 19 * 0x200;
        dflash[hsm_off..hsm_off + 4].copy_from_slice(&0u32.to_le_bytes());
        dflash[hsm_off + 4..hsm_off + 8].copy_from_slice(&0x8004_0000u32.to_le_bytes());
        dflash[hsm_off + 8..hsm_off + 12].copy_from_slice(&0x000Fu32.to_le_bytes());
        dflash[hsm_off + 0x1F0..hsm_off + 0x1F4].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());

        let rep = scan_boot_security_headers(&dflash, 0xAF40_0000, Some(Architecture::TriCore));
        assert!(rep.aurix_ucbs.iter().any(|u| u.slot_name == "UCB_BMHD0"));
        assert!(
            rep.aurix_ucbs
                .iter()
                .any(|u| u.slot_name == "UCB_DBG" && u.dbg_interface_locked == Some(false))
        );
        assert!(
            rep.aurix_ucbs
                .iter()
                .any(|u| u.slot_name == "UCB_HSMCFG" && u.hsm_boot_enabled == Some(false))
        );
        assert!(rep.issues.iter().any(|i| i.id == "aurix_ucb_dbg_unlocked"));
        assert!(rep.issues.iter().any(|i| i.id == "aurix_hsm_boot_disabled"));
        assert!(rep.issues.iter().any(|i| i.id == "aurix_flash_unprotected"));
    }

    #[test]
    fn scans_nxp_rchw_ivt_and_rh850_opbt_with_hardened_negative_control() {
        // 1. MPC57xx RCHW + S32K IVT
        let mut nxp = vec![0u8; 0x2000];
        nxp[0..2].copy_from_slice(&0x015Au16.to_be_bytes()); // VLE enabled, debug unlocked
        nxp[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        // S32K3 IVT at 0x1000 with HSE missing and CUST_DEL
        nxp[0x1000..0x1004].copy_from_slice(&0x5AA5_5AA5u32.to_le_bytes());
        nxp[0x100C..0x1010].copy_from_slice(&0x0040_2000u32.to_le_bytes());
        let nxp_rep = scan_boot_security_headers(&nxp, 0x0000_0000, Some(Architecture::PowerPcVle));
        assert_eq!(nxp_rep.nxp_boot.len(), 2);
        assert!(
            nxp_rep
                .issues
                .iter()
                .any(|i| i.id == "nxp_rchw_debug_unlocked")
        );
        assert!(nxp_rep.issues.iter().any(|i| i.id == "nxp_hse_missing"));

        // 2. Hardened RH850 OPBT vs unlocked RH850 OPBT
        let mut rh_hardened = Vec::new();
        rh_hardened.extend_from_slice(b"RH850OPB");
        for i in 0..16u32 {
            let word: u32 = match i {
                1 => 0x0000_0001, // ICU enabled
                2 => 0x0000_0003, // OCD locked + serial prog disabled
                _ => 0,
            };
            rh_hardened.extend_from_slice(&word.to_le_bytes());
        }
        rh_hardened.extend_from_slice(&[0x42u8; 16]); // non-default ID code
        let hard_rep =
            scan_boot_security_headers(&rh_hardened, 0xFF32_0000, Some(Architecture::Rh850));
        assert_eq!(hard_rep.rh850_opbt.len(), 1);
        assert!(hard_rep.issues.is_empty(), "{:?}", hard_rep.issues);

        // Random ASCII/zeros should produce 0 boot-header FPs
        let noise = vec![0x41u8; 4096];
        let noise_rep = scan_boot_security_headers(&noise, 0x0800_0000, None);
        assert!(noise_rep.aurix_ucbs.is_empty());
        assert!(noise_rep.nxp_boot.is_empty());
        assert!(noise_rep.rh850_opbt.is_empty());
        assert!(noise_rep.issues.is_empty());
    }

    #[test]
    fn scans_tc3xx_orig_copy_conflict_s32g_le_ivt_and_tagless_rh850_opbt() {
        // 1. AURIX TC3xx ORIG vs COPY conflict + invalid HSM boot VA
        let mut dflash = vec![0xFFu8; 21 * 0x200];
        dflash[0..2].copy_from_slice(&0x000Bu16.to_le_bytes());
        dflash[2..4].copy_from_slice(&0xB359u16.to_le_bytes());
        dflash[4..8].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        let crc = crc32fast::hash(&dflash[0..8]);
        dflash[8..12].copy_from_slice(&crc.to_le_bytes());
        dflash[12..16].copy_from_slice(&(!crc).to_le_bytes());
        dflash[16..20].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());
        // BMHD0_COPY @ slot 8 with corrupt CRC
        let copy_off = 8 * 0x200;
        dflash[copy_off..copy_off + 2].copy_from_slice(&0x000Bu16.to_le_bytes());
        dflash[copy_off + 2..copy_off + 4].copy_from_slice(&0xB359u16.to_le_bytes());
        dflash[copy_off + 4..copy_off + 8].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        dflash[copy_off + 8..copy_off + 12].copy_from_slice(&0x1111_2222u32.to_le_bytes());
        // UCB_HSMCFG @ slot 19 enabled with unmapped HSM VA 0x80F0_0000
        let hsm_off = 19 * 0x200;
        dflash[hsm_off..hsm_off + 4].copy_from_slice(&1u32.to_le_bytes());
        dflash[hsm_off + 4..hsm_off + 8].copy_from_slice(&0x80F0_0000u32.to_le_bytes());
        dflash[hsm_off + 0x1F0..hsm_off + 0x1F4].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());
        let tc = scan_boot_security_headers(&dflash, 0xAF40_0000, Some(Architecture::TriCore));
        assert!(
            tc.aurix_ucbs
                .iter()
                .any(|u| u.slot_name == "UCB_BMHD0_COPY")
        );
        assert!(
            tc.issues
                .iter()
                .any(|i| i.id == "aurix_ucb_orig_copy_mismatch")
        );
        assert!(
            tc.issues
                .iter()
                .any(|i| i.id == "aurix_hsm_boot_addr_invalid")
        );

        // 2. S32G LE 0xD1 IVT with self_ptr == 0
        let mut s32g = vec![0xFFu8; 0x100];
        s32g[0] = 0xD1;
        s32g[1] = 0x60;
        s32g[2..4].copy_from_slice(&0x0060u16.to_le_bytes());
        s32g[4..8].copy_from_slice(&0u32.to_le_bytes());
        s32g[12..16].copy_from_slice(&0x3400_1000u32.to_le_bytes());
        s32g[20..24].copy_from_slice(&0u32.to_le_bytes());
        s32g[24..28].copy_from_slice(&0u32.to_le_bytes());
        let srep = scan_boot_security_headers(&s32g, 0, Some(Architecture::Arm));
        assert_eq!(srep.nxp_boot.len(), 1);
        assert!(srep.issues.iter().any(|i| i.id == "nxp_hse_missing"));
        assert!(srep.issues.iter().any(|i| i.id == "nxp_debug_unlocked"));

        // 3. Tagless RH850 OPBT dump at base 0x0
        let mut opbt = vec![0u8; 0x100];
        opbt[0..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        opbt[4..8].copy_from_slice(&1u32.to_le_bytes());
        let orep = scan_boot_security_headers(&opbt, 0, Some(Architecture::Rh850));
        assert_eq!(orep.rh850_opbt.len(), 1);
        assert!(orep.issues.iter().any(|i| i.id == "rh850_ocd_unlocked"));
    }
}
