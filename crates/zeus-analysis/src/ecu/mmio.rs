#![forbid(unsafe_code)]

use crate::{Analysis, ecu_workspace::ipc_values};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeus_core::arch::Architecture;
pub use zeus_firmware::{SvdAccess, SvdField, SvdMap, SvdRegister};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EcuMmioReference {
    pub instruction: u64,
    pub function: u64,
    pub address: u64,
    pub register_address: u64,
    pub width: u8,
    pub write: bool,
    pub peripheral: String,
    pub register: String,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<SvdAccess>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SvdField>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EcuMmioReport {
    pub device: String,
    pub functions_scanned: usize,
    pub functions_skipped: usize,
    pub references: Vec<EcuMmioReference>,
}

pub fn ecu_mmio_map(architecture: Architecture, vendor: Option<SvdMap>) -> SvdMap {
    let mut map = SvdMap::default();
    if matches!(architecture, Architecture::Arm | Architecture::Thumb) {
        map.device_name = "Arm Cortex-M system control space".into();
        let mut add = |peripheral: &str, name: &str, address, size_bits| {
            map.registers.insert(
                address,
                SvdRegister {
                    peripheral: peripheral.into(),
                    name: name.into(),
                    address,
                    size_bits,
                    description: String::new(),
                    access: None,
                    fields: Vec::new(),
                },
            );
        };
        // CMSIS Core (Cortex-M3/M4) system-control space.
        for (offset, name) in ["CTRL", "LOAD", "VAL", "CALIB"].into_iter().enumerate() {
            add("SysTick", name, 0xe000_e010 + (offset * 4) as u64, 32);
        }
        for (offset, name) in [
            (0x00, "CPUID"),
            (0x04, "ICSR"),
            (0x08, "VTOR"),
            (0x0c, "AIRCR"),
            (0x10, "SCR"),
            (0x14, "CCR"),
            (0x18, "SHPR1"),
            (0x1c, "SHPR2"),
            (0x20, "SHPR3"),
            (0x24, "SHCSR"),
            (0x28, "CFSR"),
            (0x2c, "HFSR"),
            (0x30, "DFSR"),
            (0x34, "MMFAR"),
            (0x38, "BFAR"),
            (0x3c, "AFSR"),
            (0x88, "CPACR"),
        ] {
            add("SCB", name, 0xe000_ed00 + offset, 32);
        }
        for (offset, name) in [
            (0, "ISER"),
            (0x80, "ICER"),
            (0x100, "ISPR"),
            (0x180, "ICPR"),
            (0x200, "IABR"),
        ] {
            for word in 0..8 {
                add(
                    "NVIC",
                    &format!("{name}{word}"),
                    0xe000_e100 + offset + word * 4,
                    32,
                );
            }
        }
        for irq in 0..240 {
            add("NVIC", &format!("IP{irq}"), 0xe000_e400 + irq, 8);
        }
        // NXP S32K3/S32G HSE Message Unit (MU) & ARM-side HSM Bridge
        for (name, addr) in [
            ("MU_CR", 0x4038_c100),
            ("MU_SR", 0x4038_c104),
            ("MU_FCR", 0x4038_c110),
            ("MU_FSR", 0x4038_c114),
            ("MU_TR0", 0x4038_c200),
            ("MU_TR1", 0x4038_c204),
            ("MU_TR2", 0x4038_c208),
            ("MU_TR3", 0x4038_c20c),
            ("MU_RR0", 0x4038_c280),
            ("MU_RR1", 0x4038_c284),
            ("MU_RR2", 0x4038_c288),
            ("MU_RR3", 0x4038_c28c),
            ("HSM_HT2HSMS", 0xe800_0020),
            ("HSM_HSM2HTS", 0xe800_0024),
            ("HSM_HT2HSMF", 0xe800_0028),
            ("HSM_HSM2HTF", 0xe800_002c),
            ("HSM_HSM2HTIE", 0xe800_0030),
            ("HSM_HSM2HTIS", 0xe800_0034),
            ("HSM_HT2HSMIE", 0xe800_0038),
            ("HSM_HT2HSMIS", 0xe800_003c),
        ] {
            add(
                if addr >= 0xe800_0000 {
                    "HSM_BRIDGE"
                } else {
                    "HSE_MU"
                },
                name,
                addr,
                32,
            );
        }
    }
    if matches!(
        architecture,
        Architecture::PowerPc32 | Architecture::PowerPcVle
    ) {
        map.device_name = "NXP MPC57xx HSE / CSEc Message Unit".into();
        for (name, addr, access) in [
            ("MU_CR", 0x4038_c100, SvdAccess::ReadWrite),
            ("MU_SR", 0x4038_c104, SvdAccess::ReadOnly),
            ("MU_TR0", 0x4038_c200, SvdAccess::ReadWrite),
            ("MU_TR1", 0x4038_c204, SvdAccess::ReadWrite),
            ("MU_RR0", 0x4038_c280, SvdAccess::ReadOnly),
            ("MU_RR1", 0x4038_c284, SvdAccess::ReadOnly),
        ] {
            map.registers.insert(
                addr,
                SvdRegister {
                    peripheral: "HSE_MU".into(),
                    name: name.into(),
                    address: addr,
                    size_bits: 32,
                    description: String::new(),
                    access: Some(access),
                    fields: Vec::new(),
                },
            );
        }
    }
    if architecture == Architecture::Rh850 {
        map.device_name = "Renesas RH850 ICU-M / ICU-S Security Mailbox".into();
        for (name, addr, access) in [
            ("ICUM_CMD", 0xff20_0000, SvdAccess::ReadWrite),
            ("ICUM_STS", 0xff20_0004, SvdAccess::ReadOnly),
            ("ICUM_DATA0", 0xff20_0008, SvdAccess::ReadWrite),
            ("ICUM_DATA1", 0xff20_000c, SvdAccess::ReadWrite),
            ("ICUS_CMD", 0xffa0_0000, SvdAccess::ReadWrite),
            ("ICUS_STS", 0xffa0_0004, SvdAccess::ReadOnly),
        ] {
            map.registers.insert(
                addr,
                SvdRegister {
                    peripheral: "RH850_ICU".into(),
                    name: name.into(),
                    address: addr,
                    size_bits: 32,
                    description: String::new(),
                    access: Some(access),
                    fields: Vec::new(),
                },
            );
        }
    }
    if architecture == Architecture::TriCore {
        map.device_name = "AURIX TC39xB peripheral registers".into();
        // Register addresses from the Infineon TC39xB iLLD headers.
        for (peripheral, name, address, access) in [
            ("SCU", "RSTSTAT", 0xf003_6050, SvdAccess::ReadOnly),
            ("SCU", "WDTCPU0_CON0", 0xf003_624c, SvdAccess::ReadWrite),
            ("SCU", "OVCENABLE", 0xf003_61e0, SvdAccess::ReadWrite),
            ("SCU", "OVCCON", 0xf003_61e4, SvdAccess::ReadWrite),
            ("STM0", "TIM0", 0xf000_1010, SvdAccess::ReadOnly),
            ("STM0", "CMP0", 0xf000_1030, SvdAccess::ReadWrite),
            ("EVADC", "G0_ARBCFG", 0xf002_0480, SvdAccess::ReadWrite),
            ("EVADC", "G0_RES0", 0xf002_0700, SvdAccess::ReadOnly),
            ("GTM", "CLC", 0xf019_fd00, SvdAccess::ReadWrite),
            ("GTM", "TOM0_CH0_CM0", 0xf010_800c, SvdAccess::ReadWrite),
            ("CAN0", "CLC", 0xf020_8000, SvdAccess::ReadWrite),
            ("CAN0", "N0_CCCR", 0xf020_8218, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HSM_ID", 0xf004_0000, SvdAccess::ReadOnly),
            ("HSM_BRIDGE", "HT2HSMS", 0xf004_0020, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HSM2HTS", 0xf004_0024, SvdAccess::ReadOnly),
            ("HSM_BRIDGE", "HT2HSMF", 0xf004_0028, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HSM2HTF", 0xf004_002c, SvdAccess::ReadOnly),
            ("HSM_BRIDGE", "HSM2HTIE", 0xf004_0030, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HSM2HTIS", 0xf004_0034, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HT2HSMIE", 0xf004_0038, SvdAccess::ReadWrite),
            ("HSM_BRIDGE", "HT2HSMIS", 0xf004_003c, SvdAccess::ReadWrite),
        ] {
            map.registers.insert(
                address,
                SvdRegister {
                    peripheral: peripheral.into(),
                    name: name.into(),
                    address,
                    size_bits: 32,
                    description: String::new(),
                    access: Some(access),
                    fields: Vec::new(),
                },
            );
        }
    }
    if let Some(vendor) = vendor {
        map.device_name = vendor.device_name;
        map.registers.extend(vendor.registers);
        map.peripheral_types.extend(vendor.peripheral_types);
    }
    map
}

/// Report concrete load and store addresses proven by the firmware dataflow.
pub fn recover_mmio_references(
    analysis: &Analysis,
    map: &SvdMap,
    function: Option<u64>,
) -> EcuMmioReport {
    let mut report = EcuMmioReport {
        device: map.device_name.clone(),
        ..EcuMmioReport::default()
    };
    let is_cortex_m_mmio = matches!(
        analysis.layout.architecture,
        Architecture::Arm | Architecture::Thumb
    );
    if map.registers.is_empty() && !is_cortex_m_mmio {
        return report;
    }
    let selected = function.map(|start| BTreeSet::from([start]));
    let mut seen = BTreeSet::new();
    let stats = ipc_values::scan_with_selection(analysis, selected.as_ref(), |access| {
        let Some(address) = access.range.singleton() else {
            return;
        };
        if let Some(register) = map.lookup_access(address, access.width) {
            if !seen.insert((access.instruction, address, access.width, access.write)) {
                return;
            }
            report.references.push(EcuMmioReference {
                instruction: access.instruction,
                function: access.function.start,
                address,
                register_address: register.address,
                width: access.width,
                write: access.write,
                peripheral: register.peripheral.clone(),
                register: register.name.clone(),
                symbol: register.qualified_name(),
                access: register.access,
                fields: register.fields.clone(),
            });
            return;
        }
        if is_cortex_m_mmio
            && ((0x4000_0000..=0x5fff_ffff).contains(&address)
                || (0xe000_0000..=0xe00f_ffff).contains(&address))
            && analysis.layout.section(address).is_none()
        {
            if !seen.insert((access.instruction, address, access.width, access.write)) {
                return;
            }
            let peripheral = if address >= 0xe000_0000 {
                "PPB"
            } else {
                "PERIPH"
            };
            let register = format!("MMIO_{address:08X}");
            let symbol = format!("{peripheral}::{register}");
            report.references.push(EcuMmioReference {
                instruction: access.instruction,
                function: access.function.start,
                address,
                register_address: address,
                width: access.width,
                write: access.write,
                peripheral: peripheral.into(),
                register,
                symbol,
                access: None,
                fields: Vec::new(),
            });
        }
    });
    report
        .references
        .sort_unstable_by_key(|row| (row.instruction, row.address, row.width, row.write));
    report.functions_scanned = stats.functions;
    report.functions_skipped = stats.skipped;
    report
}
