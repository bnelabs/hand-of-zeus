mod vfp;

use crate::decode::{Flow, Instruction, arm_address_target, signed_immediate};
use yaxpeax_arch::{Decoder as YaxDecoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, InstDecoder, Opcode, Operand};
use zeus_core::arch::Architecture;

pub fn decode_one(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    // Handle ARMv7/Thumb PC-relative ADR/ADDW/SUBW directly so signed +/- PC semantics are exact.
    if let Some(pc_rel) = decode_pc_relative_addr(arch, bytes, address) {
        return Some(pc_rel);
    }
    if arch == Architecture::Thumb
        && let Some(extra) = decode_thumb2_extra(bytes, address)
    {
        return Some(extra);
    }
    if arch == Architecture::Arm
        && let Some(extra) = decode_arm_extra(bytes, address)
    {
        return Some(extra);
    }

    let decoder = match arch {
        Architecture::Thumb => InstDecoder::default_thumb(),
        Architecture::Arm => InstDecoder::default(),
        _ => return None,
    };
    let mut reader = U8Reader::new(bytes);
    let insn = decoder.decode(&mut reader).ok()?;
    let size = insn.len().to_const() as u8;
    if size == 0 || usize::from(size) > bytes.len() {
        return None;
    }

    let raw = format!("{insn}");
    let (mut mnemonic, mut operands) = split_armv7(&raw);

    let mut resolved_branch_target = None;
    if let Some(target) = extract_branch_target(arch, &insn, address) {
        resolved_branch_target = Some(target);
        operands = replace_relative_operand(&operands, target);
    }

    if matches!(insn.opcode, Opcode::B) && insn.condition != ConditionCode::AL {
        mnemonic = format!("b.{}", cond_suffix(insn.condition));
    }

    let flow = classify_armv7_flow(&insn, &mnemonic, &operands);
    let target = if matches!(flow, Flow::Call | Flow::Conditional | Flow::Jump) {
        resolved_branch_target
    } else {
        None
    };

    let data_target = if matches!(
        mnemonic.trim_end_matches(".w"),
        "adr" | "add" | "sub" | "addw" | "subw"
    ) {
        arm_address_target(arch, &mnemonic, &operands, address)
    } else if matches!(
        insn.opcode,
        Opcode::LDR | Opcode::LDRB | Opcode::LDRH | Opcode::LDRSB | Opcode::LDRSH | Opcode::LDRD
    ) && let Operand::RegDerefPreindexOffset(base, offset, add, false) =
        insn.operands[if insn.opcode == Opcode::LDRD { 2 } else { 1 }]
        && base.number() == 15
    {
        let address = address as u32;
        let pc = if arch == Architecture::Thumb {
            address.wrapping_add(4) & !3
        } else {
            address.wrapping_add(8)
        };
        let offset = u32::from(offset);
        Some(u64::from(if add {
            pc.wrapping_add(offset)
        } else {
            pc.wrapping_sub(offset)
        }))
    } else {
        None
    };

    Some(Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        sleigh: None,
    })
}

fn decode_pc_relative_addr(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    match arch {
        Architecture::Thumb => {
            let hw0 = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
            // T1 ADR Rd, #imm8*4: 1010 0 Rd[2:0] imm8[7:0]
            if (hw0 & 0xf800) == 0xa000 {
                let rd = (hw0 >> 8) & 0x7;
                let imm = u64::from(hw0 & 0xff) * 4;
                let pc = address.checked_add(4)? & !3;
                let target = pc.checked_add(imm)?;
                return Some(Instruction {
                    address,
                    size: 2,
                    mnemonic: "adr".into(),
                    operands: format!("r{rd}, #0x{imm:x}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: Some(target),
                    delay_slots: 0,
                    sleigh: None,
                });
            }
            // T2/T3 ADR / ADDW / SUBW Rd, PC, #imm12:
            // 1111 0 i 10 0/1 010 1111 | 0 imm3 Rd imm8
            if bytes.len() >= 4 && (hw0 & 0xfb7f) == 0xf20f {
                let hw1 = u16::from_le_bytes(bytes.get(2..4)?.try_into().ok()?);
                if (hw1 & 0x8000) == 0 {
                    let i = u64::from((hw0 >> 10) & 1);
                    let imm3 = u64::from((hw1 >> 12) & 7);
                    let imm8 = u64::from(hw1 & 0xff);
                    let imm12 = (i << 11) | (imm3 << 8) | imm8;
                    let rd = (hw1 >> 8) & 0xf;
                    let is_sub = ((hw0 >> 7) & 1) == 1;
                    let pc = address.checked_add(4)? & !3;
                    let target = if is_sub {
                        pc.checked_sub(imm12)?
                    } else {
                        pc.checked_add(imm12)?
                    };
                    let mnem = if is_sub { "subw" } else { "addw" };
                    return Some(Instruction {
                        address,
                        size: 4,
                        mnemonic: mnem.into(),
                        operands: format!("r{rd}, pc, #0x{imm12:x}"),
                        flow: Flow::Linear,
                        target: None,
                        data_target: Some(target),
                        delay_slots: 0,
                        sleigh: None,
                    });
                }
            }
            None
        }
        Architecture::Arm => {
            let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
            // Unconditional (0xE) data-processing immediate with Rn == PC (15), S == 0, opcode == ADD (4) or SUB (2)
            let cond = (word >> 28) & 0xf;
            let op_type = (word >> 25) & 0x7;
            let opcode = (word >> 21) & 0xf;
            let s = (word >> 20) & 1;
            let rn = (word >> 16) & 0xf;
            if cond == 0xe
                && op_type == 0b001
                && s == 0
                && rn == 15
                && matches!(opcode, 0b0010 | 0b0100)
            {
                let rd = (word >> 12) & 0xf;
                let rot = ((word >> 8) & 0xf) * 2;
                let imm = (word & 0xff).rotate_right(rot);
                let pc = address.checked_add(8)?;
                let is_sub = opcode == 0b0010;
                let target = if is_sub {
                    pc.checked_sub(u64::from(imm))?
                } else {
                    pc.checked_add(u64::from(imm))?
                };
                let mnem = if is_sub { "sub" } else { "add" };
                return Some(Instruction {
                    address,
                    size: 4,
                    mnemonic: mnem.into(),
                    operands: format!("r{rd}, pc, #0x{imm:x}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: Some(target),
                    delay_slots: 0,
                    sleigh: None,
                });
            }
            None
        }
        _ => None,
    }
}

fn extract_branch_target(
    arch: Architecture,
    insn: &yaxpeax_arm::armv7::Instruction,
    address: u64,
) -> Option<u64> {
    for op in &insn.operands {
        match *op {
            Operand::BranchOffset(delta) => {
                // yaxpeax-arm stores signed word offset (already +2 in ARM mode); byte delta is delta << 2
                let byte_delta = i64::from(delta) << 2;
                return address.checked_add_signed(byte_delta);
            }
            Operand::BranchThumbOffset(delta) => {
                // Thumb branch displacement in halfwords relative to PC (address + 4).
                // For Thumb `BLX <label>`, target is Align(PC, 4) + imm.
                let byte_delta = i64::from(delta) << 1;
                let base = match (arch, insn.opcode) {
                    (Architecture::Thumb, Opcode::BLX) => address.checked_add(4)? & !3,
                    (Architecture::Thumb, _) => address.checked_add(4)?,
                    (Architecture::Arm, _) => address.checked_add(8)?,
                    _ => address,
                };
                return base.checked_add_signed(byte_delta);
            }
            _ => {}
        }
    }
    None
}

fn replace_relative_operand(operands: &str, target: u64) -> String {
    if let Some((prefix, _)) = operands.rsplit_once(',') {
        format!("{}, 0x{:x}", prefix.trim_end(), target)
    } else {
        format!("0x{:x}", target)
    }
}

fn cond_suffix(cond: ConditionCode) -> &'static str {
    match cond {
        ConditionCode::EQ => "eq",
        ConditionCode::NE => "ne",
        ConditionCode::HS => "hs",
        ConditionCode::LO => "lo",
        ConditionCode::MI => "mi",
        ConditionCode::PL => "pl",
        ConditionCode::VS => "vs",
        ConditionCode::VC => "vc",
        ConditionCode::HI => "hi",
        ConditionCode::LS => "ls",
        ConditionCode::GE => "ge",
        ConditionCode::LT => "lt",
        ConditionCode::GT => "gt",
        ConditionCode::LE => "le",
        ConditionCode::AL => "",
    }
}

fn split_armv7(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    let (mnemonic, raw_operands) = match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim()),
        None => (trimmed.to_ascii_lowercase(), ""),
    };
    let operands = normalize_armv7_operands(raw_operands);
    (mnemonic, operands)
}

fn normalize_armv7_operands(raw: &str) -> String {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(current.trim().to_owned());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_owned());
    }
    let normalized: Vec<String> = parts
        .into_iter()
        .map(|part| {
            let part = part
                .replace("r13", "sp")
                .replace("r14", "lr")
                .replace("r15", "pc");
            if let Some(rest) = part.strip_prefix("$+")
                && let Some(val) = signed_immediate(rest)
            {
                return format!("#0x{val:x}");
            }
            part
        })
        .collect();
    normalized.join(", ")
}

fn classify_armv7_flow(
    insn: &yaxpeax_arm::armv7::Instruction,
    mnemonic: &str,
    operands: &str,
) -> Flow {
    let base = mnemonic.trim_end_matches(".w");
    let uncond = insn.condition == ConditionCode::AL;
    if uncond
        && ((base == "bx" && operands == "lr")
            || (base == "pop" && operands.trim_end_matches('}').ends_with("pc")))
    {
        return Flow::Return;
    }
    match insn.opcode {
        Opcode::BL | Opcode::BLX => {
            if uncond {
                Flow::Call
            } else {
                Flow::Linear
            }
        }
        Opcode::B if uncond => Flow::Jump,
        Opcode::B => Flow::Conditional,
        Opcode::BX | Opcode::BXJ => {
            if uncond {
                Flow::Jump
            } else {
                Flow::Linear
            }
        }
        Opcode::CBZ | Opcode::CBNZ => Flow::Conditional,
        _ => Flow::Linear,
    }
}

fn thumb_reg_name(idx: u16) -> String {
    match idx {
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        _ => format!("r{idx}"),
    }
}

fn thumb_sysm_name(sysm: u16) -> String {
    match sysm {
        0 => "apsr".to_string(),
        1 => "iapsr".to_string(),
        2 => "eapsr".to_string(),
        3 => "xpsr".to_string(),
        5 => "ipsr".to_string(),
        6 => "epsr".to_string(),
        7 => "iepsr".to_string(),
        8 => "msp".to_string(),
        9 => "psp".to_string(),
        16 => "primask".to_string(),
        17 => "basepri".to_string(),
        18 => "basepri_max".to_string(),
        19 => "faultmask".to_string(),
        20 => "control".to_string(),
        _ => format!("sysm_{sysm}"),
    }
}

fn arm_cond_name(cond: u8) -> &'static str {
    match cond & 0xF {
        0 => "eq",
        1 => "ne",
        2 => "hs",
        3 => "lo",
        4 => "mi",
        5 => "pl",
        6 => "vs",
        7 => "vc",
        8 => "hi",
        9 => "ls",
        10 => "ge",
        11 => "lt",
        12 => "gt",
        13 => "le",
        _ => "al",
    }
}

fn decode_thumb2_extra(bytes: &[u8], address: u64) -> Option<Instruction> {
    let hw0 = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);

    // 16-bit IT block: 1011 1111 firstcond[7:4] mask[3:0] (mask != 0)
    if (hw0 & 0xFF00) == 0xBF00 && (hw0 & 0x000F) != 0 {
        let firstcond = ((hw0 >> 4) & 0x0F) as u8;
        let mask = (hw0 & 0x0F) as u8;
        let trailing = mask.trailing_zeros() as usize;
        let count = 4 - trailing;
        let mut mnem = String::from("it");
        let fc_lsb = firstcond & 1;
        for i in 1..count {
            let bit = 4 - i;
            if ((mask >> bit) & 1) == fc_lsb {
                mnem.push('t');
            } else {
                mnem.push('e');
            }
        }
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: mnem,
            operands: arm_cond_name(firstcond).to_string(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // B (conditional), T1. The architectural PC is the instruction address plus four.
    let condition = ((hw0 >> 8) & 15) as u8;
    if hw0 & 0xf000 == 0xd000 && condition < 14 {
        let displacement = i32::from(hw0 as u8 as i8) * 2;
        let target = u64::from(
            (address as u32)
                .wrapping_add(4)
                .wrapping_add_signed(displacement),
        );
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: format!("b.{}", arm_cond_name(condition)),
            operands: format!("0x{target:x}"),
            flow: Flow::Conditional,
            target: Some(target),
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 16-bit CBZ / CBNZ: 1011 op 0 i 1 imm5[4:0] Rn[2:0]
    if (hw0 & 0xF500) == 0xB100 {
        let is_nz = ((hw0 >> 11) & 1) == 1;
        let i_bit = u64::from((hw0 >> 9) & 1);
        let imm5 = u64::from((hw0 >> 3) & 0x1F);
        let rn = hw0 & 0x7;
        let target = address
            .wrapping_add(4)
            .wrapping_add((i_bit << 6) | (imm5 << 1));
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: if is_nz { "cbnz" } else { "cbz" }.into(),
            operands: format!("r{rn}, 0x{target:x}"),
            flow: Flow::Conditional,
            target: Some(target),
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 16-bit CPSIE / CPSID: 1011 0110 011 im 00 i f
    if (hw0 & 0xFFE0) == 0xB660 && (hw0 & 0x000C) == 0 {
        let disable = ((hw0 >> 4) & 1) == 1;
        let mut flags = String::new();
        if (hw0 & 0x2) != 0 {
            flags.push('i');
        }
        if (hw0 & 0x1) != 0 {
            flags.push('f');
        }
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: if disable { "cpsid" } else { "cpsie" }.into(),
            operands: flags,
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 16-bit SVC #imm8: 1101 1111 imm8
    if (hw0 & 0xFF00) == 0xDF00 {
        let imm8 = hw0 & 0xFF;
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: "svc".into(),
            operands: format!("#0x{imm8:x}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 32-bit Thumb-2 encodings
    if bytes.len() < 4 {
        return None;
    }
    let hw1 = u16::from_le_bytes(bytes.get(2..4)?.try_into().ok()?);
    if let Some(vfp) = vfp::decode(hw0, hw1, address) {
        return Some(vfp);
    }

    // TBB / TBH: 1110 1000 1101 Rn | 1111 0000 000 H Rm
    if (hw0 & 0xFFF0) == 0xE8D0 && (hw1 & 0xFFE0) == 0xF000 {
        let rn = thumb_reg_name(hw0 & 0xF);
        let rm = thumb_reg_name(hw1 & 0xF);
        let is_h = ((hw1 >> 4) & 1) == 1;
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: if is_h { "tbh" } else { "tbb" }.into(),
            operands: if is_h {
                format!("[{rn}, {rm}, lsl #1]")
            } else {
                format!("[{rn}, {rm}]")
            },
            flow: Flow::Jump,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // UBFX / SBFX: 1111 0 0 11 x 10 0 Rn | 0 imm3 Rd imm2 0 widthm1
    if ((hw0 & 0xFFF0) == 0xF3C0 || (hw0 & 0xFFF0) == 0xF340) && (hw1 & 0x8020) == 0 {
        let unsigned = (hw0 & 0x0080) != 0;
        let rn = thumb_reg_name(hw0 & 0xF);
        let rd = thumb_reg_name((hw1 >> 8) & 0xF);
        let lsb = (((hw1 >> 12) & 0x7) << 2) | ((hw1 >> 6) & 0x3);
        let width = (hw1 & 0x1F) + 1;
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: if unsigned { "ubfx" } else { "sbfx" }.into(),
            operands: format!("{rd}, {rn}, #{lsb}, #{width}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // BFI / BFC: 1111 0 0 11 0 11 0 Rn | 0 imm3 Rd imm2 0 msb
    if (hw0 & 0xFFF0) == 0xF360 && (hw1 & 0x8020) == 0 {
        let rn_idx = hw0 & 0xF;
        let rd = thumb_reg_name((hw1 >> 8) & 0xF);
        let lsb = (((hw1 >> 12) & 0x7) << 2) | ((hw1 >> 6) & 0x3);
        let msb = hw1 & 0x1F;
        if msb >= lsb {
            let width = msb - lsb + 1;
            if rn_idx == 15 {
                return Some(Instruction {
                    address,
                    size: 4,
                    mnemonic: "bfc".into(),
                    operands: format!("{rd}, #{lsb}, #{width}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    sleigh: None,
                });
            }
            let rn = thumb_reg_name(rn_idx);
            return Some(Instruction {
                address,
                size: 4,
                mnemonic: "bfi".into(),
                operands: format!("{rd}, {rn}, #{lsb}, #{width}"),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                sleigh: None,
            });
        }
    }

    // MRS Rd, sysreg: 1111 0011 1110 1111 | 1000 Rd sysm[7:0]
    if hw0 == 0xF3EF && (hw1 & 0xF000) == 0x8000 {
        let rd = thumb_reg_name((hw1 >> 8) & 0xF);
        let sysm = thumb_sysm_name(hw1 & 0xFF);
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "mrs".into(),
            operands: format!("{rd}, {sysm}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // MSR sysreg, Rn: 1111 0011 1000 Rn | 1000 mask 0000/sysm[7:0]
    if (hw0 & 0xFFF0) == 0xF380 && (hw1 & 0xF000) == 0x8000 {
        let rn = thumb_reg_name(hw0 & 0xF);
        let sysm = thumb_sysm_name(hw1 & 0xFF);
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "msr".into(),
            operands: format!("{sysm}, {rn}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 32-bit Thumb-2 RBIT: 1111 1010 1001 Rm | 1111 Rd 1010 Rm
    if (hw0 & 0xFFF0) == 0xFA90 && (hw1 & 0xF0F0) == 0xF0A0 {
        let rm = thumb_reg_name(hw0 & 0xF);
        let rd = thumb_reg_name((hw1 >> 8) & 0xF);
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "rbit".into(),
            operands: format!("{rd}, {rm}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    // 32-bit Thumb-2 SDIV / UDIV: 1111 1011 10x1 Rn | 1111 Rd 1111 Rm
    if matches!(hw0 & 0xFFF0, 0xFB90 | 0xFBB0) && (hw1 & 0xF0F0) == 0xF0F0 {
        let is_udiv = (hw0 & 0x0020) != 0;
        let rn = thumb_reg_name(hw0 & 0xF);
        let rd = thumb_reg_name((hw1 >> 8) & 0xF);
        let rm = thumb_reg_name(hw1 & 0xF);
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: if is_udiv { "udiv" } else { "sdiv" }.into(),
            operands: format!("{rd}, {rn}, {rm}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }

    None
}

fn decode_arm_extra(bytes: &[u8], address: u64) -> Option<Instruction> {
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let cond_bits = ((word >> 28) & 0xF) as u8;
    if cond_bits == 0xF {
        return None;
    }
    let cond = arm_cond_name(cond_bits);
    let suf = if cond == "al" { "" } else { cond };
    let make = |mnem: &str, operands: String| Instruction {
        address,
        size: 4,
        mnemonic: format!("{mnem}{suf}"),
        operands,
        flow: Flow::Linear,
        target: None,
        data_target: None,
        delay_slots: 0,
        sleigh: None,
    };

    // RBIT / REV / REV16 / REVSH
    match word & 0x0FFF_0FF0 {
        0x06FF_0F30 => {
            let rd = thumb_reg_name(((word >> 12) & 0xF) as u16);
            let rm = thumb_reg_name((word & 0xF) as u16);
            return Some(make("rbit", format!("{rd}, {rm}")));
        }
        0x06BF_0F30 => {
            let rd = thumb_reg_name(((word >> 12) & 0xF) as u16);
            let rm = thumb_reg_name((word & 0xF) as u16);
            return Some(make("rev", format!("{rd}, {rm}")));
        }
        0x06BF_0FB0 => {
            let rd = thumb_reg_name(((word >> 12) & 0xF) as u16);
            let rm = thumb_reg_name((word & 0xF) as u16);
            return Some(make("rev16", format!("{rd}, {rm}")));
        }
        0x06FF_0FB0 => {
            let rd = thumb_reg_name(((word >> 12) & 0xF) as u16);
            let rm = thumb_reg_name((word & 0xF) as u16);
            return Some(make("revsh", format!("{rd}, {rm}")));
        }
        _ => {}
    }

    // MOVW / MOVT
    if matches!(word & 0x0FF0_0000, 0x0300_0000 | 0x0340_0000) {
        let is_t = (word & 0x0040_0000) != 0;
        let rd = thumb_reg_name(((word >> 12) & 0xF) as u16);
        let imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        return Some(make(
            if is_t { "movt" } else { "movw" },
            format!("{rd}, #0x{imm16:x}"),
        ));
    }

    // SDIV / UDIV
    if matches!(word & 0x0FF0_F0F0, 0x0710_F010 | 0x0730_F010) {
        let is_u = (word & 0x0020_0000) != 0;
        let rd = thumb_reg_name(((word >> 16) & 0xF) as u16);
        let rm = thumb_reg_name(((word >> 8) & 0xF) as u16);
        let rn = thumb_reg_name((word & 0xF) as u16);
        return Some(make(
            if is_u { "udiv" } else { "sdiv" },
            format!("{rd}, {rn}, {rm}"),
        ));
    }

    None
}

#[cfg(test)]
mod thumb_vfp_tests {
    use super::*;

    #[test]
    fn short_conditional_branch_uses_thumb_pc_and_sign_extension() {
        for (bytes, target) in [([0x28, 0xdb], 0x1056), ([0xfe, 0xd1], 0x1002)] {
            let branch = decode_one(Architecture::Thumb, &bytes, 0x1002).unwrap();
            assert_eq!(branch.flow, Flow::Conditional);
            assert_eq!(branch.target, Some(target));
        }
    }

    #[test]
    fn vfp_register_fields_distinguish_single_double_compare_and_writeback() {
        for (code, op, operands) in [
            ([0x72, 0xee, 0xa3, 0x1b], "vadd.f64", "d17, d18, d19"),
            ([0xe1, 0xee, 0x61, 0x0a], "vfms.f32", "s1, s2, s3"),
            ([0xf5, 0xee, 0xc0, 0x1b], "vcmpe.f64", "d17, #0.0"),
            ([0xf1, 0xee, 0x10, 0xfa], "vmrs", "apsr_nzcv, fpscr"),
            ([0x20, 0xed, 0x02, 0x0b], "vstmdb", "r0!, {d0}"),
            ([0xfd, 0xec, 0x03, 0x1a], "vpop", "{s3, s4, s5}"),
        ] {
            let item = decode_one(Architecture::Thumb, &code, 0).unwrap();
            assert_eq!(
                (item.mnemonic.as_str(), item.operands.as_str(), item.size),
                (op, operands, 4)
            );
        }
    }

    #[test]
    fn vfp_stores_loads_and_immediates_keep_the_full_thumb_instruction() {
        for (bytes, mnemonic, operands, target) in [
            ([0x48, 0xed, 0x06, 0x8a], "vstr", "s17, [r8, #-24]", None),
            (
                [0x5f, 0xed, 0x06, 0x8a],
                "vldr",
                "s17, [pc, #-24]",
                Some(0xfec),
            ),
            (
                [0x9f, 0xed, 0x03, 0xfb],
                "vldr",
                "d15, [pc, #12]",
                Some(0x1010),
            ),
            ([0xff, 0xee, 0x08, 0x8a], "vmov.f32", "s17, #-1.5", None),
            ([0xf4, 0xee, 0x00, 0x1b], "vmov.f64", "d17, #0.125", None),
        ] {
            let row = decode_one(Architecture::Thumb, &bytes, 0x1002).unwrap();
            assert_eq!(
                (
                    row.size,
                    row.mnemonic.as_str(),
                    row.operands.as_str(),
                    row.data_target
                ),
                (4, mnemonic, operands, target)
            );
            assert_eq!(row.flow, Flow::Linear);
        }
        assert!(vfp::decode(0xeeb0, 0x0a60, 0x1002).is_some()); // VMOV register form is distinct from an immediate.
    }
}
