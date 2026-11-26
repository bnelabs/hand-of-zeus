use crate::decode::{Flow, Instruction, arm_address_target, signed_immediate};
use yaxpeax_arch::{Decoder as YaxDecoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, InstDecoder, Opcode, Operand};
use zeus_core::arch::Architecture;

pub fn decode_one(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    // Handle ARMv7/Thumb PC-relative ADR/ADDW/SUBW directly so signed +/- PC semantics are exact.
    if let Some(pc_rel) = decode_pc_relative_addr(arch, bytes, address) {
        return Some(pc_rel);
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
                // Thumb branch displacement in halfwords relative to PC (address + 4)
                let byte_delta = i64::from(delta) << 1;
                let base = match arch {
                    Architecture::Thumb => address.checked_add(4)?,
                    Architecture::Arm => address.checked_add(8)?,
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
    if (base == "bx" && operands == "lr")
        || (base == "pop" && operands.trim_end_matches('}').ends_with("pc"))
    {
        return Flow::Return;
    }
    match insn.opcode {
        Opcode::BL | Opcode::BLX => Flow::Call,
        Opcode::B if insn.condition == ConditionCode::AL => Flow::Jump,
        Opcode::B => Flow::Conditional,
        Opcode::BX | Opcode::BXJ => Flow::Jump,
        Opcode::CBZ | Opcode::CBNZ => Flow::Conditional,
        _ => Flow::Linear,
    }
}
