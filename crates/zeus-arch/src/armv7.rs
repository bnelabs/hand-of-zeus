mod vfp;

use crate::decode::{Flow, Instruction, arm_address_target, signed_immediate};
use crate::structured::{CondCode, MemOp, OpKind, PrefixFlags, RegOp, ShiftExtend, StructuredInsn};
use yaxpeax_arch::{Decoder as YaxDecoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode, InstDecoder, Opcode, Operand, Reg, RegShift, RegShiftStyle, ShiftStyle,
};
use zeus_core::arch::{Architecture, Endian};

pub fn decode_one(
    arch: Architecture,
    code_endian: Endian,
    bytes: &[u8],
    address: u64,
) -> Option<Instruction> {
    let mut normalized = [0u8; 4];
    let bytes = if code_endian == Endian::Big {
        match arch {
            Architecture::Arm => {
                let raw = bytes.get(..4)?;
                normalized = [raw[3], raw[2], raw[1], raw[0]];
                &normalized[..4]
            }
            Architecture::Thumb => {
                let raw = bytes.get(..2)?;
                let hw0 = u16::from_be_bytes([raw[0], raw[1]]);
                if (hw0 >> 11) >= 0x1D {
                    let tail = bytes.get(2..4)?;
                    let hw1 = u16::from_be_bytes([tail[0], tail[1]]);
                    normalized[..2].copy_from_slice(&hw0.to_le_bytes());
                    normalized[2..4].copy_from_slice(&hw1.to_le_bytes());
                    &normalized[..4]
                } else {
                    normalized[..2].copy_from_slice(&hw0.to_le_bytes());
                    &normalized[..2]
                }
            }
            _ => bytes,
        }
    } else {
        bytes
    };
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
    let insn =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decoder.decode(&mut reader)))
            .ok()
            .and_then(Result::ok)?;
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

    let structured = Some(build_structured_armv7(
        arch,
        &insn,
        &mnemonic,
        resolved_branch_target,
        data_target,
    ));

    Some(Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured,
    })
}

fn armv7_reg_op(reg: Reg) -> RegOp {
    let idx = u16::from(reg.number());
    RegOp::new(thumb_reg_name(idx), idx, 32)
}

fn yax_cond_to_code(cond: ConditionCode) -> Option<CondCode> {
    Some(match cond {
        ConditionCode::EQ => CondCode::Eq,
        ConditionCode::NE => CondCode::Ne,
        ConditionCode::HS => CondCode::Cs,
        ConditionCode::LO => CondCode::Cc,
        ConditionCode::MI => CondCode::Mi,
        ConditionCode::PL => CondCode::Pl,
        ConditionCode::VS => CondCode::Vs,
        ConditionCode::VC => CondCode::Vc,
        ConditionCode::HI => CondCode::Hi,
        ConditionCode::LS => CondCode::Ls,
        ConditionCode::GE => CondCode::Ge,
        ConditionCode::LT => CondCode::Lt,
        ConditionCode::GT => CondCode::Gt,
        ConditionCode::LE => CondCode::Le,
        ConditionCode::AL => return None,
    })
}

fn arm_cond_bits_to_code(cond: u8) -> Option<CondCode> {
    Some(match cond & 0xF {
        0 => CondCode::Eq,
        1 => CondCode::Ne,
        2 => CondCode::Cs,
        3 => CondCode::Cc,
        4 => CondCode::Mi,
        5 => CondCode::Pl,
        6 => CondCode::Vs,
        7 => CondCode::Vc,
        8 => CondCode::Hi,
        9 => CondCode::Ls,
        10 => CondCode::Ge,
        11 => CondCode::Lt,
        12 => CondCode::Gt,
        13 => CondCode::Le,
        _ => return None,
    })
}

fn yax_shift_to_extend(style: ShiftStyle, imm: u8) -> ShiftExtend {
    match style {
        ShiftStyle::LSL => ShiftExtend::Lsl(imm),
        ShiftStyle::LSR => ShiftExtend::Lsr(imm),
        ShiftStyle::ASR => ShiftExtend::Asr(imm),
        ShiftStyle::ROR => ShiftExtend::Ror(imm),
        ShiftStyle::RRX => ShiftExtend::Rrx,
    }
}

fn mem_access_bits(opcode: Opcode) -> u16 {
    match opcode {
        Opcode::LDRB
        | Opcode::STRB
        | Opcode::LDRSB
        | Opcode::LDRBT
        | Opcode::STRBT
        | Opcode::LDRSBT
        | Opcode::LDREXB
        | Opcode::STREXB
        | Opcode::SWPB => 8,
        Opcode::LDRH
        | Opcode::STRH
        | Opcode::LDRSH
        | Opcode::LDRHT
        | Opcode::STRHT
        | Opcode::LDRSHT
        | Opcode::LDREXH
        | Opcode::STREXH => 16,
        Opcode::LDRD | Opcode::STRD | Opcode::LDREXD | Opcode::STREXD => 64,
        _ => 32,
    }
}

fn convert_reg_shift(rs: RegShift, operands: &mut Vec<OpKind>) {
    match rs.into_shift() {
        RegShiftStyle::RegImm(imm) => {
            let reg = armv7_reg_op(imm.shiftee());
            let amt = imm.imm();
            let style = imm.stype();
            if style == ShiftStyle::LSL && amt == 0 {
                operands.push(OpKind::Reg(reg));
            } else {
                operands.push(OpKind::ShiftedReg {
                    reg,
                    shift: yax_shift_to_extend(style, amt),
                });
            }
        }
        RegShiftStyle::RegReg(rr) => {
            operands.push(OpKind::Reg(armv7_reg_op(rr.shiftee())));
            operands.push(OpKind::Special(format!(
                "{} {}",
                rr.stype(),
                thumb_reg_name(u16::from(rr.shifter().number()))
            )));
        }
    }
}

fn build_structured_armv7(
    _arch: Architecture,
    insn: &yaxpeax_arm::armv7::Instruction,
    mnemonic: &str,
    branch_target: Option<u64>,
    data_target: Option<u64>,
) -> StructuredInsn {
    let mut base_opcode = mnemonic.trim_end_matches(".w").to_owned();
    let cond = yax_cond_to_code(insn.condition);
    if let Some(c) = cond {
        let suf = cond_suffix(insn.condition);
        if !matches!(insn.opcode, Opcode::B) && base_opcode.ends_with(suf) {
            let new_len = base_opcode.len() - suf.len();
            base_opcode.truncate(new_len);
        }
        let _ = c;
    }

    let mut prefixes = PrefixFlags {
        sets_flags: insn.s,
        cond,
        ..PrefixFlags::default()
    };
    let mem_bits = mem_access_bits(insn.opcode);
    let mut operands = Vec::new();

    for op in &insn.operands {
        match *op {
            Operand::Nothing => break,
            Operand::Reg(r) => operands.push(OpKind::Reg(armv7_reg_op(r))),
            Operand::RegWBack(r, wb) => {
                if wb {
                    prefixes.writeback = true;
                }
                operands.push(OpKind::Reg(armv7_reg_op(r)));
            }
            Operand::RegList(mask) => {
                let list: Vec<RegOp> = (0u16..16)
                    .filter(|&bit| (mask & (1 << bit)) != 0)
                    .map(|bit| RegOp::new(thumb_reg_name(bit), bit, 32))
                    .collect();
                if matches!(insn.opcode, Opcode::PUSH | Opcode::POP) {
                    prefixes.writeback = true;
                }
                operands.push(OpKind::RegList(list));
            }
            Operand::RegDeref(r) => {
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(r)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: r.number() == 15,
                }));
            }
            Operand::RegShift(rs) => {
                convert_reg_shift(rs, &mut operands);
            }
            Operand::RegDerefPreindexOffset(base, off, add, wb) => {
                let disp = if add { i64::from(off) } else { -i64::from(off) };
                if wb {
                    prefixes.writeback = true;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: wb.then_some(disp),
                    is_post_index: false,
                    is_pc_relative: base.number() == 15 || data_target.is_some(),
                }));
            }
            Operand::RegDerefPostindexOffset(base, off, add, _wb) => {
                let disp = if add { i64::from(off) } else { -i64::from(off) };
                // Post-indexed `[Rn], #+/-imm` always writes back `Rn` in ARM/Thumb-2,
                // even when the decoder sets the `wb` flag to `false`.
                let has_wb = off != 0;
                if has_wb {
                    prefixes.writeback = true;
                    prefixes.post_index = true;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: has_wb.then_some(disp),
                    is_post_index: true,
                    is_pc_relative: false,
                }));
            }
            Operand::RegDerefPreindexReg(base, idx, add, wb) => {
                if wb {
                    prefixes.writeback = true;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index: Some(armv7_reg_op(idx)),
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: base.number() == 15,
                }));
                let _ = add;
            }
            Operand::RegDerefPostindexReg(base, idx, add, wb) => {
                if wb {
                    prefixes.writeback = true;
                    prefixes.post_index = true;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index: Some(armv7_reg_op(idx)),
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: true,
                    is_pc_relative: false,
                }));
                let _ = add;
            }
            Operand::RegDerefPreindexRegShift(base, idx_rs, add, wb) => {
                if wb {
                    prefixes.writeback = true;
                }
                let (index, index_shift) = match idx_rs.into_shift() {
                    RegShiftStyle::RegImm(imm) => {
                        let r = armv7_reg_op(imm.shiftee());
                        let amt = imm.imm();
                        let st = imm.stype();
                        let sh = if st == ShiftStyle::LSL && amt == 0 {
                            None
                        } else {
                            Some(yax_shift_to_extend(st, amt))
                        };
                        (Some(r), sh)
                    }
                    RegShiftStyle::RegReg(rr) => (Some(armv7_reg_op(rr.shiftee())), None),
                };
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index,
                    scale: 1,
                    index_shift,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: base.number() == 15,
                }));
                let _ = add;
            }
            Operand::RegDerefPostindexRegShift(base, idx_rs, add, wb) => {
                if wb {
                    prefixes.writeback = true;
                    prefixes.post_index = true;
                }
                let (index, index_shift) = match idx_rs.into_shift() {
                    RegShiftStyle::RegImm(imm) => {
                        let r = armv7_reg_op(imm.shiftee());
                        let amt = imm.imm();
                        let st = imm.stype();
                        let sh = if st == ShiftStyle::LSL && amt == 0 {
                            None
                        } else {
                            Some(yax_shift_to_extend(st, amt))
                        };
                        (Some(r), sh)
                    }
                    RegShiftStyle::RegReg(rr) => (Some(armv7_reg_op(rr.shiftee())), None),
                };
                operands.push(OpKind::Mem(MemOp {
                    base: Some(armv7_reg_op(base)),
                    index,
                    scale: 1,
                    index_shift,
                    disp: 0,
                    seg: None,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: true,
                    is_pc_relative: false,
                }));
                let _ = add;
            }
            Operand::Imm12(v) => operands.push(OpKind::Imm {
                value: i64::from(v),
                bits: 12,
                signed: false,
            }),
            Operand::Imm32(v) => operands.push(OpKind::Imm {
                value: i64::from(v),
                bits: 32,
                signed: false,
            }),
            Operand::BranchOffset(_) | Operand::BranchThumbOffset(_) => {
                if let Some(t) = branch_target {
                    operands.push(OpKind::BranchTarget(t));
                }
            }
            Operand::Ror(amt) => {
                operands.push(OpKind::Shift(ShiftExtend::Ror(amt)));
            }
            Operand::APSR => operands.push(OpKind::Special("apsr".into())),
            Operand::SPSR => operands.push(OpKind::Special("spsr".into())),
            Operand::CPSR => operands.push(OpKind::Special("cpsr".into())),
            _ => operands.push(OpKind::Special(format!("{op:?}"))),
        }
    }

    StructuredInsn {
        opcode: base_opcode,
        prefixes,
        operands,
    }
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
                    packet_flags: 0,
                    sleigh: None,
                    structured: Some(StructuredInsn {
                        opcode: "adr".into(),
                        prefixes: PrefixFlags::default(),
                        operands: vec![
                            OpKind::Reg(RegOp::new(thumb_reg_name(rd), rd, 32)),
                            OpKind::Imm {
                                value: imm as i64,
                                bits: 32,
                                signed: false,
                            },
                        ],
                    }),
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
                        packet_flags: 0,
                        sleigh: None,
                        structured: Some(StructuredInsn {
                            opcode: mnem.into(),
                            prefixes: PrefixFlags::default(),
                            operands: vec![
                                OpKind::Reg(RegOp::new(thumb_reg_name(rd), rd, 32)),
                                OpKind::Reg(RegOp::new("pc", 15, 32)),
                                OpKind::Imm {
                                    value: imm12 as i64,
                                    bits: 32,
                                    signed: false,
                                },
                            ],
                        }),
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
                    packet_flags: 0,
                    sleigh: None,
                    structured: Some(StructuredInsn {
                        opcode: mnem.into(),
                        prefixes: PrefixFlags::default(),
                        operands: vec![
                            OpKind::Reg(RegOp::new(thumb_reg_name(rd as u16), rd as u16, 32)),
                            OpKind::Reg(RegOp::new("pc", 15, 32)),
                            OpKind::Imm {
                                value: i64::from(imm),
                                bits: 32,
                                signed: false,
                            },
                        ],
                    }),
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
            || (base == "pop" && operands.trim_end_matches('}').ends_with("pc"))
            || (insn.opcode == Opcode::LDR
                && matches!(insn.operands[0], Operand::Reg(rt) if rt.number() == 15)
                && matches!(insn.operands[1], Operand::RegDerefPostindexOffset(sp, 4, true, _) if sp.number() == 13)))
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
        Opcode::LDR
            if uncond && matches!(insn.operands[0], Operand::Reg(rt) if rt.number() == 15) =>
        {
            Flow::Jump
        }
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
        let cond_str = arm_cond_name(firstcond).to_string();
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: mnem.clone(),
            operands: cond_str.clone(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem,
                prefixes: PrefixFlags {
                    cond: arm_cond_bits_to_code(firstcond),
                    ..PrefixFlags::default()
                },
                operands: vec![OpKind::Special(cond_str)],
            }),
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
        let cond_name = arm_cond_name(condition);
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: format!("b.{cond_name}"),
            operands: format!("0x{target:x}"),
            flow: Flow::Conditional,
            target: Some(target),
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: format!("b.{cond_name}"),
                prefixes: PrefixFlags {
                    cond: arm_cond_bits_to_code(condition),
                    ..PrefixFlags::default()
                },
                operands: vec![OpKind::BranchTarget(target)],
            }),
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
        let mnem = if is_nz { "cbnz" } else { "cbz" };
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: mnem.into(),
            operands: format!("r{rn}, 0x{target:x}"),
            flow: Flow::Conditional,
            target: Some(target),
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Reg(RegOp::new(format!("r{rn}"), rn, 32)),
                    OpKind::BranchTarget(target),
                ],
            }),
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
        let mnem = if disable { "cpsid" } else { "cpsie" };
        return Some(Instruction {
            address,
            size: 2,
            mnemonic: mnem.into(),
            operands: flags.clone(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![OpKind::Special(flags)],
            }),
        });
    }

    // 32-bit Thumb-2 Advanced SIMD / NEON data-processing and element load/store
    // (0xEF00..=0xEFFF, 0xFF00..=0xFFFF, 0xF900..=0xF9FF) so decoding continues past NEON.
    if bytes.len() >= 4 && ((hw0 & 0xEF00) == 0xEF00 || (hw0 & 0xFF00) == 0xF900) {
        let hw1 = u16::from_le_bytes([bytes[2], bytes[3]]);
        let mnem = if (hw0 & 0xFF00) == 0xF900 {
            if (hw0 & 0x0020) != 0 { "vld" } else { "vst" }
        } else if (hw0 & 0x0F80) == 0x0F80 && (hw1 & 0x0010) != 0 {
            "vmov"
        } else {
            "vsimd"
        };
        let raw_ops = format!("0x{hw0:04x}, 0x{hw1:04x}");
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: raw_ops.clone(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![OpKind::Special(raw_ops)],
            }),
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
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: "svc".into(),
                prefixes: PrefixFlags::default(),
                operands: vec![OpKind::Imm {
                    value: i64::from(imm8),
                    bits: 8,
                    signed: false,
                }],
            }),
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

    // PUSH/POP with a wide register mask, the STMDB/LDMIA aliases for SP.
    if matches!(hw0, 0xe92d | 0xe8bd) && hw1 & (1 << 13) == 0 && hw1.count_ones() >= 2 {
        let pop = hw0 == 0xe8bd;
        let pc = hw1 & (1 << 15) != 0;
        let lr = hw1 & (1 << 14) != 0;
        if !pc || (pop && !lr) {
            let reg_ops: Vec<RegOp> = (0u16..16)
                .filter(|&index| hw1 & (1 << index) != 0)
                .map(|index| RegOp::new(thumb_reg_name(index), index, 32))
                .collect();
            let regs: Vec<String> = reg_ops.iter().map(|r| r.name.clone()).collect();
            return Some(Instruction {
                address,
                size: 4,
                mnemonic: if pop { "pop.w" } else { "push.w" }.into(),
                operands: format!("{{{}}}", regs.join(", ")),
                flow: if pc { Flow::Return } else { Flow::Linear },
                target: None,
                data_target: None,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: Some(StructuredInsn {
                    opcode: if pop { "pop" } else { "push" }.into(),
                    prefixes: PrefixFlags {
                        writeback: true,
                        ..PrefixFlags::default()
                    },
                    operands: vec![OpKind::RegList(reg_ops)],
                }),
            });
        }
    }

    // TBB / TBH: 1110 1000 1101 Rn | 1111 0000 000 H Rm
    if (hw0 & 0xFFF0) == 0xE8D0 && (hw1 & 0xFFE0) == 0xF000 {
        let rn_idx = hw0 & 0xF;
        let rm_idx = hw1 & 0xF;
        let rn = thumb_reg_name(rn_idx);
        let rm = thumb_reg_name(rm_idx);
        let is_h = ((hw1 >> 4) & 1) == 1;
        let mnem = if is_h { "tbh" } else { "tbb" };
        let dt = (rn == "pc").then(|| u64::from((address as u32).wrapping_add(4)));
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: if is_h {
                format!("[{rn}, {rm}, lsl #1]")
            } else {
                format!("[{rn}, {rm}]")
            },
            flow: Flow::Jump,
            target: None,
            data_target: dt,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![OpKind::Mem(MemOp {
                    base: Some(RegOp::new(rn, rn_idx, 32)),
                    index: Some(RegOp::new(rm, rm_idx, 32)),
                    scale: 1,
                    index_shift: is_h.then_some(ShiftExtend::Lsl(1)),
                    disp: 0,
                    seg: None,
                    bits: if is_h { 16 } else { 8 },
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: rn_idx == 15,
                })],
            }),
        });
    }

    // UBFX / SBFX: 1111 0 0 11 x 10 0 Rn | 0 imm3 Rd imm2 0 widthm1
    if ((hw0 & 0xFFF0) == 0xF3C0 || (hw0 & 0xFFF0) == 0xF340) && (hw1 & 0x8020) == 0 {
        let unsigned = (hw0 & 0x0080) != 0;
        let rn_idx = hw0 & 0xF;
        let rd_idx = (hw1 >> 8) & 0xF;
        let rn = thumb_reg_name(rn_idx);
        let rd = thumb_reg_name(rd_idx);
        let lsb = (((hw1 >> 12) & 0x7) << 2) | ((hw1 >> 6) & 0x3);
        let width = (hw1 & 0x1F) + 1;
        let mnem = if unsigned { "ubfx" } else { "sbfx" };
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: format!("{rd}, {rn}, #{lsb}, #{width}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                    OpKind::Reg(RegOp::new(rn, rn_idx, 32)),
                    OpKind::Imm {
                        value: i64::from(lsb),
                        bits: 8,
                        signed: false,
                    },
                    OpKind::Imm {
                        value: i64::from(width),
                        bits: 8,
                        signed: false,
                    },
                ],
            }),
        });
    }

    // BFI / BFC: 1111 0 0 11 0 11 0 Rn | 0 imm3 Rd imm2 0 msb
    if (hw0 & 0xFFF0) == 0xF360 && (hw1 & 0x8020) == 0 {
        let rn_idx = hw0 & 0xF;
        let rd_idx = (hw1 >> 8) & 0xF;
        let rd = thumb_reg_name(rd_idx);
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
                    packet_flags: 0,
                    sleigh: None,
                    structured: Some(StructuredInsn {
                        opcode: "bfc".into(),
                        prefixes: PrefixFlags::default(),
                        operands: vec![
                            OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                            OpKind::Imm {
                                value: i64::from(lsb),
                                bits: 8,
                                signed: false,
                            },
                            OpKind::Imm {
                                value: i64::from(width),
                                bits: 8,
                                signed: false,
                            },
                        ],
                    }),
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
                packet_flags: 0,
                sleigh: None,
                structured: Some(StructuredInsn {
                    opcode: "bfi".into(),
                    prefixes: PrefixFlags::default(),
                    operands: vec![
                        OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                        OpKind::Reg(RegOp::new(rn, rn_idx, 32)),
                        OpKind::Imm {
                            value: i64::from(lsb),
                            bits: 8,
                            signed: false,
                        },
                        OpKind::Imm {
                            value: i64::from(width),
                            bits: 8,
                            signed: false,
                        },
                    ],
                }),
            });
        }
    }

    // MRS Rd, sysreg: 1111 0011 1110 1111 | 1000 Rd sysm[7:0]
    if hw0 == 0xF3EF && (hw1 & 0xF000) == 0x8000 {
        let rd_idx = (hw1 >> 8) & 0xF;
        let rd = thumb_reg_name(rd_idx);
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
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: "mrs".into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                    OpKind::Special(sysm),
                ],
            }),
        });
    }

    // MSR sysreg, Rn: 1111 0011 1000 Rn | 1000 mask 0000/sysm[7:0]
    if (hw0 & 0xFFF0) == 0xF380 && (hw1 & 0xF000) == 0x8000 {
        let rn_idx = hw0 & 0xF;
        let rn = thumb_reg_name(rn_idx);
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
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: "msr".into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Special(sysm),
                    OpKind::Reg(RegOp::new(rn, rn_idx, 32)),
                ],
            }),
        });
    }

    // 32-bit Thumb-2 RBIT: 1111 1010 1001 Rm | 1111 Rd 1010 Rm
    if (hw0 & 0xFFF0) == 0xFA90 && (hw1 & 0xF0F0) == 0xF0A0 {
        let rm_idx = hw0 & 0xF;
        let rd_idx = (hw1 >> 8) & 0xF;
        let rm = thumb_reg_name(rm_idx);
        let rd = thumb_reg_name(rd_idx);
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "rbit".into(),
            operands: format!("{rd}, {rm}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: "rbit".into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                    OpKind::Reg(RegOp::new(rm, rm_idx, 32)),
                ],
            }),
        });
    }

    // 32-bit Thumb-2 SDIV / UDIV: 1111 1011 10x1 Rn | 1111 Rd 1111 Rm
    if matches!(hw0 & 0xFFF0, 0xFB90 | 0xFBB0) && (hw1 & 0xF0F0) == 0xF0F0 {
        let is_udiv = (hw0 & 0x0020) != 0;
        let rn_idx = hw0 & 0xF;
        let rd_idx = (hw1 >> 8) & 0xF;
        let rm_idx = hw1 & 0xF;
        let rn = thumb_reg_name(rn_idx);
        let rd = thumb_reg_name(rd_idx);
        let rm = thumb_reg_name(rm_idx);
        let mnem = if is_udiv { "udiv" } else { "sdiv" };
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: format!("{rd}, {rn}, {rm}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: mnem.into(),
                prefixes: PrefixFlags::default(),
                operands: vec![
                    OpKind::Reg(RegOp::new(rd, rd_idx, 32)),
                    OpKind::Reg(RegOp::new(rn, rn_idx, 32)),
                    OpKind::Reg(RegOp::new(rm, rm_idx, 32)),
                ],
            }),
        });
    }

    None
}

fn decode_arm_extra(bytes: &[u8], address: u64) -> Option<Instruction> {
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let cond_bits = ((word >> 28) & 0xF) as u8;
    if cond_bits == 0xF {
        // Unconditional ARMv7 / Cortex-R system & barrier instructions
        if (word & 0xFFFF_FE20) == 0xF108_0000 {
            let imod = (word >> 18) & 3;
            let m = (word >> 17) & 1;
            if matches!(imod, 2 | 3) && m == 0 {
                let mut flags = String::new();
                if (word & 0x100) != 0 {
                    flags.push('a');
                }
                if (word & 0x80) != 0 {
                    flags.push('i');
                }
                if (word & 0x40) != 0 {
                    flags.push('f');
                }
                if !flags.is_empty() {
                    let mnem = if imod == 3 { "cpsid" } else { "cpsie" };
                    return Some(Instruction {
                        address,
                        size: 4,
                        mnemonic: mnem.into(),
                        operands: flags.clone(),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        delay_slots: 0,
                        packet_flags: 0,
                        sleigh: None,
                        structured: Some(StructuredInsn {
                            opcode: mnem.into(),
                            prefixes: PrefixFlags::default(),
                            operands: vec![OpKind::Special(flags)],
                        }),
                    });
                }
            }
        }
        if matches!(word, 0xF101_0000 | 0xF101_0200) {
            let end = if (word & 0x200) != 0 { "be" } else { "le" };
            return Some(Instruction {
                address,
                size: 4,
                mnemonic: "setend".into(),
                operands: end.into(),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: Some(StructuredInsn {
                    opcode: "setend".into(),
                    prefixes: PrefixFlags::default(),
                    operands: vec![OpKind::Special(end.into())],
                }),
            });
        }
        if (word & 0xFFFF_FFCF) == 0xF57F_F04F || (word & 0xFFFF_FFF0) == 0xF57F_F040 {
            let mnem = match (word >> 4) & 0xF {
                4 => Some("dsb"),
                5 => Some("dmb"),
                6 => Some("isb"),
                _ => None,
            };
            if let Some(mnem) = mnem {
                let opt = match word & 0xF {
                    0xF => "sy",
                    0xE => "st",
                    0xB => "ish",
                    0xA => "ishst",
                    0x7 => "nsh",
                    0x6 => "nshst",
                    0x3 => "osh",
                    0x2 => "oshst",
                    _ => "sy",
                };
                return Some(Instruction {
                    address,
                    size: 4,
                    mnemonic: mnem.into(),
                    operands: opt.into(),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    packet_flags: 0,
                    sleigh: None,
                    structured: Some(StructuredInsn {
                        opcode: mnem.into(),
                        prefixes: PrefixFlags::default(),
                        operands: vec![OpKind::Special(opt.into())],
                    }),
                });
            }
        }
        return None;
    }
    let cond = arm_cond_name(cond_bits);
    let cond_code = arm_cond_bits_to_code(cond_bits);
    let suf = if cond == "al" { "" } else { cond };
    let reg_op = |idx: u32| -> RegOp {
        let idx = (idx & 0xF) as u16;
        RegOp::new(thumb_reg_name(idx), idx, 32)
    };
    let make = |mnem: &str, operands: String, s_ops: Vec<OpKind>| Instruction {
        address,
        size: 4,
        mnemonic: format!("{mnem}{suf}"),
        operands,
        flow: Flow::Linear,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: Some(StructuredInsn {
            opcode: mnem.to_owned(),
            prefixes: PrefixFlags {
                cond: cond_code,
                ..PrefixFlags::default()
            },
            operands: s_ops,
        }),
    };

    // ARM-mode VFP instructions (coprocessor 10 / 11)
    if (word & 0x0C00_0E00) == 0x0C00_0A00 {
        let first = (((word >> 16) as u16) & 0x0FFF) | 0xE000;
        let second = (word & 0xFFFF) as u16;
        if let Some(mut vfp) =
            vfp::decode_with_pc_base(first, second, address, (address as u32).wrapping_add(8))
        {
            if !suf.is_empty() {
                if let Some((base, rest)) = vfp.mnemonic.split_once('.') {
                    vfp.mnemonic = format!("{base}{suf}.{rest}");
                } else {
                    vfp.mnemonic = format!("{}{suf}", vfp.mnemonic);
                }
            }
            if let Some(s) = vfp.structured.as_mut() {
                s.prefixes.cond = cond_code;
            }
            return Some(vfp);
        }
    }

    // Hint instructions: NOP / YIELD / WFE / WFI / SEV
    if (word & 0x0FFF_FFF0) == 0x0320_F000 {
        let hint = match word & 0xF {
            0 => Some("nop"),
            1 => Some("yield"),
            2 => Some("wfe"),
            3 => Some("wfi"),
            4 => Some("sev"),
            _ => None,
        };
        if let Some(mnem) = hint {
            return Some(make(mnem, String::new(), Vec::new()));
        }
    }

    // SVC #imm24
    if (word & 0x0F00_0000) == 0x0F00_0000 {
        let imm24 = word & 0x00FF_FFFF;
        return Some(make(
            "svc",
            format!("#0x{imm24:x}"),
            vec![OpKind::Imm {
                value: i64::from(imm24),
                bits: 24,
                signed: false,
            }],
        ));
    }

    // MRC / MCR (excluding VFP cp10/cp11)
    if (word & 0x0F00_0010) == 0x0E00_0010 {
        let cp = (word >> 8) & 0xF;
        if cp != 10 && cp != 11 {
            let is_mrc = (word & 0x0010_0000) != 0;
            let opc1 = (word >> 21) & 7;
            let crn = (word >> 16) & 0xF;
            let rt_idx = (word >> 12) & 0xF;
            let rt = thumb_reg_name(rt_idx as u16);
            let opc2 = (word >> 5) & 7;
            let crm = word & 0xF;
            return Some(make(
                if is_mrc { "mrc" } else { "mcr" },
                format!("p{cp}, #{opc1}, {rt}, c{crn}, c{crm}, #{opc2}"),
                vec![
                    OpKind::Special(format!("p{cp}")),
                    OpKind::Imm {
                        value: i64::from(opc1),
                        bits: 3,
                        signed: false,
                    },
                    OpKind::Reg(reg_op(rt_idx)),
                    OpKind::Special(format!("c{crn}")),
                    OpKind::Special(format!("c{crm}")),
                    OpKind::Imm {
                        value: i64::from(opc2),
                        bits: 3,
                        signed: false,
                    },
                ],
            ));
        }
    }

    // MRS Rd, CPSR/SPSR
    if (word & 0x0FBF_0FFF) == 0x010F_0000 {
        let rd_idx = (word >> 12) & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let spsr = (word & 0x0040_0000) != 0;
        let sys = if spsr { "spsr" } else { "cpsr" };
        return Some(make(
            "mrs",
            format!("{rd}, {sys}"),
            vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Special(sys.into())],
        ));
    }

    // MSR CPSR/SPSR_<fields>, Rm
    if (word & 0x0FB0_FFF0) == 0x0120_F000 {
        let spsr = (word & 0x0040_0000) != 0;
        let rm_idx = word & 0xF;
        let rm = thumb_reg_name(rm_idx as u16);
        let mask = (word >> 16) & 0xF;
        let mut fields = String::new();
        for (bit, ch) in [(3, 'f'), (2, 's'), (1, 'x'), (0, 'c')] {
            if (mask >> bit) & 1 != 0 {
                fields.push(ch);
            }
        }
        let sys = if spsr { "spsr" } else { "cpsr" };
        let sys = if fields.is_empty() {
            sys.to_owned()
        } else {
            format!("{sys}_{fields}")
        };
        return Some(make(
            "msr",
            format!("{sys}, {rm}"),
            vec![OpKind::Special(sys), OpKind::Reg(reg_op(rm_idx))],
        ));
    }

    // CLZ
    if (word & 0x0FFF_0FF0) == 0x016F_0F10 {
        let rd_idx = (word >> 12) & 0xF;
        let rm_idx = word & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let rm = thumb_reg_name(rm_idx as u16);
        return Some(make(
            "clz",
            format!("{rd}, {rm}"),
            vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Reg(reg_op(rm_idx))],
        ));
    }

    // UBFX / SBFX
    if (word & 0x0FA0_0070) == 0x07A0_0050 {
        let unsigned = (word & 0x0040_0000) != 0;
        let width = ((word >> 16) & 0x1F) + 1;
        let rd_idx = (word >> 12) & 0xF;
        let lsb = (word >> 7) & 0x1F;
        let rn_idx = word & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let rn = thumb_reg_name(rn_idx as u16);
        return Some(make(
            if unsigned { "ubfx" } else { "sbfx" },
            format!("{rd}, {rn}, #{lsb}, #{width}"),
            vec![
                OpKind::Reg(reg_op(rd_idx)),
                OpKind::Reg(reg_op(rn_idx)),
                OpKind::Imm {
                    value: i64::from(lsb),
                    bits: 8,
                    signed: false,
                },
                OpKind::Imm {
                    value: i64::from(width),
                    bits: 8,
                    signed: false,
                },
            ],
        ));
    }

    // BFI / BFC
    if (word & 0x0FE0_0070) == 0x07C0_0010 {
        let msb = (word >> 16) & 0x1F;
        let rd_idx = (word >> 12) & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let lsb = (word >> 7) & 0x1F;
        let rn_idx = word & 0xF;
        if msb >= lsb {
            let width = msb - lsb + 1;
            if rn_idx == 15 {
                return Some(make(
                    "bfc",
                    format!("{rd}, #{lsb}, #{width}"),
                    vec![
                        OpKind::Reg(reg_op(rd_idx)),
                        OpKind::Imm {
                            value: i64::from(lsb),
                            bits: 8,
                            signed: false,
                        },
                        OpKind::Imm {
                            value: i64::from(width),
                            bits: 8,
                            signed: false,
                        },
                    ],
                ));
            }
            let rn = thumb_reg_name(rn_idx as u16);
            return Some(make(
                "bfi",
                format!("{rd}, {rn}, #{lsb}, #{width}"),
                vec![
                    OpKind::Reg(reg_op(rd_idx)),
                    OpKind::Reg(reg_op(rn_idx)),
                    OpKind::Imm {
                        value: i64::from(lsb),
                        bits: 8,
                        signed: false,
                    },
                    OpKind::Imm {
                        value: i64::from(width),
                        bits: 8,
                        signed: false,
                    },
                ],
            ));
        }
    }

    // RBIT / REV / REV16 / REVSH
    match word & 0x0FFF_0FF0 {
        0x06FF_0F30 => {
            let rd_idx = (word >> 12) & 0xF;
            let rm_idx = word & 0xF;
            return Some(make(
                "rbit",
                format!(
                    "{}, {}",
                    thumb_reg_name(rd_idx as u16),
                    thumb_reg_name(rm_idx as u16)
                ),
                vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Reg(reg_op(rm_idx))],
            ));
        }
        0x06BF_0F30 => {
            let rd_idx = (word >> 12) & 0xF;
            let rm_idx = word & 0xF;
            return Some(make(
                "rev",
                format!(
                    "{}, {}",
                    thumb_reg_name(rd_idx as u16),
                    thumb_reg_name(rm_idx as u16)
                ),
                vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Reg(reg_op(rm_idx))],
            ));
        }
        0x06BF_0FB0 => {
            let rd_idx = (word >> 12) & 0xF;
            let rm_idx = word & 0xF;
            return Some(make(
                "rev16",
                format!(
                    "{}, {}",
                    thumb_reg_name(rd_idx as u16),
                    thumb_reg_name(rm_idx as u16)
                ),
                vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Reg(reg_op(rm_idx))],
            ));
        }
        0x06FF_0FB0 => {
            let rd_idx = (word >> 12) & 0xF;
            let rm_idx = word & 0xF;
            return Some(make(
                "revsh",
                format!(
                    "{}, {}",
                    thumb_reg_name(rd_idx as u16),
                    thumb_reg_name(rm_idx as u16)
                ),
                vec![OpKind::Reg(reg_op(rd_idx)), OpKind::Reg(reg_op(rm_idx))],
            ));
        }
        _ => {}
    }

    // SXTB / SXTH / UXTB / UXTH (rn == 15) and SXTAB / SXTAH / UXTAB / UXTAH (rn != 15)
    if let Some(ext_base) = match word & 0x0FF0_03F0 {
        0x06A0_0070 => Some(("sxtb", "sxtab")),
        0x06B0_0070 => Some(("sxth", "sxtah")),
        0x06E0_0070 => Some(("uxtb", "uxtab")),
        0x06F0_0070 => Some(("uxth", "uxtah")),
        _ => None,
    } {
        let rn_idx = (word >> 16) & 0xF;
        let rd_idx = (word >> 12) & 0xF;
        let rm_idx = word & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let rm = thumb_reg_name(rm_idx as u16);
        let rot = (((word >> 10) & 3) * 8) as u8;
        let rot_suffix = if rot == 0 {
            String::new()
        } else {
            format!(", ror #{rot}")
        };
        let rm_op = if rot == 0 {
            OpKind::Reg(reg_op(rm_idx))
        } else {
            OpKind::ShiftedReg {
                reg: reg_op(rm_idx),
                shift: ShiftExtend::Ror(rot),
            }
        };
        if rn_idx == 15 {
            return Some(make(
                ext_base.0,
                format!("{rd}, {rm}{rot_suffix}"),
                vec![OpKind::Reg(reg_op(rd_idx)), rm_op],
            ));
        }
        let rn = thumb_reg_name(rn_idx as u16);
        return Some(make(
            ext_base.1,
            format!("{rd}, {rn}, {rm}{rot_suffix}"),
            vec![
                OpKind::Reg(reg_op(rd_idx)),
                OpKind::Reg(reg_op(rn_idx)),
                rm_op,
            ],
        ));
    }

    // MOVW / MOVT
    if matches!(word & 0x0FF0_0000, 0x0300_0000 | 0x0340_0000) {
        let is_t = (word & 0x0040_0000) != 0;
        let rd_idx = (word >> 12) & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF);
        return Some(make(
            if is_t { "movt" } else { "movw" },
            format!("{rd}, #0x{imm16:x}"),
            vec![
                OpKind::Reg(reg_op(rd_idx)),
                OpKind::Imm {
                    value: i64::from(imm16),
                    bits: 16,
                    signed: false,
                },
            ],
        ));
    }

    // SDIV / UDIV
    if matches!(word & 0x0FF0_F0F0, 0x0710_F010 | 0x0730_F010) {
        let is_u = (word & 0x0020_0000) != 0;
        let rd_idx = (word >> 16) & 0xF;
        let rm_idx = (word >> 8) & 0xF;
        let rn_idx = word & 0xF;
        let rd = thumb_reg_name(rd_idx as u16);
        let rm = thumb_reg_name(rm_idx as u16);
        let rn = thumb_reg_name(rn_idx as u16);
        return Some(make(
            if is_u { "udiv" } else { "sdiv" },
            format!("{rd}, {rn}, {rm}"),
            vec![
                OpKind::Reg(reg_op(rd_idx)),
                OpKind::Reg(reg_op(rn_idx)),
                OpKind::Reg(reg_op(rm_idx)),
            ],
        ));
    }

    None
}

#[cfg(test)]
mod thumb_vfp_tests {
    use super::*;

    #[test]
    fn malformed_thumb2_and_inline_tbb_bytes_never_panic() {
        // Inline `tbb` jump-table data / unaligned halfwords inside BE-8 Thumb code can trigger
        // `register number out of range` panics inside yaxpeax-arm unless guarded.
        for addr in [0x0u64, 0x100, 0x200] {
            for pattern in [
                [0x04u8, 0x12, 0x0a, 0x0d],
                [0x06, 0x15, 0x19, 0x0f],
                [0xff, 0xff, 0xff, 0xff],
                [0xee, 0xfe, 0xff, 0xf7],
                [0x00, 0x48, 0xff, 0xf0],
            ] {
                let _ = decode_one(Architecture::Thumb, Endian::Little, &pattern, addr);
                let _ = decode_one(Architecture::Thumb, Endian::Big, &pattern, addr);
                let _ = decode_one(Architecture::Arm, Endian::Little, &pattern, addr);
                let _ = decode_one(Architecture::Arm, Endian::Big, &pattern, addr);
            }
        }
    }

    #[test]
    fn short_conditional_branch_uses_thumb_pc_and_sign_extension() {
        for (bytes, target) in [([0x28, 0xdb], 0x1056), ([0xfe, 0xd1], 0x1002)] {
            let branch = decode_one(Architecture::Thumb, Endian::Little, &bytes, 0x1002).unwrap();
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
            ([0xf8, 0xee, 0x66, 0x6a], "vcvt.f32.u32", "s13, s13"),
            ([0xfd, 0xee, 0xe6, 0x6a], "vcvt.s32.f32", "s13, s13"),
            ([0xfe, 0xee, 0xc8, 0x7a], "vcvt.s32.f32", "s15, s15, #16"),
            ([0xba, 0xee, 0xc8, 0x7a], "vcvt.f32.s32", "s14, s14, #16"),
        ] {
            let item = decode_one(Architecture::Thumb, Endian::Little, &code, 0).unwrap();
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
            let row = decode_one(Architecture::Thumb, Endian::Little, &bytes, 0x1002).unwrap();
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

    #[test]
    fn thumb2_post_index_offset_always_sets_writeback_disp() {
        // f852 3b04: ldr.w r3, [r2], #4
        let ldr_pos = decode_one(
            Architecture::Thumb,
            Endian::Little,
            &[0x52, 0xf8, 0x04, 0x3b],
            0x100,
        )
        .unwrap();
        let structured_pos = ldr_pos.structured.as_ref().unwrap();
        assert_eq!(ldr_pos.mnemonic, "ldr.w");
        assert!(structured_pos.prefixes.writeback);
        assert!(structured_pos.prefixes.post_index);
        match &structured_pos.operands[1] {
            OpKind::Mem(m) => {
                assert!(m.is_post_index);
                assert_eq!(m.writeback_disp, Some(4));
            }
            other => panic!("expected Mem operand, got {other:?}"),
        }

        // f852 3904: ldr.w r3, [r2], #-4
        let ldr_neg = decode_one(
            Architecture::Thumb,
            Endian::Little,
            &[0x52, 0xf8, 0x04, 0x39],
            0x100,
        )
        .unwrap();
        let structured_neg = ldr_neg.structured.as_ref().unwrap();
        assert!(structured_neg.prefixes.writeback);
        assert!(structured_neg.prefixes.post_index);
        match &structured_neg.operands[1] {
            OpKind::Mem(m) => {
                assert!(m.is_post_index);
                assert_eq!(m.writeback_disp, Some(-4));
            }
            other => panic!("expected Mem operand, got {other:?}"),
        }

        // f840 3b04: str.w r3, [r0], #4
        let str_pos = decode_one(
            Architecture::Thumb,
            Endian::Little,
            &[0x40, 0xf8, 0x04, 0x3b],
            0x100,
        )
        .unwrap();
        let structured_str = str_pos.structured.as_ref().unwrap();
        assert!(structured_str.prefixes.writeback);
        assert!(structured_str.prefixes.post_index);
        match &structured_str.operands[1] {
            OpKind::Mem(m) => {
                assert!(m.is_post_index);
                assert_eq!(m.writeback_disp, Some(4));
            }
            other => panic!("expected Mem operand, got {other:?}"),
        }
    }

    #[test]
    fn thumb2_neon_vmov_and_vst1_decode_as_4byte_linear() {
        // ffc7 0e30: vmov.i64 d16, #0xffffffff00000000
        let vmov = decode_one(
            Architecture::Thumb,
            Endian::Little,
            &[0xc7, 0xff, 0x30, 0x0e],
            0x9320,
        )
        .expect("decode vmov.i64");
        assert_eq!(vmov.size, 4);
        assert_eq!(vmov.flow, Flow::Linear);

        // f902 070f: vst1.32 {d16}, [r2]
        let vst = decode_one(
            Architecture::Thumb,
            Endian::Little,
            &[0x02, 0xf9, 0x0f, 0x07],
            0x9334,
        )
        .expect("decode vst1.32");
        assert_eq!(vst.size, 4);
        assert_eq!(vst.flow, Flow::Linear);
    }
}
