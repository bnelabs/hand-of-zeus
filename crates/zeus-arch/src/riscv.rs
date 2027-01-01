use crate::decode::{Flow, Instruction};
use raki::{BaseIOpcode, COpcode, Decode, InstFormat, Isa, OpcodeKind};
use zeus_core::arch::Architecture;

const ABI_REGS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

const FP_ABI_REGS: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

fn reg(index: Option<usize>) -> &'static str {
    index
        .and_then(|i| ABI_REGS.get(i).copied())
        .unwrap_or("zero")
}

fn freg(index: usize) -> &'static str {
    FP_ABI_REGS.get(index).copied().unwrap_or("ft0")
}

pub fn decode_one(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    let isa = match arch {
        Architecture::RiscV32 => Isa::Rv32,
        Architecture::RiscV64 => Isa::Rv64,
        _ => return None,
    };
    let low = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
    if (low & 0b11) == 0b11 {
        let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        if let Some(extra) = decode_riscv_extra(word, address) {
            return Some(extra);
        }
        let decoded = word.decode(isa).ok()?;
        return Some(build_raki_insn(decoded, 4, address));
    }
    if let Some(extra) = decode_riscv_c_extra(low, isa, address) {
        return Some(extra);
    }
    let decoded = low.decode(isa).ok()?;
    Some(build_raki_insn(decoded, 2, address))
}

/// Decode ratified 16-bit compressed instructions not covered by `raki` (Zcb).
fn decode_riscv_c_extra(low: u16, isa: Isa, address: u64) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String| Instruction {
        address,
        size: 2,
        mnemonic: mnemonic.to_owned(),
        operands,
        flow: Flow::Linear,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    };
    let quad = low & 0b11;
    let funct6 = low >> 10;
    let r1 = reg(Some(8 + usize::from((low >> 7) & 7)));
    let r2 = reg(Some(8 + usize::from((low >> 2) & 7)));
    match quad {
        0b00 => {
            let uimm_b = ((low >> 6) & 1) | (((low >> 5) & 1) << 1);
            let uimm_h = ((low >> 5) & 1) << 1;
            let uimm_d = (((low >> 10) & 7) << 3) | (((low >> 5) & 3) << 6);
            let uimm_w =
                (((low >> 10) & 7) << 3) | (((low >> 6) & 1) << 2) | (((low >> 5) & 1) << 6);
            let fr2 = freg(8 + usize::from((low >> 2) & 7));
            match funct6 {
                0b001_000..=0b001_111 => Some(mk("fld", format!("{fr2}, {uimm_d}({r1})"))),
                0b101_000..=0b101_111 => Some(mk("fsd", format!("{fr2}, {uimm_d}({r1})"))),
                0b011_000..=0b011_111 if matches!(isa, Isa::Rv32) => {
                    Some(mk("flw", format!("{fr2}, {uimm_w}({r1})")))
                }
                0b111_000..=0b111_111 if matches!(isa, Isa::Rv32) => {
                    Some(mk("fsw", format!("{fr2}, {uimm_w}({r1})")))
                }
                0b100_000 => Some(mk("lbu", format!("{r2}, {uimm_b}({r1})"))),
                0b100_001 => {
                    let mnem = if ((low >> 6) & 1) == 0 { "lhu" } else { "lh" };
                    Some(mk(mnem, format!("{r2}, {uimm_h}({r1})")))
                }
                0b100_010 => Some(mk("sb", format!("{r2}, {uimm_b}({r1})"))),
                0b100_011 if ((low >> 6) & 1) == 0 => {
                    Some(mk("sh", format!("{r2}, {uimm_h}({r1})")))
                }
                _ => None,
            }
        }
        0b10 => {
            let funct3 = low >> 13;
            let rs2_idx = usize::from((low >> 2) & 0x1f);
            let rd_idx = usize::from((low >> 7) & 0x1f);
            match funct3 {
                0b001 => {
                    // c.fldsp rd, uimm(sp): uimm[5|4:3|8:6]
                    let uimm = (((low >> 12) & 1) << 5)
                        | (((low >> 5) & 3) << 3)
                        | (((low >> 2) & 7) << 6);
                    Some(mk("fld", format!("{}, {uimm}(sp)", freg(rd_idx))))
                }
                0b101 => {
                    // c.fsdsp rs2, uimm(sp): uimm[5:3|8:6]
                    let uimm = (((low >> 10) & 7) << 3) | (((low >> 7) & 7) << 6);
                    Some(mk("fsd", format!("{}, {uimm}(sp)", freg(rs2_idx))))
                }
                0b011 if matches!(isa, Isa::Rv32) => {
                    let uimm = (((low >> 12) & 1) << 5)
                        | (((low >> 4) & 7) << 2)
                        | (((low >> 2) & 3) << 6);
                    Some(mk("flw", format!("{}, {uimm}(sp)", freg(rd_idx))))
                }
                0b111 if matches!(isa, Isa::Rv32) => {
                    let uimm = (((low >> 9) & 0xf) << 2) | (((low >> 7) & 3) << 6);
                    Some(mk("fsw", format!("{}, {uimm}(sp)", freg(rs2_idx))))
                }
                _ => None,
            }
        }
        0b01 if funct6 == 0b100_111 => {
            let funct2 = (low >> 5) & 3;
            match funct2 {
                0b10 => Some(mk("mul", format!("{r1}, {r1}, {r2}"))),
                0b11 => {
                    let mnem = match (low >> 2) & 7 {
                        0 => "zext.b",
                        1 => "sext.b",
                        2 => "zext.h",
                        3 => "sext.h",
                        4 if matches!(isa, Isa::Rv64) => "zext.w",
                        5 => "not",
                        _ => return None,
                    };
                    Some(mk(mnem, format!("{r1}, {r1}")))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn build_raki_insn(decoded: raki::Instruction, size: u8, address: u64) -> Instruction {
    let (mnemonic, operands) = format_riscv(&decoded);
    let flow = classify_flow(&decoded, &mnemonic, &operands);
    let target = match flow {
        Flow::Call | Flow::Conditional | Flow::Jump => match decoded.opc {
            OpcodeKind::BaseI(BaseIOpcode::JALR) | OpcodeKind::C(COpcode::JR | COpcode::JALR) => {
                None
            }
            _ => decoded
                .imm
                .and_then(|delta| address.checked_add_signed(i64::from(delta))),
        },
        _ => None,
    };

    Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    }
}

fn format_vtype(vtypei: u32) -> String {
    let sew = match (vtypei >> 3) & 0x7 {
        0 => "e8",
        1 => "e16",
        2 => "e32",
        3 => "e64",
        _ => "e32",
    };
    let lmul = match vtypei & 0x7 {
        0 => "m1",
        1 => "m2",
        2 => "m4",
        3 => "m8",
        5 => "mf8",
        6 => "mf4",
        7 => "mf2",
        _ => "m1",
    };
    let ta = if (vtypei & 0x40) != 0 { "ta" } else { "tu" };
    let ma = if (vtypei & 0x80) != 0 { "ma" } else { "mu" };
    format!("{sew}, {lmul}, {ta}, {ma}")
}

fn decode_riscv_extra(word: u32, address: u64) -> Option<Instruction> {
    let opc = word & 0x7F;
    let rd = ((word >> 7) & 0x1F) as usize;
    let funct3 = (word >> 12) & 0x7;
    let rs1 = ((word >> 15) & 0x1F) as usize;
    let rs2 = ((word >> 20) & 0x1F) as usize;
    let funct7 = (word >> 25) & 0x7F;

    let make = |mnem: &str, ops: String, flow: Flow| Instruction {
        address,
        size: 4,
        mnemonic: mnem.to_string(),
        operands: ops,
        flow,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    };

    match opc {
        // Vector configuration & arithmetic (OP-V = 0x57)
        0x57 => {
            if funct3 == 7 {
                if (word >> 31) == 0 {
                    let zimm11 = (word >> 20) & 0x7FF;
                    return Some(make(
                        "vsetvli",
                        format!(
                            "{}, {}, {}",
                            reg(Some(rd)),
                            reg(Some(rs1)),
                            format_vtype(zimm11)
                        ),
                        Flow::Linear,
                    ));
                } else if (word >> 30) == 0b11 {
                    let zimm10 = (word >> 20) & 0x3FF;
                    return Some(make(
                        "vsetivli",
                        format!("{}, {}, {}", reg(Some(rd)), rs1, format_vtype(zimm10)),
                        Flow::Linear,
                    ));
                } else if funct7 == 0b100_0000 {
                    return Some(make(
                        "vsetvl",
                        format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                        Flow::Linear,
                    ));
                }
                return None;
            }
            let funct6 = (word >> 26) & 0x3F;
            let vm = (word >> 25) & 1;
            let mask_suffix = if vm == 0 { ", v0.t" } else { "" };
            let simm5 = ((rs1 as i32) << 27) >> 27;
            let uimm5 = rs1;
            match funct3 {
                // OPIVV
                0 => {
                    if funct6 == 0x17 {
                        if vm == 1 && rs1 == 0 {
                            return Some(make("vmv.v.v", format!("v{rd}, v{rs2}"), Flow::Linear));
                        }
                        if vm == 0 {
                            return Some(make(
                                "vmerge.vvm",
                                format!("v{rd}, v{rs2}, v{rs1}, v0"),
                                Flow::Linear,
                            ));
                        }
                        return None;
                    }
                    let m = match funct6 {
                        0x00 => "vadd.vv",
                        0x02 => "vsub.vv",
                        0x04 => "vminu.vv",
                        0x05 => "vmin.vv",
                        0x06 => "vmaxu.vv",
                        0x07 => "vmax.vv",
                        0x09 => "vand.vv",
                        0x0A => "vor.vv",
                        0x0B => "vxor.vv",
                        0x0C => "vrgather.vv",
                        0x18 => "vmseq.vv",
                        0x19 => "vmsne.vv",
                        0x1A => "vmsltu.vv",
                        0x1B => "vmslt.vv",
                        0x1C => "vmsleu.vv",
                        0x1D => "vmsle.vv",
                        0x20 => "vsaddu.vv",
                        0x21 => "vsadd.vv",
                        0x22 => "vssubu.vv",
                        0x23 => "vssub.vv",
                        0x25 => "vsll.vv",
                        0x28 => "vsrl.vv",
                        0x29 => "vsra.vv",
                        0x2C => "vnsrl.wv",
                        0x2D => "vnsra.wv",
                        0x2E => "vnclipu.wv",
                        0x2F => "vnclip.wv",
                        _ => return None,
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    ))
                }
                // OPFVV
                1 => match funct6 {
                    0x00 => Some(make(
                        "vfadd.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x01 => Some(make(
                        "vfredusum.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x02 => Some(make(
                        "vfsub.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x03 => Some(make(
                        "vfredosum.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x04 => Some(make(
                        "vfmin.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x05 => Some(make(
                        "vfredmin.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x06 => Some(make(
                        "vfmax.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x07 => Some(make(
                        "vfredmax.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x10 if rs1 == 0 => Some(make(
                        "vfmv.f.s",
                        format!("{}, v{rs2}", freg(rd)),
                        Flow::Linear,
                    )),
                    0x18 => Some(make(
                        "vmfeq.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x19 => Some(make(
                        "vmfle.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x1B => Some(make(
                        "vmflt.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x1C => Some(make(
                        "vmfne.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x20 => Some(make(
                        "vfdiv.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x24 => Some(make(
                        "vfmul.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x29 => Some(make(
                        "vfmadd.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2B => Some(make(
                        "vfnmsub.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2D => Some(make(
                        "vfmacc.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2F => Some(make(
                        "vfnmsac.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                // OPMVV
                2 => match funct6 {
                    0x00 => Some(make(
                        "vredsum.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x01 => Some(make(
                        "vredand.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x02 => Some(make(
                        "vredor.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x03 => Some(make(
                        "vredxor.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x04 => Some(make(
                        "vredminu.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x05 => Some(make(
                        "vredmin.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x06 => Some(make(
                        "vredmaxu.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x07 => Some(make(
                        "vredmax.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x10 => match rs1 {
                        0 => Some(make(
                            "vmv.x.s",
                            format!("{}, v{rs2}", reg(Some(rd))),
                            Flow::Linear,
                        )),
                        0x10 => Some(make(
                            "vcpop.m",
                            format!("{}, v{rs2}{mask_suffix}", reg(Some(rd))),
                            Flow::Linear,
                        )),
                        0x11 => Some(make(
                            "vfirst.m",
                            format!("{}, v{rs2}{mask_suffix}", reg(Some(rd))),
                            Flow::Linear,
                        )),
                        _ => None,
                    },
                    0x12 => {
                        let m = match rs1 {
                            2 => "vzext.vf8",
                            3 => "vsext.vf8",
                            4 => "vzext.vf4",
                            5 => "vsext.vf4",
                            6 => "vzext.vf2",
                            7 => "vsext.vf2",
                            _ => return None,
                        };
                        Some(make(m, format!("v{rd}, v{rs2}{mask_suffix}"), Flow::Linear))
                    }
                    0x14 => match rs1 {
                        0x10 => Some(make(
                            "viota.m",
                            format!("v{rd}, v{rs2}{mask_suffix}"),
                            Flow::Linear,
                        )),
                        0x11 => Some(make("vid.v", format!("v{rd}{mask_suffix}"), Flow::Linear)),
                        _ => None,
                    },
                    0x18..=0x1F => {
                        let m = match funct6 {
                            0x18 => "vmandn.mm",
                            0x19 => "vmand.mm",
                            0x1A => "vmor.mm",
                            0x1B => "vmxor.mm",
                            0x1C => "vmorn.mm",
                            0x1D => "vmnand.mm",
                            0x1E => "vmnor.mm",
                            _ => "vmxnor.mm",
                        };
                        Some(make(m, format!("v{rd}, v{rs2}, v{rs1}"), Flow::Linear))
                    }
                    0x20 => Some(make(
                        "vdivu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x21 => Some(make(
                        "vdiv.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x22 => Some(make(
                        "vremu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x23 => Some(make(
                        "vrem.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x24 => Some(make(
                        "vmulhu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x25 => Some(make(
                        "vmul.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x26 => Some(make(
                        "vmulhsu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x27 => Some(make(
                        "vmulh.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x29 => Some(make(
                        "vmadd.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2B => Some(make(
                        "vnmsub.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2D => Some(make(
                        "vmacc.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x2F => Some(make(
                        "vnmsac.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x30 => Some(make(
                        "vwaddu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x31 => Some(make(
                        "vwadd.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x32 => Some(make(
                        "vwsubu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x33 => Some(make(
                        "vwsub.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x38 => Some(make(
                        "vwmulu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x3A => Some(make(
                        "vwmulsu.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x3B => Some(make(
                        "vwmul.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x3C => Some(make(
                        "vwmaccu.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x3D => Some(make(
                        "vwmacc.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x3F => Some(make(
                        "vwmaccsu.vv",
                        format!("v{rd}, v{rs1}, v{rs2}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                // OPIVI
                3 => {
                    if funct6 == 0x17 {
                        if vm == 1 && rs2 == 0 {
                            return Some(make("vmv.v.i", format!("v{rd}, {simm5}"), Flow::Linear));
                        }
                        if vm == 0 {
                            return Some(make(
                                "vmerge.vim",
                                format!("v{rd}, v{rs2}, {simm5}, v0"),
                                Flow::Linear,
                            ));
                        }
                        return None;
                    }
                    let (m, use_uimm) = match funct6 {
                        0x00 => ("vadd.vi", false),
                        0x03 => ("vrsub.vi", false),
                        0x09 => ("vand.vi", false),
                        0x0A => ("vor.vi", false),
                        0x0B => ("vxor.vi", false),
                        0x0C => ("vrgather.vi", true),
                        0x0E => ("vslideup.vi", true),
                        0x0F => ("vslidedown.vi", true),
                        0x18 => ("vmseq.vi", false),
                        0x19 => ("vmsne.vi", false),
                        0x1C => ("vmsleu.vi", false),
                        0x1D => ("vmsle.vi", false),
                        0x1E => ("vmsgtu.vi", false),
                        0x1F => ("vmsgt.vi", false),
                        0x20 => ("vsaddu.vi", false),
                        0x21 => ("vsadd.vi", false),
                        0x25 => ("vsll.vi", true),
                        0x28 => ("vsrl.vi", true),
                        0x29 => ("vsra.vi", true),
                        0x2C => ("vnsrl.wi", true),
                        0x2D => ("vnsra.wi", true),
                        _ => return None,
                    };
                    let imm = if use_uimm {
                        i32::try_from(uimm5).unwrap_or(0)
                    } else {
                        simm5
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, {imm}{mask_suffix}"),
                        Flow::Linear,
                    ))
                }
                // OPIVX
                4 => {
                    if funct6 == 0x17 {
                        if vm == 1 && rs2 == 0 {
                            return Some(make(
                                "vmv.v.x",
                                format!("v{rd}, {}", reg(Some(rs1))),
                                Flow::Linear,
                            ));
                        }
                        if vm == 0 {
                            return Some(make(
                                "vmerge.vxm",
                                format!("v{rd}, v{rs2}, {}, v0", reg(Some(rs1))),
                                Flow::Linear,
                            ));
                        }
                        return None;
                    }
                    let m = match funct6 {
                        0x00 => "vadd.vx",
                        0x02 => "vsub.vx",
                        0x03 => "vrsub.vx",
                        0x04 => "vminu.vx",
                        0x05 => "vmin.vx",
                        0x06 => "vmaxu.vx",
                        0x07 => "vmax.vx",
                        0x09 => "vand.vx",
                        0x0A => "vor.vx",
                        0x0B => "vxor.vx",
                        0x0C => "vrgather.vx",
                        0x0E => "vslideup.vx",
                        0x0F => "vslidedown.vx",
                        0x18 => "vmseq.vx",
                        0x19 => "vmsne.vx",
                        0x1A => "vmsltu.vx",
                        0x1B => "vmslt.vx",
                        0x1C => "vmsleu.vx",
                        0x1D => "vmsle.vx",
                        0x1E => "vmsgtu.vx",
                        0x1F => "vmsgt.vx",
                        0x20 => "vsaddu.vx",
                        0x21 => "vsadd.vx",
                        0x22 => "vssubu.vx",
                        0x23 => "vssub.vx",
                        0x25 => "vsll.vx",
                        0x28 => "vsrl.vx",
                        0x29 => "vsra.vx",
                        0x2C => "vnsrl.wx",
                        0x2D => "vnsra.wx",
                        _ => return None,
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    ))
                }
                // OPFVF
                5 => match funct6 {
                    0x00 => Some(make(
                        "vfadd.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x02 => Some(make(
                        "vfsub.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x04 => Some(make(
                        "vfmin.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x06 => Some(make(
                        "vfmax.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x10 if rs2 == 0 => Some(make(
                        "vfmv.s.f",
                        format!("v{rd}, {}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x17 if vm == 1 && rs2 == 0 => Some(make(
                        "vfmv.v.f",
                        format!("v{rd}, {}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x18 => Some(make(
                        "vmfeq.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x19 => Some(make(
                        "vmfle.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x1B => Some(make(
                        "vmflt.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x1C => Some(make(
                        "vmfne.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x1D => Some(make(
                        "vmfgt.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x1F => Some(make(
                        "vmfge.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x20 => Some(make(
                        "vfdiv.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x24 => Some(make(
                        "vfmul.vf",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x29 => Some(make(
                        "vfmadd.vf",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x2B => Some(make(
                        "vfnmsub.vf",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x2D => Some(make(
                        "vfmacc.vf",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    0x2F => Some(make(
                        "vfnmsac.vf",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", freg(rs1)),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                // OPMVX
                6 => match funct6 {
                    0x0E => Some(make(
                        "vslide1up.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x0F => Some(make(
                        "vslide1down.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x10 if rs2 == 0 => Some(make(
                        "vmv.s.x",
                        format!("v{rd}, {}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x20 => Some(make(
                        "vdivu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x21 => Some(make(
                        "vdiv.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x22 => Some(make(
                        "vremu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x23 => Some(make(
                        "vrem.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x24 => Some(make(
                        "vmulhu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x25 => Some(make(
                        "vmul.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x26 => Some(make(
                        "vmulhsu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x27 => Some(make(
                        "vmulh.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x29 => Some(make(
                        "vmadd.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x2B => Some(make(
                        "vnmsub.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x2D => Some(make(
                        "vmacc.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x2F => Some(make(
                        "vnmsac.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x30 => Some(make(
                        "vwaddu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x31 => Some(make(
                        "vwadd.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x32 => Some(make(
                        "vwsubu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x33 => Some(make(
                        "vwsub.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x38 => Some(make(
                        "vwmulu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x3A => Some(make(
                        "vwmulsu.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x3B => Some(make(
                        "vwmul.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x3C => Some(make(
                        "vwmaccu.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x3D => Some(make(
                        "vwmacc.vx",
                        format!("v{rd}, {}, v{rs2}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                _ => None,
            }
        }
        // LOAD-FP / Vector Unit-Stride Load (0x07)
        0x07 => {
            if matches!(funct3, 2 | 3) {
                let imm = ((word as i32) >> 20) as i64;
                let mnem = if funct3 == 2 { "flw" } else { "fld" };
                return Some(make(
                    mnem,
                    format!("{}, {imm}({})", freg(rd), reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            let mop = (word >> 26) & 3;
            let lumop = (word >> 20) & 0x1F;
            let nf = (word >> 29) & 0x7;
            let vm = (word >> 25) & 1;
            let mask_suffix = if vm == 0 { ", v0.t" } else { "" };
            let elem = match funct3 {
                0 => "8",
                5 => "16",
                6 => "32",
                7 => "64",
                _ => return None,
            };
            if mop == 0 && lumop == 0 {
                return Some(make(
                    &format!("vle{elem}.v"),
                    format!("v{rd}, ({}){mask_suffix}", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 0 && lumop == 0x0B && funct3 == 0 {
                return Some(make(
                    "vlm.v",
                    format!("v{rd}, ({})", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 0 && lumop == 0x08 && matches!(nf, 0 | 1 | 3 | 7) {
                return Some(make(
                    &format!("vl{}re{elem}.v", nf + 1),
                    format!("v{rd}, ({})", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 2 {
                return Some(make(
                    &format!("vlse{elem}.v"),
                    format!(
                        "v{rd}, ({}), {}{mask_suffix}",
                        reg(Some(rs1)),
                        reg(Some(rs2))
                    ),
                    Flow::Linear,
                ));
            }
            if matches!(mop, 1 | 3) {
                let kind = if mop == 1 { "u" } else { "o" };
                return Some(make(
                    &format!("vl{kind}xei{elem}.v"),
                    format!("v{rd}, ({}), v{rs2}{mask_suffix}", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            None
        }
        // STORE-FP / Vector Unit-Stride Store (0x27)
        0x27 => {
            if matches!(funct3, 2 | 3) {
                let imm12 = (((word >> 25) & 0x7F) << 5) | ((word >> 7) & 0x1F);
                let imm = ((imm12 as i32) << 20) >> 20;
                let mnem = if funct3 == 2 { "fsw" } else { "fsd" };
                return Some(make(
                    mnem,
                    format!("{}, {imm}({})", freg(rs2), reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            let mop = (word >> 26) & 3;
            let sumop = (word >> 20) & 0x1F;
            let nf = (word >> 29) & 0x7;
            let vm = (word >> 25) & 1;
            let mask_suffix = if vm == 0 { ", v0.t" } else { "" };
            let elem = match funct3 {
                0 => "8",
                5 => "16",
                6 => "32",
                7 => "64",
                _ => return None,
            };
            if mop == 0 && sumop == 0 {
                return Some(make(
                    &format!("vse{elem}.v"),
                    format!("v{rd}, ({}){mask_suffix}", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 0 && sumop == 0x0B && funct3 == 0 {
                return Some(make(
                    "vsm.v",
                    format!("v{rd}, ({})", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 0 && sumop == 0x08 && matches!(nf, 0 | 1 | 3 | 7) {
                return Some(make(
                    &format!("vs{}r.v", nf + 1),
                    format!("v{rd}, ({})", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            if mop == 2 {
                return Some(make(
                    &format!("vsse{elem}.v"),
                    format!(
                        "v{rd}, ({}), {}{mask_suffix}",
                        reg(Some(rs1)),
                        reg(Some(rs2))
                    ),
                    Flow::Linear,
                ));
            }
            if matches!(mop, 1 | 3) {
                let kind = if mop == 1 { "u" } else { "o" };
                return Some(make(
                    &format!("vs{kind}xei{elem}.v"),
                    format!("v{rd}, ({}), v{rs2}{mask_suffix}", reg(Some(rs1))),
                    Flow::Linear,
                ));
            }
            None
        }
        // RVA Atomics (0x2F)
        0x2F if matches!(funct3, 2 | 3) => {
            let funct5 = (word >> 27) & 0x1F;
            let w_suf = if funct3 == 2 { "w" } else { "d" };
            let r_rd = reg(Some(rd));
            let r_rs1 = reg(Some(rs1));
            let r_rs2 = reg(Some(rs2));
            match funct5 {
                0x02 => Some(make(
                    &format!("lr.{w_suf}"),
                    format!("{r_rd}, ({r_rs1})"),
                    Flow::Linear,
                )),
                0x03 => Some(make(
                    &format!("sc.{w_suf}"),
                    format!("{r_rd}, {r_rs2}, ({r_rs1})"),
                    Flow::Linear,
                )),
                0x01 | 0x00 | 0x04 | 0x0C | 0x08 | 0x10 | 0x14 | 0x18 | 0x1C => {
                    let base = match funct5 {
                        0x01 => "amoswap",
                        0x00 => "amoadd",
                        0x04 => "amoxor",
                        0x0C => "amoand",
                        0x08 => "amoor",
                        0x10 => "amomin",
                        0x14 => "amomax",
                        0x18 => "amominu",
                        _ => "amomaxu",
                    };
                    Some(make(
                        &format!("{base}.{w_suf}"),
                        format!("{r_rd}, {r_rs2}, ({r_rs1})"),
                        Flow::Linear,
                    ))
                }
                _ => None,
            }
        }
        // SYSTEM / Zicsr (0x73)
        0x73 => {
            let csr = (word >> 20) & 0xFFF;
            if funct3 == 0 {
                match word >> 20 {
                    0x000 => Some(make("ecall", String::new(), Flow::Linear)),
                    0x001 => Some(make("ebreak", String::new(), Flow::Linear)),
                    0x102 => Some(make("sret", String::new(), Flow::Return)),
                    0x302 => Some(make("mret", String::new(), Flow::Return)),
                    0x105 => Some(make("wfi", String::new(), Flow::Linear)),
                    _ => None,
                }
            } else {
                let mnem = match funct3 {
                    1 => "csrrw",
                    2 => "csrrs",
                    3 => "csrrc",
                    5 => "csrrwi",
                    6 => "csrrsi",
                    7 => "csrrci",
                    _ => return None,
                };
                let src_str = if funct3 >= 5 {
                    format!("0x{rs1:x}")
                } else {
                    reg(Some(rs1)).to_string()
                };
                Some(make(
                    mnem,
                    format!("{}, 0x{csr:x}, {src_str}", reg(Some(rd))),
                    Flow::Linear,
                ))
            }
        }
        // OP-FP (0x53) fallback for F/D instructions if raki omits any
        0x53 => {
            let fmt = funct7 & 0x3;
            let suf = match fmt {
                0 => "s",
                1 => "d",
                _ => return None,
            };
            let op = funct7 >> 2;
            match op {
                0x00 => Some(make(
                    &format!("fadd.{suf}"),
                    format!("{}, {}, {}", freg(rd), freg(rs1), freg(rs2)),
                    Flow::Linear,
                )),
                0x01 => Some(make(
                    &format!("fsub.{suf}"),
                    format!("{}, {}, {}", freg(rd), freg(rs1), freg(rs2)),
                    Flow::Linear,
                )),
                0x02 => Some(make(
                    &format!("fmul.{suf}"),
                    format!("{}, {}, {}", freg(rd), freg(rs1), freg(rs2)),
                    Flow::Linear,
                )),
                0x03 => Some(make(
                    &format!("fdiv.{suf}"),
                    format!("{}, {}, {}", freg(rd), freg(rs1), freg(rs2)),
                    Flow::Linear,
                )),
                0x04 => {
                    let m = match funct3 {
                        0 => {
                            if rs1 == rs2 {
                                "fmv"
                            } else {
                                "fsgnj"
                            }
                        }
                        1 => {
                            if rs1 == rs2 {
                                "fneg"
                            } else {
                                "fsgnjn"
                            }
                        }
                        2 => {
                            if rs1 == rs2 {
                                "fabs"
                            } else {
                                "fsgnjx"
                            }
                        }
                        _ => return None,
                    };
                    let ops = if matches!(m, "fmv" | "fneg" | "fabs") {
                        format!("{}, {}", freg(rd), freg(rs1))
                    } else {
                        format!("{}, {}, {}", freg(rd), freg(rs1), freg(rs2))
                    };
                    Some(make(&format!("{m}.{suf}"), ops, Flow::Linear))
                }
                0x08 => match (fmt, rs2) {
                    (0, 1) => Some(make(
                        "fcvt.s.d",
                        format!("{}, {}", freg(rd), freg(rs1)),
                        Flow::Linear,
                    )),
                    (1, 0) => Some(make(
                        "fcvt.d.s",
                        format!("{}, {}", freg(rd), freg(rs1)),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                0x14 => {
                    let cmp = match funct3 {
                        0 => "fle",
                        1 => "flt",
                        2 => "feq",
                        _ => return None,
                    };
                    Some(make(
                        &format!("{cmp}.{suf}"),
                        format!("{}, {}, {}", reg(Some(rd)), freg(rs1), freg(rs2)),
                        Flow::Linear,
                    ))
                }
                0x18 => {
                    let m = match rs2 {
                        0 => format!("fcvt.w.{suf}"),
                        1 => format!("fcvt.wu.{suf}"),
                        2 => format!("fcvt.l.{suf}"),
                        3 => format!("fcvt.lu.{suf}"),
                        _ => return None,
                    };
                    Some(make(
                        &m,
                        format!("{}, {}", reg(Some(rd)), freg(rs1)),
                        Flow::Linear,
                    ))
                }
                0x1A => {
                    let m = match rs2 {
                        0 => format!("fcvt.{suf}.w"),
                        1 => format!("fcvt.{suf}.wu"),
                        2 => format!("fcvt.{suf}.l"),
                        3 => format!("fcvt.{suf}.lu"),
                        _ => return None,
                    };
                    Some(make(
                        &m,
                        format!("{}, {}", freg(rd), reg(Some(rs1))),
                        Flow::Linear,
                    ))
                }
                0x1C if funct3 == 0 && rs2 == 0 => Some(make(
                    if fmt == 0 { "fmv.x.w" } else { "fmv.x.d" },
                    format!("{}, {}", reg(Some(rd)), freg(rs1)),
                    Flow::Linear,
                )),
                0x1E if funct3 == 0 && rs2 == 0 => Some(make(
                    if fmt == 0 { "fmv.w.x" } else { "fmv.d.x" },
                    format!("{}, {}", freg(rd), reg(Some(rs1))),
                    Flow::Linear,
                )),
                _ => None,
            }
        }
        // Zicond, Zbb, Zba (OP = 0x33, OP-32 = 0x3B, OP-IMM = 0x13, OP-IMM-32 = 0x1B)
        0x33 => match (funct7, funct3) {
            (0x07, 5) => Some(make(
                "czero.eqz",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x07, 7) => Some(make(
                "czero.nez",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x05, 4) => Some(make(
                "min",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x05, 5) => Some(make(
                "minu",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x05, 6) => Some(make(
                "max",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x05, 7) => Some(make(
                "maxu",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x20, 4) => Some(make(
                "xnor",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x20, 6) => Some(make(
                "orn",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x20, 7) => Some(make(
                "andn",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x30, 1) => Some(make(
                "rol",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x30, 5) => Some(make(
                "ror",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x04, 4) if rs2 == 0 => Some(make(
                "zext.h",
                format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                Flow::Linear,
            )),
            (0x10, 2) => Some(make(
                "sh1add",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x10, 4) => Some(make(
                "sh2add",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x10, 6) => Some(make(
                "sh3add",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            _ => None,
        },
        0x3B => match (funct7, funct3) {
            (0x04, 0) => Some(make(
                "add.uw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x04, 4) if rs2 == 0 => Some(make(
                "zext.h",
                format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                Flow::Linear,
            )),
            (0x10, 2) => Some(make(
                "sh1add.uw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x10, 4) => Some(make(
                "sh2add.uw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x10, 6) => Some(make(
                "sh3add.uw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x30, 1) => Some(make(
                "rolw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            (0x30, 5) => Some(make(
                "rorw",
                format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), reg(Some(rs2))),
                Flow::Linear,
            )),
            _ => None,
        },
        0x13 => {
            let imm12 = (word >> 20) & 0xFFF;
            let funct6 = (word >> 26) & 0x3F;
            let shamt6 = (word >> 20) & 0x3F;
            match funct3 {
                1 => match imm12 {
                    0x600 => Some(make(
                        "clz",
                        format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x601 => Some(make(
                        "ctz",
                        format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x602 => Some(make(
                        "cpop",
                        format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x604 => Some(make(
                        "sext.b",
                        format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x605 => Some(make(
                        "sext.h",
                        format!("{}, {}", reg(Some(rd)), reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    _ => match funct6 {
                        0x14 => Some(make(
                            "bseti",
                            format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt6),
                            Flow::Linear,
                        )),
                        0x12 => Some(make(
                            "bclri",
                            format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt6),
                            Flow::Linear,
                        )),
                        0x1A => Some(make(
                            "binvi",
                            format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt6),
                            Flow::Linear,
                        )),
                        _ => None,
                    },
                },
                5 if funct6 == 0x18 => Some(make(
                    "rori",
                    format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt6),
                    Flow::Linear,
                )),
                _ => None,
            }
        }
        0x1B => {
            let funct6 = (word >> 26) & 0x3F;
            let shamt6 = (word >> 20) & 0x3F;
            let shamt5 = (word >> 20) & 0x1F;
            match funct3 {
                1 if funct6 == 0x02 => Some(make(
                    "slli.uw",
                    format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt6),
                    Flow::Linear,
                )),
                5 if funct7 == 0x30 => Some(make(
                    "roriw",
                    format!("{}, {}, {}", reg(Some(rd)), reg(Some(rs1)), shamt5),
                    Flow::Linear,
                )),
                _ => None,
            }
        }
        // Fused multiply-add (FMADD=0x43, FMSUB=0x47, FNMSUB=0x4B, FNMADD=0x4F)
        0x43 | 0x47 | 0x4B | 0x4F => {
            let fmt = funct7 & 0x3;
            let suf = match fmt {
                0 => "s",
                1 => "d",
                _ => return None,
            };
            let rs3 = ((word >> 27) & 0x1F) as usize;
            let base = match opc {
                0x43 => "fmadd",
                0x47 => "fmsub",
                0x4B => "fnmsub",
                _ => "fnmadd",
            };
            Some(make(
                &format!("{base}.{suf}"),
                format!("{}, {}, {}, {}", freg(rd), freg(rs1), freg(rs2), freg(rs3)),
                Flow::Linear,
            ))
        }
        _ => None,
    }
}

fn format_riscv(decoded: &raki::Instruction) -> (String, String) {
    // Canonical pseudo-instruction: `jalr zero, ra, 0` / `c.jr ra` -> `ret`
    if (decoded.opc == OpcodeKind::BaseI(BaseIOpcode::JALR)
        && decoded.rd == Some(0)
        && decoded.rs1 == Some(1)
        && decoded.imm.unwrap_or(0) == 0)
        || (decoded.opc == OpcodeKind::C(COpcode::JR) && decoded.rs1 == Some(1))
    {
        return ("ret".into(), String::new());
    }
    if decoded.opc == OpcodeKind::C(COpcode::LI) {
        return (
            "c.li".into(),
            format!("{}, {}", reg(decoded.rd), decoded.imm.unwrap_or(0)),
        );
    }
    if decoded.opc == OpcodeKind::C(COpcode::LUI) {
        return (
            "c.lui".into(),
            format!("{}, {}", reg(decoded.rd), decoded.imm.unwrap_or(0)),
        );
    }
    if decoded.opc == OpcodeKind::C(COpcode::BEQZ) {
        return (
            "c.beqz".into(),
            format!("{}, {}", reg(decoded.rs1), decoded.imm.unwrap_or(0)),
        );
    }
    if decoded.opc == OpcodeKind::C(COpcode::BNEZ) {
        return (
            "c.bnez".into(),
            format!("{}, {}", reg(decoded.rs1), decoded.imm.unwrap_or(0)),
        );
    }
    // Canonical B-format: `beq rs1, rs2, imm`
    if matches!(decoded.inst_format, InstFormat::BFormat) {
        let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
        let imm = decoded.imm.unwrap_or(0);
        return (
            mnem,
            format!("{}, {}, {}", reg(decoded.rs1), reg(decoded.rs2), imm),
        );
    }
    // Canonical S-format / CS-format (sw, sd, sh, sb, c.sw, c.sd):
    // raki Display swaps rs1 and rs2 (`sw rs1, imm(rs2)`), whereas RISC-V semantics are `sw rs2, imm(rs1)`.
    if matches!(
        decoded.inst_format,
        InstFormat::SFormat | InstFormat::CsFormat
    ) {
        let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
        let imm = decoded.imm.unwrap_or(0);
        return (
            mnem,
            format!("{}, {}({})", reg(decoded.rs2), imm, reg(decoded.rs1)),
        );
    }
    // Canonical CL-format (c.lw, c.ld) and base integer loads (lb, lh, lw, ld, lbu, lhu, lwu):
    // raki Display prints `rd, rs1, imm` instead of `rd, imm(rs1)`.
    if matches!(decoded.inst_format, InstFormat::ClFormat)
        || matches!(
            decoded.opc,
            OpcodeKind::BaseI(
                BaseIOpcode::LB
                    | BaseIOpcode::LH
                    | BaseIOpcode::LW
                    | BaseIOpcode::LD
                    | BaseIOpcode::LBU
                    | BaseIOpcode::LHU
                    | BaseIOpcode::LWU
            )
        )
    {
        let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
        let imm = decoded.imm.unwrap_or(0);
        return (
            mnem,
            format!("{}, {}({})", reg(decoded.rd), imm, reg(decoded.rs1)),
        );
    }
    // Canonical RShamt-format (slli, srli, srai, slliw, srliw, sraiw):
    // raki Display drops `self.imm` completely.
    if matches!(decoded.inst_format, InstFormat::RShamtFormat) {
        let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
        let imm = decoded.imm.unwrap_or(0);
        return (
            mnem,
            format!("{}, {}, {}", reg(decoded.rd), reg(decoded.rs1), imm),
        );
    }
    // Canonical compressed stack-pointer loads/stores & immediates:
    match decoded.opc {
        OpcodeKind::C(COpcode::LWSP | COpcode::LDSP) => {
            let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
            return (
                mnem,
                format!("{}, {}(sp)", reg(decoded.rd), decoded.imm.unwrap_or(0)),
            );
        }
        OpcodeKind::C(COpcode::SWSP | COpcode::SDSP) => {
            let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
            return (
                mnem,
                format!("{}, {}(sp)", reg(decoded.rs2), decoded.imm.unwrap_or(0)),
            );
        }
        OpcodeKind::C(COpcode::ADDI4SPN) => {
            return (
                "c.addi4spn".into(),
                format!("{}, sp, {}", reg(decoded.rd), decoded.imm.unwrap_or(0)),
            );
        }
        OpcodeKind::C(COpcode::ADDI16SP) => {
            return (
                "c.addi16sp".into(),
                format!("sp, sp, {}", decoded.imm.unwrap_or(0)),
            );
        }
        OpcodeKind::C(
            COpcode::ANDI
            | COpcode::ADDI
            | COpcode::ADDIW
            | COpcode::SLLI
            | COpcode::SRLI
            | COpcode::SRAI,
        ) => {
            let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
            return (
                mnem,
                format!(
                    "{}, {}, {}",
                    reg(decoded.rd),
                    reg(decoded.rd),
                    decoded.imm.unwrap_or(0)
                ),
            );
        }
        OpcodeKind::C(
            COpcode::SUB
            | COpcode::XOR
            | COpcode::OR
            | COpcode::AND
            | COpcode::SUBW
            | COpcode::ADDW
            | COpcode::ADD,
        ) => {
            let mnem = format!("{}", decoded.opc).to_ascii_lowercase();
            return (
                mnem,
                format!(
                    "{}, {}, {}",
                    reg(decoded.rd),
                    reg(decoded.rd),
                    reg(decoded.rs2)
                ),
            );
        }
        OpcodeKind::C(COpcode::MV) => {
            return (
                "c.mv".into(),
                format!("{}, {}", reg(decoded.rd), reg(decoded.rs2)),
            );
        }
        _ => {}
    }
    // Canonical JALR: `jalr rd, imm(rs1)`
    if decoded.opc == OpcodeKind::BaseI(BaseIOpcode::JALR) {
        let imm = decoded.imm.unwrap_or(0);
        return (
            "jalr".into(),
            format!("{}, {}({})", reg(decoded.rd), imm, reg(decoded.rs1)),
        );
    }

    let formatted = format!("{decoded}");
    let trimmed = formatted.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim().to_owned()),
        None => (trimmed.to_ascii_lowercase(), String::new()),
    }
}

fn classify_flow(decoded: &raki::Instruction, mnemonic: &str, operands: &str) -> Flow {
    if mnemonic == "ret" {
        return Flow::Return;
    }
    match decoded.opc {
        OpcodeKind::BaseI(BaseIOpcode::JALR) => {
            if decoded.rd == Some(0) {
                Flow::Jump
            } else {
                Flow::Call
            }
        }
        OpcodeKind::BaseI(BaseIOpcode::JAL) => {
            if decoded.rd == Some(0) {
                Flow::Jump
            } else {
                Flow::Call
            }
        }
        OpcodeKind::BaseI(
            BaseIOpcode::BEQ
            | BaseIOpcode::BNE
            | BaseIOpcode::BLT
            | BaseIOpcode::BGE
            | BaseIOpcode::BLTU
            | BaseIOpcode::BGEU,
        )
        | OpcodeKind::C(COpcode::BEQZ | COpcode::BNEZ) => Flow::Conditional,
        OpcodeKind::C(COpcode::JR) => {
            if decoded.rs1 == Some(1) || operands == "ra" {
                Flow::Return
            } else {
                Flow::Jump
            }
        }
        OpcodeKind::C(COpcode::J) => Flow::Jump,
        OpcodeKind::C(COpcode::JAL | COpcode::JALR) => Flow::Call,
        _ => Flow::Linear,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn riscv_format_fixes_store_order_shamt_and_compressed_sp_ops() {
        // c.sw a4, 0(a5): 0xc398 (compressed S-format: rs1'=a5, rs2'=a4)
        let csw = decode_one(Architecture::RiscV64, &0xc398_u16.to_le_bytes(), 0x7a4bc).unwrap();
        assert_eq!(csw.mnemonic, "c.sw");
        assert_eq!(csw.operands, "a4, 0(a5)");

        // c.lw a0, 112(a0): 0x5928
        let clw = decode_one(Architecture::RiscV64, &0x5928_u16.to_le_bytes(), 0x7a4a2).unwrap();
        assert_eq!(clw.mnemonic, "c.lw");
        assert_eq!(clw.operands, "a0, 112(a0)");

        // ld a5, -1902(a5): 0x8927b783
        let ld = decode_one(
            Architecture::RiscV64,
            &0x8927_b783_u32.to_le_bytes(),
            0x7a4b2,
        )
        .unwrap();
        assert_eq!(ld.mnemonic, "ld");
        assert_eq!(ld.operands, "a5, -1902(a5)");

        // slli a4, a5, 50: 0x03279713
        let slli = decode_one(
            Architecture::RiscV64,
            &0x0327_9713_u32.to_le_bytes(),
            0x7a49a,
        )
        .unwrap();
        assert_eq!(slli.mnemonic, "slli");
        assert_eq!(slli.operands, "a4, a5, 50");

        // c.sdsp s0, 8(sp): 0xe422
        let sdsp = decode_one(Architecture::RiscV64, &0xe422_u16.to_le_bytes(), 0x7a494).unwrap();
        assert_eq!(sdsp.mnemonic, "c.sdsp");
        assert_eq!(sdsp.operands, "s0, 8(sp)");

        // c.ldsp s0, 8(sp): 0x6422
        let ldsp = decode_one(Architecture::RiscV64, &0x6422_u16.to_le_bytes(), 0x7a4a8).unwrap();
        assert_eq!(ldsp.mnemonic, "c.ldsp");
        assert_eq!(ldsp.operands, "s0, 8(sp)");

        // c.addi4spn s0, sp, 16: 0x0800
        let addi4 = decode_one(Architecture::RiscV64, &0x0800_u16.to_le_bytes(), 0x7a496).unwrap();
        assert_eq!(addi4.mnemonic, "c.addi4spn");
        assert_eq!(addi4.operands, "s0, sp, 16");

        // c.andi a5, a5, 8: 0x8ba1
        let candi = decode_one(Architecture::RiscV64, &0x8ba1_u16.to_le_bytes(), 0x7ec1e).unwrap();
        assert_eq!(candi.mnemonic, "c.andi");
        assert_eq!(candi.operands, "a5, a5, 8");

        // czero.eqz a0, a1, a2: funct7=0x07, rs2=12, rs1=11, funct3=5, rd=10, opc=0x33
        let ceqz_w: u32 = (0x07 << 25) | (12 << 20) | (11 << 15) | (5 << 12) | (10 << 7) | 0x33;
        let ceqz = decode_one(Architecture::RiscV64, &ceqz_w.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(ceqz.mnemonic, "czero.eqz");
        assert_eq!(ceqz.operands, "a0, a1, a2");

        // czero.nez a0, a1, a2: funct7=0x07, funct3=7
        let cnez_w: u32 = (0x07 << 25) | (12 << 20) | (11 << 15) | (7 << 12) | (10 << 7) | 0x33;
        let cnez = decode_one(Architecture::RiscV64, &cnez_w.to_le_bytes(), 0x1004).unwrap();
        assert_eq!(cnez.mnemonic, "czero.nez");
        assert_eq!(cnez.operands, "a0, a1, a2");

        // max a0, a0, a1: 0x0ab56533
        let mx = decode_one(Architecture::RiscV64, &0x0ab5_6533_u32.to_le_bytes(), 0x65e).unwrap();
        assert_eq!(mx.mnemonic, "max");
        assert_eq!(mx.operands, "a0, a0, a1");

        // slliw a5, a0, 3: 0x0035179b
        let slliw =
            decode_one(Architecture::RiscV64, &0x0035_179b_u32.to_le_bytes(), 0x656).unwrap();
        assert_eq!(slliw.mnemonic, "slliw");
        assert_eq!(slliw.operands, "a5, a0, 3");
    }

    #[test]
    fn riscv_zcb_compressed_encodings_match_binutils() {
        let cases: [(u16, &str, &str); 22] = [
            (0x8188, "lbu", "a0, 0(a1)"),
            (0x81c8, "lbu", "a0, 1(a1)"),
            (0x81a8, "lbu", "a0, 2(a1)"),
            (0x81e8, "lbu", "a0, 3(a1)"),
            (0x8588, "lhu", "a0, 0(a1)"),
            (0x85a8, "lhu", "a0, 2(a1)"),
            (0x85c8, "lh", "a0, 0(a1)"),
            (0x85e8, "lh", "a0, 2(a1)"),
            (0x8988, "sb", "a0, 0(a1)"),
            (0x89c8, "sb", "a0, 1(a1)"),
            (0x89a8, "sb", "a0, 2(a1)"),
            (0x89e8, "sb", "a0, 3(a1)"),
            (0x8d88, "sh", "a0, 0(a1)"),
            (0x8da8, "sh", "a0, 2(a1)"),
            (0x9d4d, "mul", "a0, a0, a1"),
            (0x9c45, "mul", "s0, s0, s1"),
            (0x9d61, "zext.b", "a0, a0"),
            (0x9de5, "sext.b", "a1, a1"),
            (0x9e69, "zext.h", "a2, a2"),
            (0x9eed, "sext.h", "a3, a3"),
            (0x9f71, "zext.w", "a4, a4"),
            (0x9ff5, "not", "a5, a5"),
        ];
        for (enc, mnem, ops) in cases {
            let insn = decode_one(Architecture::RiscV64, &enc.to_le_bytes(), 0x1000)
                .unwrap_or_else(|| panic!("failed to decode 0x{enc:04x}"));
            assert_eq!(insn.size, 2);
            assert_eq!(insn.mnemonic, mnem, "enc=0x{enc:04x}");
            assert_eq!(insn.operands, ops, "enc=0x{enc:04x}");
        }
        // c.zext.w is RV64-only and must not decode on RV32.
        assert!(decode_one(Architecture::RiscV32, &0x9f71_u16.to_le_bytes(), 0x1000).is_none());
        // c.sh with bit6 == 1 is reserved.
        assert!(decode_one(Architecture::RiscV64, &0x8dc8_u16.to_le_bytes(), 0x1000).is_none());
    }

    #[test]
    fn riscv_compressed_fp_loads_and_stores_decode_accurately() {
        // c.fsdsp fs0, 72(sp): 0xa4a2
        let fsdsp = decode_one(Architecture::RiscV64, &0xa4a2_u16.to_le_bytes(), 0x25cea).unwrap();
        assert_eq!(fsdsp.size, 2);
        assert_eq!(fsdsp.mnemonic, "fsd");
        assert_eq!(fsdsp.operands, "fs0, 72(sp)");

        // c.fldsp fs0, 72(sp): 0x2426 (uimm[5]=0, uimm[4:3]=1 -> 8, uimm[8:6]=1 -> 64, rd=8 -> fs0)
        let fldsp = decode_one(Architecture::RiscV64, &0x2426_u16.to_le_bytes(), 0x25cf0).unwrap();
        assert_eq!(fldsp.size, 2);
        assert_eq!(fldsp.mnemonic, "fld");
        assert_eq!(fldsp.operands, "fs0, 72(sp)");

        // c.fsd fs0, 8(s0): 0xa400
        let fsd = decode_one(Architecture::RiscV64, &0xa400_u16.to_le_bytes(), 0x25cf2).unwrap();
        assert_eq!(fsd.size, 2);
        assert_eq!(fsd.mnemonic, "fsd");
        assert_eq!(fsd.operands, "fs0, 8(s0)");

        // c.fld fs0, 8(s0): 0x2400
        let fld = decode_one(Architecture::RiscV64, &0x2400_u16.to_le_bytes(), 0x25cf4).unwrap();
        assert_eq!(fld.size, 2);
        assert_eq!(fld.mnemonic, "fld");
        assert_eq!(fld.operands, "fs0, 8(s0)");
    }
}
