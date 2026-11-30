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
    let decoded = low.decode(isa).ok()?;
    Some(build_raki_insn(decoded, 2, address))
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
        sleigh: None,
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
        sleigh: None,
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
