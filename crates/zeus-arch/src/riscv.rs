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
            match funct3 {
                // OPIVV
                0 => {
                    let m = match funct6 {
                        0x00 => "vadd.vv",
                        0x02 => "vsub.vv",
                        0x09 => "vand.vv",
                        0x0A => "vor.vv",
                        0x0B => "vxor.vv",
                        0x17 if rs1 == 0 => {
                            return Some(make("vmv.v.v", format!("v{rd}, v{rs2}"), Flow::Linear));
                        }
                        _ => return None,
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    ))
                }
                // OPMVV
                2 => match funct6 {
                    0x00 => Some(make(
                        "vredsum.vs",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    0x10 if rs1 == 0 => Some(make(
                        "vmv.x.s",
                        format!("{}, v{rs2}", reg(Some(rd))),
                        Flow::Linear,
                    )),
                    0x25 => Some(make(
                        "vmul.vv",
                        format!("v{rd}, v{rs2}, v{rs1}{mask_suffix}"),
                        Flow::Linear,
                    )),
                    _ => None,
                },
                // OPIVI
                3 => {
                    let m = match funct6 {
                        0x00 => "vadd.vi",
                        0x09 => "vand.vi",
                        0x0A => "vor.vi",
                        0x0B => "vxor.vi",
                        0x17 if rs2 == 0 => {
                            return Some(make("vmv.v.i", format!("v{rd}, {simm5}"), Flow::Linear));
                        }
                        _ => return None,
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, {simm5}{mask_suffix}"),
                        Flow::Linear,
                    ))
                }
                // OPIVX
                4 => {
                    let m = match funct6 {
                        0x00 => "vadd.vx",
                        0x02 => "vsub.vx",
                        0x09 => "vand.vx",
                        0x0A => "vor.vx",
                        0x0B => "vxor.vx",
                        0x17 if rs2 == 0 => {
                            return Some(make(
                                "vmv.v.x",
                                format!("v{rd}, {}", reg(Some(rs1))),
                                Flow::Linear,
                            ));
                        }
                        _ => return None,
                    };
                    Some(make(
                        m,
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
                        Flow::Linear,
                    ))
                }
                // OPMVX
                6 => match funct6 {
                    0x10 if rs2 == 0 => Some(make(
                        "vmv.s.x",
                        format!("v{rd}, {}", reg(Some(rs1))),
                        Flow::Linear,
                    )),
                    0x25 => Some(make(
                        "vmul.vx",
                        format!("v{rd}, v{rs2}, {}{mask_suffix}", reg(Some(rs1))),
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
            if mop == 0 && lumop == 0 {
                let vm = (word >> 25) & 1;
                let mask_suffix = if vm == 0 { ", v0.t" } else { "" };
                let mnem = match funct3 {
                    0 => "vle8.v",
                    5 => "vle16.v",
                    6 => "vle32.v",
                    7 => "vle64.v",
                    _ => return None,
                };
                return Some(make(
                    mnem,
                    format!("v{rd}, ({}){mask_suffix}", reg(Some(rs1))),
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
            if mop == 0 && sumop == 0 {
                let vm = (word >> 25) & 1;
                let mask_suffix = if vm == 0 { ", v0.t" } else { "" };
                let mnem = match funct3 {
                    0 => "vse8.v",
                    5 => "vse16.v",
                    6 => "vse32.v",
                    7 => "vse64.v",
                    _ => return None,
                };
                return Some(make(
                    mnem,
                    format!("v{rd}, ({}){mask_suffix}", reg(Some(rs1))),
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
    // Canonical pseudo-instruction: `jalr zero, ra, 0` -> `ret`
    if decoded.opc == OpcodeKind::BaseI(BaseIOpcode::JALR)
        && decoded.rd == Some(0)
        && decoded.rs1 == Some(1)
        && decoded.imm.unwrap_or(0) == 0
    {
        return ("ret".into(), String::new());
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
