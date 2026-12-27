#![forbid(unsafe_code)]

use crate::decode::{Flow, Instruction};
use zeus_core::arch::Endian;

const MIPS_REGS: [&str; 32] = [
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2", "$t3", "$t4",
    "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8", "$t9",
    "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
];

/// 100% safe pure-Rust MIPS32/MIPS64 word decoder (zero `unsafe`, panic-free).
pub fn decode_mips(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = match endian {
        Endian::Big => u32::from_be_bytes(raw),
        Endian::Little => u32::from_le_bytes(raw),
    };
    if word == 0 {
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "nop".into(),
            operands: String::new(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        });
    }

    let opc = (word >> 26) & 0x3f;
    let rs = ((word >> 21) & 0x1f) as usize;
    let rt = ((word >> 16) & 0x1f) as usize;
    let rd = ((word >> 11) & 0x1f) as usize;
    let sa = (word >> 6) & 0x1f;
    let funct = word & 0x3f;
    let imm16 = (word & 0xffff) as u16;
    let simm16 = imm16 as i16;
    let branch_target = address
        .wrapping_add(4)
        .wrapping_add((i64::from(simm16) << 2) as u64);
    let jump_target =
        (address.wrapping_add(4) & !0x0fff_ffff) | (u64::from(word & 0x03ff_ffff) << 2);

    let (r_rs, r_rt, r_rd) = (MIPS_REGS[rs], MIPS_REGS[rt], MIPS_REGS[rd]);
    let fmt_signed_imm = |v: i16| -> String {
        if v < 0 {
            format!("-0x{:x}", v.unsigned_abs())
        } else {
            format!("0x{v:x}")
        }
    };
    let fmt_mem = |base: &str, off: i16| -> String {
        if off < 0 {
            format!("-0x{:x}({base})", off.unsigned_abs())
        } else {
            format!("0x{off:x}({base})")
        }
    };

    let (mnem, operands, flow, target): (&str, String, Flow, Option<u64>) = match opc {
        0x00 => match funct {
            0x00 => ("sll", format!("{r_rd}, {r_rt}, {sa}"), Flow::Linear, None),
            0x02 => (
                if rs == 1 { "rotr" } else { "srl" },
                format!("{r_rd}, {r_rt}, {sa}"),
                Flow::Linear,
                None,
            ),
            0x03 => ("sra", format!("{r_rd}, {r_rt}, {sa}"), Flow::Linear, None),
            0x04 => (
                "sllv",
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x06 => (
                if sa == 1 { "rotrv" } else { "srlv" },
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x07 => (
                "srav",
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x08 => (
                "jr",
                r_rs.to_owned(),
                if rs == 31 { Flow::Return } else { Flow::Jump },
                None,
            ),
            0x09 => {
                let ops = if rd == 31 {
                    r_rs.to_owned()
                } else {
                    format!("{r_rd}, {r_rs}")
                };
                ("jalr", ops, Flow::Call, None)
            }
            0x0a => (
                "movz",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x0b => (
                "movn",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x0c => ("syscall", String::new(), Flow::Linear, None),
            0x0d => ("break", String::new(), Flow::Linear, None),
            0x0f => ("sync", String::new(), Flow::Linear, None),
            0x10 => ("mfhi", r_rd.to_owned(), Flow::Linear, None),
            0x11 => ("mthi", r_rs.to_owned(), Flow::Linear, None),
            0x12 => ("mflo", r_rd.to_owned(), Flow::Linear, None),
            0x13 => ("mtlo", r_rs.to_owned(), Flow::Linear, None),
            0x14 => (
                "dsllv",
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x16 => (
                "dsrlv",
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x17 => (
                "dsrav",
                format!("{r_rd}, {r_rt}, {r_rs}"),
                Flow::Linear,
                None,
            ),
            0x18 => ("mult", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x19 => ("multu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1a => ("div", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1b => ("divu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1c => ("dmult", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1d => ("dmultu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1e => ("ddiv", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x1f => ("ddivu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x20 => ("add", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x21 => (
                "addu",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x22 => ("sub", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x23 => (
                "subu",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x24 => ("and", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x25 => ("or", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x26 => ("xor", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x27 => ("nor", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x2a => ("slt", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x2b => (
                "sltu",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x2c => (
                "dadd",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x2d => (
                "daddu",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x2e => (
                "dsub",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x2f => (
                "dsubu",
                format!("{r_rd}, {r_rs}, {r_rt}"),
                Flow::Linear,
                None,
            ),
            0x38 => ("dsll", format!("{r_rd}, {r_rt}, {sa}"), Flow::Linear, None),
            0x3a => ("dsrl", format!("{r_rd}, {r_rt}, {sa}"), Flow::Linear, None),
            0x3b => ("dsra", format!("{r_rd}, {r_rt}, {sa}"), Flow::Linear, None),
            0x3c => (
                "dsll32",
                format!("{r_rd}, {r_rt}, {sa}"),
                Flow::Linear,
                None,
            ),
            0x3e => (
                "dsrl32",
                format!("{r_rd}, {r_rt}, {sa}"),
                Flow::Linear,
                None,
            ),
            0x3f => (
                "dsra32",
                format!("{r_rd}, {r_rt}, {sa}"),
                Flow::Linear,
                None,
            ),
            _ => return None,
        },
        0x01 => {
            let (m, fl) = match rt {
                0x00 => ("bltz", Flow::Conditional),
                0x01 => (
                    "bgez",
                    if rs == 0 {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                0x02 => ("bltzl", Flow::Conditional),
                0x03 => (
                    "bgezl",
                    if rs == 0 {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                0x10 => ("bltzal", Flow::Call),
                0x11 => ("bgezal", Flow::Call),
                0x12 => ("bltzall", Flow::Call),
                0x13 => ("bgezall", Flow::Call),
                _ => return None,
            };
            (
                m,
                format!("{r_rs}, 0x{branch_target:x}"),
                fl,
                Some(branch_target),
            )
        }
        0x02 => (
            "j",
            format!("0x{jump_target:x}"),
            Flow::Jump,
            Some(jump_target),
        ),
        0x03 => (
            "jal",
            format!("0x{jump_target:x}"),
            Flow::Call,
            Some(jump_target),
        ),
        0x04 | 0x05 | 0x14 | 0x15 => {
            let (m, fl) = match opc {
                0x04 => (
                    "beq",
                    if rs == rt {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                0x05 => ("bne", Flow::Conditional),
                0x14 => (
                    "beql",
                    if rs == rt {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                _ => ("bnel", Flow::Conditional),
            };
            (
                m,
                format!("{r_rs}, {r_rt}, 0x{branch_target:x}"),
                fl,
                Some(branch_target),
            )
        }
        0x06 | 0x07 | 0x16 | 0x17 => {
            let (m, fl) = match opc {
                0x06 => (
                    "blez",
                    if rs == 0 {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                0x07 => ("bgtz", Flow::Conditional),
                0x16 => (
                    "blezl",
                    if rs == 0 {
                        Flow::Jump
                    } else {
                        Flow::Conditional
                    },
                ),
                _ => ("bgtzl", Flow::Conditional),
            };
            (
                m,
                format!("{r_rs}, 0x{branch_target:x}"),
                fl,
                Some(branch_target),
            )
        }
        0x08..=0x0b | 0x18 | 0x19 => {
            let m = match opc {
                0x08 => "addi",
                0x09 => "addiu",
                0x0a => "slti",
                0x0b => "sltiu",
                0x18 => "daddi",
                _ => "daddiu",
            };
            (
                m,
                format!("{r_rt}, {r_rs}, {}", fmt_signed_imm(simm16)),
                Flow::Linear,
                None,
            )
        }
        0x0c..=0x0e => {
            let m = match opc {
                0x0c => "andi",
                0x0d => "ori",
                _ => "xori",
            };
            (
                m,
                format!("{r_rt}, {r_rs}, 0x{imm16:x}"),
                Flow::Linear,
                None,
            )
        }
        0x0f => ("lui", format!("{r_rt}, 0x{imm16:x}"), Flow::Linear, None),
        0x10 => {
            let sel = word & 0x7;
            match rs {
                0x00 => ("mfc0", format!("{r_rt}, ${rd}, {sel}"), Flow::Linear, None),
                0x01 => ("dmfc0", format!("{r_rt}, ${rd}, {sel}"), Flow::Linear, None),
                0x04 => ("mtc0", format!("{r_rt}, ${rd}, {sel}"), Flow::Linear, None),
                0x05 => ("dmtc0", format!("{r_rt}, ${rd}, {sel}"), Flow::Linear, None),
                0x10 => match funct {
                    0x01 => ("tlbr", String::new(), Flow::Linear, None),
                    0x02 => ("tlbwi", String::new(), Flow::Linear, None),
                    0x06 => ("tlbwr", String::new(), Flow::Linear, None),
                    0x08 => ("tlbp", String::new(), Flow::Linear, None),
                    0x18 => ("eret", String::new(), Flow::Return, None),
                    0x20 => ("wait", String::new(), Flow::Linear, None),
                    _ => return None,
                },
                _ => return None,
            }
        }
        0x1a => (
            "ldl",
            format!("{r_rt}, {}", fmt_mem(r_rs, simm16)),
            Flow::Linear,
            None,
        ),
        0x1b => (
            "ldr",
            format!("{r_rt}, {}", fmt_mem(r_rs, simm16)),
            Flow::Linear,
            None,
        ),
        0x1c => match funct {
            0x00 => ("madd", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x01 => ("maddu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x02 => ("mul", format!("{r_rd}, {r_rs}, {r_rt}"), Flow::Linear, None),
            0x04 => ("msub", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x05 => ("msubu", format!("{r_rs}, {r_rt}"), Flow::Linear, None),
            0x20 => ("clz", format!("{r_rd}, {r_rs}"), Flow::Linear, None),
            0x21 => ("clo", format!("{r_rd}, {r_rs}"), Flow::Linear, None),
            _ => return None,
        },
        0x1f => match funct {
            0x00 => (
                "ext",
                format!("{r_rt}, {r_rs}, {sa}, {}", rd + 1),
                Flow::Linear,
                None,
            ),
            0x04 => (
                "ins",
                format!(
                    "{r_rt}, {r_rs}, {sa}, {}",
                    rd.saturating_sub(sa as usize) + 1
                ),
                Flow::Linear,
                None,
            ),
            0x20 => match sa {
                0x02 => ("wsbh", format!("{r_rd}, {r_rt}"), Flow::Linear, None),
                0x10 => ("seb", format!("{r_rd}, {r_rt}"), Flow::Linear, None),
                0x18 => ("seh", format!("{r_rd}, {r_rt}"), Flow::Linear, None),
                _ => return None,
            },
            0x3b => ("rdhwr", format!("{r_rt}, ${rd}"), Flow::Linear, None),
            _ => return None,
        },
        0x20..=0x2e | 0x30..=0x3f => {
            let m = match opc {
                0x20 => "lb",
                0x21 => "lh",
                0x22 => "lwl",
                0x23 => "lw",
                0x24 => "lbu",
                0x25 => "lhu",
                0x26 => "lwr",
                0x27 => "lwu",
                0x28 => "sb",
                0x29 => "sh",
                0x2a => "swl",
                0x2b => "sw",
                0x2c => "sdl",
                0x2d => "sdr",
                0x2e => "swr",
                0x30 => "ll",
                0x31 => "lwc1",
                0x33 => "pref",
                0x34 => "lld",
                0x35 => "ldc1",
                0x37 => "ld",
                0x38 => "sc",
                0x39 => "swc1",
                0x3c => "scd",
                0x3d => "sdc1",
                0x3f => "sd",
                _ => return None,
            };
            let reg_op = if matches!(opc, 0x31 | 0x35 | 0x39 | 0x3d) {
                format!("$f{rt}")
            } else {
                r_rt.to_owned()
            };
            (
                m,
                format!("{reg_op}, {}", fmt_mem(r_rs, simm16)),
                Flow::Linear,
                None,
            )
        }
        0x2f => (
            "cache",
            format!("{rt}, {}", fmt_mem(r_rs, simm16)),
            Flow::Linear,
            None,
        ),
        _ => return None,
    };

    Some(Instruction {
        address,
        size: 4,
        mnemonic: mnem.into(),
        operands,
        flow,
        target,
        data_target: None,
        delay_slots: u8::from(flow != Flow::Linear && mnem != "eret"),
        packet_flags: 0,
        sleigh: None,
        structured: None,
    })
}

pub fn decode_avr(bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
    let w0 = u16::from_le_bytes(raw);

    let rd5 = ((w0 >> 4) & 0x1F) as usize;
    let rr5 = (((w0 >> 5) & 0x10) | (w0 & 0x0F)) as usize;
    let rd4 = (16 + ((w0 >> 4) & 0x0F)) as usize;
    let imm8 = (((w0 >> 4) & 0xF0) | (w0 & 0x0F)) as u8;

    let mut size: u8 = 2;
    let mut flow = Flow::Linear;
    let mut target: Option<u64> = None;

    let (mnemonic, operands): (&str, String) = if w0 == 0x0000 {
        ("nop", String::new())
    } else if w0 == 0x9508 {
        flow = Flow::Return;
        ("ret", String::new())
    } else if w0 == 0x9518 {
        flow = Flow::Return;
        ("reti", String::new())
    } else if w0 == 0x9409 {
        flow = Flow::Jump;
        ("ijmp", String::new())
    } else if w0 == 0x9509 {
        flow = Flow::Call;
        ("icall", String::new())
    } else if w0 == 0x9588 {
        ("sleep", String::new())
    } else if w0 == 0x9598 {
        ("break", String::new())
    } else if w0 == 0x95A8 {
        ("wdr", String::new())
    } else if (w0 & 0xFE0E) == 0x940C {
        // 32-bit JMP k (22-bit word address -> *2 byte address)
        let lo: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
        let w1 = u16::from_le_bytes(lo);
        let k22 =
            (u64::from((w0 >> 4) & 0x1F) << 17) | (u64::from(w0 & 0x01) << 16) | u64::from(w1);
        let dst = k22 << 1;
        size = 4;
        flow = Flow::Jump;
        target = Some(dst);
        ("jmp", format!("0x{dst:x}"))
    } else if (w0 & 0xFE0E) == 0x940E {
        // 32-bit CALL k (22-bit word address -> *2 byte address)
        let lo: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
        let w1 = u16::from_le_bytes(lo);
        let k22 =
            (u64::from((w0 >> 4) & 0x1F) << 17) | (u64::from(w0 & 0x01) << 16) | u64::from(w1);
        let dst = k22 << 1;
        size = 4;
        flow = Flow::Call;
        target = Some(dst);
        ("call", format!("0x{dst:x}"))
    } else if (w0 & 0xFE0F) == 0x9000 {
        // 32-bit LDS Rd, k
        let lo: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
        let k16 = u16::from_le_bytes(lo);
        size = 4;
        ("lds", format!("r{rd5}, 0x{k16:04x}"))
    } else if (w0 & 0xFE0F) == 0x9200 {
        // 32-bit STS k, Rr
        let lo: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
        let k16 = u16::from_le_bytes(lo);
        size = 4;
        ("sts", format!("0x{k16:04x}, r{rd5}"))
    } else if (w0 & 0xF000) == 0xC000 {
        // RJMP k (12-bit signed word offset)
        let s12 = (((w0 & 0x0FFF) as i16) << 4) >> 4;
        let dst = address
            .wrapping_add(2)
            .wrapping_add((i64::from(s12) << 1) as u64);
        flow = Flow::Jump;
        target = Some(dst);
        ("rjmp", format!("0x{dst:x}"))
    } else if (w0 & 0xF000) == 0xD000 {
        // RCALL k (12-bit signed word offset)
        let s12 = (((w0 & 0x0FFF) as i16) << 4) >> 4;
        let dst = address
            .wrapping_add(2)
            .wrapping_add((i64::from(s12) << 1) as u64);
        flow = Flow::Call;
        target = Some(dst);
        ("rcall", format!("0x{dst:x}"))
    } else if (w0 & 0xF800) == 0xF000 {
        // BRBS / BRBC s, k (7-bit signed word offset)
        let bit = w0 & 0x7;
        let cleared = (w0 & 0x0400) != 0;
        let s7 = ((((w0 >> 3) & 0x7F) as i8) << 1) >> 1;
        let dst = address
            .wrapping_add(2)
            .wrapping_add((i64::from(s7) << 1) as u64);
        flow = Flow::Conditional;
        target = Some(dst);
        let mnem = match (cleared, bit) {
            (false, 0) => "brcs",
            (true, 0) => "brcc",
            (false, 1) => "breq",
            (true, 1) => "brne",
            (false, 2) => "brmi",
            (true, 2) => "brpl",
            (false, 4) => "brlt",
            (true, 4) => "brge",
            (false, _) => "brbs",
            (true, _) => "brbc",
        };
        let ops = if matches!(mnem, "brbs" | "brbc") {
            format!("{bit}, 0x{dst:x}")
        } else {
            format!("0x{dst:x}")
        };
        (mnem, ops)
    } else {
        match w0 >> 12 {
            0x0 => {
                if (w0 & 0xFF00) == 0x0100 {
                    let d = ((w0 >> 4) & 0x0F) * 2;
                    let r = (w0 & 0x0F) * 2;
                    ("movw", format!("r{d}, r{r}"))
                } else {
                    let sub = (w0 >> 10) & 0x3;
                    let mnem = match sub {
                        0 => "nop",
                        1 => "cpc",
                        2 => "sbc",
                        _ => "add",
                    };
                    (mnem, format!("r{rd5}, r{rr5}"))
                }
            }
            0x1 => {
                let mnem = match (w0 >> 10) & 0x3 {
                    0 => "cpse",
                    1 => "cp",
                    2 => "sub",
                    _ => "adc",
                };
                if mnem == "cpse" {
                    flow = Flow::Conditional;
                }
                (mnem, format!("r{rd5}, r{rr5}"))
            }
            0x2 => {
                let mnem = match (w0 >> 10) & 0x3 {
                    0 => "and",
                    1 => "eor",
                    2 => "or",
                    _ => "mov",
                };
                (mnem, format!("r{rd5}, r{rr5}"))
            }
            0x3 => ("cpi", format!("r{rd4}, 0x{imm8:02x}")),
            0x4 => ("sbci", format!("r{rd4}, 0x{imm8:02x}")),
            0x5 => ("subi", format!("r{rd4}, 0x{imm8:02x}")),
            0x6 => ("ori", format!("r{rd4}, 0x{imm8:02x}")),
            0x7 => ("andi", format!("r{rd4}, 0x{imm8:02x}")),
            0x8 | 0xA => {
                let is_store = (w0 & 0x0200) != 0;
                let base = if (w0 & 0x0008) != 0 { "y" } else { "z" };
                let disp = ((w0 >> 8) & 0x20) | ((w0 >> 7) & 0x18) | (w0 & 0x07);
                if is_store {
                    ("std", format!("{base}+{disp}, r{rd5}"))
                } else {
                    ("ldd", format!("r{rd5}, {base}+{disp}"))
                }
            }
            0x9 => match (w0 >> 8) & 0xF {
                0x0 | 0x1 if (w0 & 0x000F) == 0xF => ("pop", format!("r{rd5}")),
                0x2 | 0x3 if (w0 & 0x000F) == 0xF => ("push", format!("r{rd5}")),
                0x0 | 0x1 => ("ld", format!("r{rd5}, z")),
                0x2 | 0x3 => ("st", format!("z, r{rd5}")),
                0x4 | 0x5 => {
                    let mnem = match w0 & 0x000F {
                        0x0 => "com",
                        0x1 => "neg",
                        0x2 => "swap",
                        0x3 => "inc",
                        0x5 => "asr",
                        0x6 => "lsr",
                        0x7 => "ror",
                        0xA => "dec",
                        _ => "alu1",
                    };
                    (mnem, format!("r{rd5}"))
                }
                0x6 => {
                    let rp = 24 + (((w0 >> 4) & 0x3) * 2);
                    let k6 = ((w0 >> 2) & 0x30) | (w0 & 0x0F);
                    ("adiw", format!("r{rp}, 0x{k6:02x}"))
                }
                0x7 => {
                    let rp = 24 + (((w0 >> 4) & 0x3) * 2);
                    let k6 = ((w0 >> 2) & 0x30) | (w0 & 0x0F);
                    ("sbiw", format!("r{rp}, 0x{k6:02x}"))
                }
                0x8..=0xB => {
                    let io = (w0 >> 3) & 0x1F;
                    let b = w0 & 0x7;
                    let mnem = match (w0 >> 8) & 0xF {
                        0x8 => "cbi",
                        0x9 => {
                            flow = Flow::Conditional;
                            "sbic"
                        }
                        0xA => "sbi",
                        _ => {
                            flow = Flow::Conditional;
                            "sbis"
                        }
                    };
                    (mnem, format!("0x{io:02x}, {b}"))
                }
                _ => ("mul", format!("r{rd5}, r{rr5}")),
            },
            0xB => {
                let a = ((w0 >> 5) & 0x30) | (w0 & 0x0F);
                if (w0 & 0x0800) != 0 {
                    ("out", format!("0x{a:02x}, r{rd5}"))
                } else {
                    ("in", format!("r{rd5}, 0x{a:02x}"))
                }
            }
            0xE => ("ldi", format!("r{rd4}, 0x{imm8:02x}")),
            0xF => {
                flow = Flow::Conditional;
                let b = w0 & 0x7;
                let mnem = if (w0 & 0x0200) != 0 { "sbrs" } else { "sbrc" };
                (mnem, format!("r{rd5}, {b}"))
            }
            _ => ("word", format!("0x{w0:04x}")),
        }
    };
    Some(Instruction {
        address,
        size,
        mnemonic: mnemonic.into(),
        operands,
        flow,
        target,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    })
}

const MIPS16_REGS: [&str; 8] = ["$s0", "$s1", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3"];

fn format_mips16_save_restore(hw1: u16, ext_hw0: Option<u16>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let aregs = ext_hw0.map_or(0u16, |h| h & 0x0F);
    let xsregs = ext_hw0.map_or(0u16, |h| (h >> 8) & 0x07);
    let raw_fs = ext_hw0.map_or(u32::from(hw1 & 0x0F), |h| {
        (u32::from((h >> 4) & 0x0F) << 4) | u32::from(hw1 & 0x0F)
    });
    let framesize = if raw_fs == 0 && ext_hw0.is_none() {
        128
    } else {
        raw_fs * 8
    };
    if (hw1 & 0x40) != 0 {
        parts.push("$ra".into());
    }
    if (hw1 & 0x20) != 0 {
        parts.push("$s0".into());
    }
    if (hw1 & 0x10) != 0 {
        parts.push("$s1".into());
    }
    for i in 0..xsregs.min(6) {
        parts.push(format!("$s{}", 2 + i));
    }
    // Note: extended `aregs` indicates arg regs saved/restored; encode count safely
    let _ = aregs;
    parts.push(framesize.to_string());
    parts.join(", ")
}

/// Pure-Rust MIPS16e 16-bit/32-bit instruction decoder (zero `unsafe`).
pub fn decode_mips16e(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let read16 = |off: usize| -> Option<u16> {
        let raw: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(match endian {
            Endian::Big => u16::from_be_bytes(raw),
            Endian::Little => u16::from_le_bytes(raw),
        })
    };
    let hw0 = read16(0)?;
    let op = (hw0 >> 11) & 0x1F;

    // 32-bit JAL / JALX (op == 0b00011)
    if op == 0b00011 {
        let hw1 = read16(2)?;
        let x = (hw0 >> 10) & 1;
        let imm20_16 = u32::from((hw0 >> 5) & 0x1F);
        let imm25_21 = u32::from(hw0 & 0x1F);
        let target26 = (imm25_21 << 21) | (imm20_16 << 16) | u32::from(hw1);
        let target = (address.wrapping_add(4) & !0x0FFF_FFFF) | (u64::from(target26) << 2);
        let mnem = if x != 0 { "jalx" } else { "jal" };
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: format!("0x{target:x}"),
            flow: Flow::Call,
            target: Some(target),
            data_target: None,
            delay_slots: 1,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        });
    }

    // 32-bit EXTEND prefix (op == 0b11110) followed by 16-bit body
    if op == 0b11110 {
        let hw1 = read16(2)?;
        let op1 = (hw1 >> 11) & 0x1F;
        let rx = MIPS16_REGS[((hw1 >> 8) & 0x7) as usize];
        let ry = MIPS16_REGS[((hw1 >> 5) & 0x7) as usize];
        let ext_imm11 = (u32::from(hw0 & 0x1F) << 6) | u32::from((hw0 >> 5) & 0x3F);
        let imm16_u = ((ext_imm11 << 5) | u32::from(hw1 & 0x1F)) as u16;
        let imm16 = imm16_u as i16;
        let ext_imm15_u = (ext_imm11 << 4) | u32::from(hw1 & 0x0F);
        let simm15 = (((ext_imm15_u as i16) << 1) >> 1) as i64;
        let pc_rel_target = |off: i16| -> u64 {
            // For EXTEND PC-relative addiu/lw, base is address of the extended instruction
            // (with low 2 bits cleared for lw) + signed imm16.
            address.wrapping_add(i64::from(off) as u64)
        };
        let mut data_target = None;
        let (mnem, ops, flow, target): (&str, String, Flow, Option<u64>) = match op1 {
            0b00000 => ("addiu", format!("{rx}, $sp, {imm16}"), Flow::Linear, None),
            0b00001 => {
                let dt = pc_rel_target(imm16);
                data_target = Some(dt);
                (
                    "addiu",
                    format!("{rx}, $pc, 0x{imm16_u:x}"),
                    Flow::Linear,
                    None,
                )
            }
            0b00010 => {
                let tgt = address
                    .wrapping_add(4)
                    .wrapping_add((i64::from(imm16) << 1) as u64);
                ("b", format!("0x{tgt:x}"), Flow::Jump, Some(tgt))
            }
            0b00100 => {
                let tgt = address
                    .wrapping_add(4)
                    .wrapping_add((i64::from(imm16) << 1) as u64);
                (
                    "beqz",
                    format!("{rx}, 0x{tgt:x}"),
                    Flow::Conditional,
                    Some(tgt),
                )
            }
            0b00101 => {
                let tgt = address
                    .wrapping_add(4)
                    .wrapping_add((i64::from(imm16) << 1) as u64);
                (
                    "bnez",
                    format!("{rx}, 0x{tgt:x}"),
                    Flow::Conditional,
                    Some(tgt),
                )
            }
            0b00110 => {
                let sa = (hw0 >> 6) & 0x1F;
                match hw1 & 0x3 {
                    0 => ("sll", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                    2 => ("srl", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                    3 => ("sra", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                    _ => (
                        "extend",
                        format!("0x{hw0:04x}, 0x{hw1:04x}"),
                        Flow::Linear,
                        None,
                    ),
                }
            }
            0b01000 => ("addiu", format!("{ry}, {rx}, {simm15}"), Flow::Linear, None),
            0b01001 => ("addiu", format!("{rx}, {rx}, {imm16}"), Flow::Linear, None),
            0b01010 => ("slti", format!("{rx}, {imm16}"), Flow::Linear, None),
            0b01011 => ("sltiu", format!("{rx}, 0x{imm16_u:x}"), Flow::Linear, None),
            0b01100 => {
                let func = (hw1 >> 8) & 0x7;
                match func {
                    0b000 => {
                        let tgt = address
                            .wrapping_add(4)
                            .wrapping_add((i64::from(imm16) << 1) as u64);
                        ("bteqz", format!("0x{tgt:x}"), Flow::Conditional, Some(tgt))
                    }
                    0b001 => {
                        let tgt = address
                            .wrapping_add(4)
                            .wrapping_add((i64::from(imm16) << 1) as u64);
                        ("btnez", format!("0x{tgt:x}"), Flow::Conditional, Some(tgt))
                    }
                    0b010 => ("sw", format!("$ra, {imm16}($sp)"), Flow::Linear, None),
                    0b011 => ("addiu", format!("$sp, $sp, {imm16}"), Flow::Linear, None),
                    0b100 => {
                        let is_save = (hw1 & 0x80) != 0;
                        let mnem = if is_save { "save" } else { "restore" };
                        let flow = if is_save { Flow::Linear } else { Flow::Return };
                        (mnem, format_mips16_save_restore(hw1, Some(hw0)), flow, None)
                    }
                    _ => ("extend.i8", format!("0x{hw1:04x}"), Flow::Linear, None),
                }
            }
            0b01101 => ("li", format!("{rx}, 0x{imm16_u:x}"), Flow::Linear, None),
            0b01110 => ("cmpi", format!("{rx}, 0x{imm16_u:x}"), Flow::Linear, None),
            0b10000 => ("lb", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b10001 => ("lh", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b10010 => ("lw", format!("{rx}, {imm16}($sp)"), Flow::Linear, None),
            0b10011 => ("lw", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b10100 => ("lbu", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b10101 => ("lhu", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b10110 => {
                let dt = (address & !3).wrapping_add(i64::from(imm16) as u64);
                data_target = Some(dt);
                ("lw", format!("{rx}, {imm16}($pc)"), Flow::Linear, None)
            }
            0b11000 => ("sb", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b11001 => ("sh", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            0b11010 => ("sw", format!("{rx}, {imm16}($sp)"), Flow::Linear, None),
            0b11011 => ("sw", format!("{ry}, {imm16}({rx})"), Flow::Linear, None),
            _ => (
                "extend",
                format!("0x{hw0:04x}, 0x{hw1:04x}"),
                Flow::Linear,
                None,
            ),
        };
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: mnem.into(),
            operands: ops,
            flow,
            target,
            data_target,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        });
    }

    let rx = MIPS16_REGS[((hw0 >> 8) & 0x7) as usize];
    let ry = MIPS16_REGS[((hw0 >> 5) & 0x7) as usize];
    let imm5 = hw0 & 0x1F;
    let imm8 = hw0 & 0xFF;
    let simm8 = (hw0 & 0xFF) as i8 as i64;
    let mut data_target = None;
    let mut delay_slots = 0u8;
    let (mnem, ops, flow, target): (&str, String, Flow, Option<u64>) = match op {
        0b00000 => (
            "addiu",
            format!("{rx}, $sp, 0x{:x}", imm8 * 4),
            Flow::Linear,
            None,
        ),
        0b00001 => {
            let off = u64::from(imm8) * 4;
            data_target = Some((address & !3).wrapping_add(off));
            ("addiu", format!("{rx}, $pc, 0x{off:x}"), Flow::Linear, None)
        }
        0b00010 => {
            let s11 = (((hw0 & 0x7FF) as i16) << 5) >> 5;
            let tgt = address
                .wrapping_add(2)
                .wrapping_add((i64::from(s11) << 1) as u64);
            ("b", format!("0x{tgt:x}"), Flow::Jump, Some(tgt))
        }
        0b00100 => {
            let tgt = address.wrapping_add(2).wrapping_add((simm8 << 1) as u64);
            (
                "beqz",
                format!("{rx}, 0x{tgt:x}"),
                Flow::Conditional,
                Some(tgt),
            )
        }
        0b00101 => {
            let tgt = address.wrapping_add(2).wrapping_add((simm8 << 1) as u64);
            (
                "bnez",
                format!("{rx}, 0x{tgt:x}"),
                Flow::Conditional,
                Some(tgt),
            )
        }
        0b00110 => {
            let sa_raw = (hw0 >> 2) & 0x7;
            let sa = if sa_raw == 0 { 8 } else { sa_raw };
            match hw0 & 0x3 {
                0 => ("sll", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                2 => ("srl", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                3 => ("sra", format!("{rx}, {ry}, {sa}"), Flow::Linear, None),
                _ => ("mips16", format!("0x{hw0:04x}"), Flow::Linear, None),
            }
        }
        0b01000 => {
            let simm4 = (((hw0 & 0x0F) as i8) << 4) >> 4;
            ("addiu", format!("{ry}, {rx}, {simm4}"), Flow::Linear, None)
        }
        0b01001 => ("addiu", format!("{rx}, {rx}, {simm8}"), Flow::Linear, None),
        0b01010 => ("slti", format!("{rx}, {imm8}"), Flow::Linear, None),
        0b01011 => ("sltiu", format!("{rx}, 0x{imm8:x}"), Flow::Linear, None),
        0b01100 => {
            let func = (hw0 >> 8) & 0x7;
            match func {
                0b000 => {
                    let tgt = address.wrapping_add(2).wrapping_add((simm8 << 1) as u64);
                    ("bteqz", format!("0x{tgt:x}"), Flow::Conditional, Some(tgt))
                }
                0b001 => {
                    let tgt = address.wrapping_add(2).wrapping_add((simm8 << 1) as u64);
                    ("btnez", format!("0x{tgt:x}"), Flow::Conditional, Some(tgt))
                }
                0b010 => (
                    "sw",
                    format!("$ra, 0x{:x}($sp)", imm8 * 4),
                    Flow::Linear,
                    None,
                ),
                0b011 => (
                    "addiu",
                    format!("$sp, $sp, {}", simm8 * 8),
                    Flow::Linear,
                    None,
                ),
                0b100 => {
                    let is_save = (hw0 & 0x80) != 0;
                    if is_save {
                        (
                            "save",
                            format_mips16_save_restore(hw0, None),
                            Flow::Linear,
                            None,
                        )
                    } else {
                        (
                            "restore",
                            format_mips16_save_restore(hw0, None),
                            Flow::Return,
                            None,
                        )
                    }
                }
                0b101 => {
                    // MOV32R: move r32, rz (hw0[7:5] = low 3 bits of r32, hw0[4:3] = high 2 bits)
                    let r32_idx = ((((hw0 >> 3) & 0x3) << 3) | ((hw0 >> 5) & 0x7)) as usize;
                    let rz = MIPS16_REGS[(hw0 & 0x7) as usize];
                    if r32_idx == 0 {
                        ("nop", String::new(), Flow::Linear, None)
                    } else {
                        (
                            "move",
                            format!("{}, {rz}", MIPS_REGS[r32_idx]),
                            Flow::Linear,
                            None,
                        )
                    }
                }
                0b111 => {
                    // MOVR32: move ry, r32
                    let r32 = MIPS_REGS[(hw0 & 0x1F) as usize];
                    ("move", format!("{ry}, {r32}"), Flow::Linear, None)
                }
                _ => ("i8", format!("0x{hw0:04x}"), Flow::Linear, None),
            }
        }
        0b01101 => ("li", format!("{rx}, 0x{imm8:x}"), Flow::Linear, None),
        0b01110 => ("cmpi", format!("{rx}, 0x{imm8:x}"), Flow::Linear, None),
        0b01111 => {
            let r32 = MIPS_REGS[(hw0 & 0x1F) as usize];
            ("move", format!("{rx}, {r32}"), Flow::Linear, None)
        }
        0b10000 => ("lb", format!("{ry}, 0x{imm5:x}({rx})"), Flow::Linear, None),
        0b10001 => (
            "lh",
            format!("{ry}, 0x{:x}({rx})", imm5 * 2),
            Flow::Linear,
            None,
        ),
        0b10010 => (
            "lw",
            format!("{rx}, 0x{:x}($sp)", imm8 * 4),
            Flow::Linear,
            None,
        ),
        0b10011 => (
            "lw",
            format!("{ry}, 0x{:x}({rx})", imm5 * 4),
            Flow::Linear,
            None,
        ),
        0b10100 => ("lbu", format!("{ry}, 0x{imm5:x}({rx})"), Flow::Linear, None),
        0b10101 => (
            "lhu",
            format!("{ry}, 0x{:x}({rx})", imm5 * 2),
            Flow::Linear,
            None,
        ),
        0b10110 => {
            let off = u64::from(imm8) * 4;
            data_target = Some((address & !3).wrapping_add(off));
            ("lw", format!("{rx}, 0x{off:x}($pc)"), Flow::Linear, None)
        }
        0b11000 => ("sb", format!("{ry}, 0x{imm5:x}({rx})"), Flow::Linear, None),
        0b11001 => (
            "sh",
            format!("{ry}, 0x{:x}({rx})", imm5 * 2),
            Flow::Linear,
            None,
        ),
        0b11010 => (
            "sw",
            format!("{rx}, 0x{:x}($sp)", imm8 * 4),
            Flow::Linear,
            None,
        ),
        0b11011 => (
            "sw",
            format!("{ry}, 0x{:x}({rx})", imm5 * 4),
            Flow::Linear,
            None,
        ),
        0b11100 => {
            let rz = MIPS16_REGS[((hw0 >> 2) & 0x7) as usize];
            match hw0 & 0x3 {
                0b01 => ("addu", format!("{rz}, {rx}, {ry}"), Flow::Linear, None),
                0b11 => ("subu", format!("{rz}, {rx}, {ry}"), Flow::Linear, None),
                _ => ("mips16", format!("0x{hw0:04x}"), Flow::Linear, None),
            }
        }
        0b11101 => {
            let sub = hw0 & 0x1F;
            let f = (hw0 >> 5) & 0x7;
            match (f, sub) {
                (0, 0) => {
                    delay_slots = 1;
                    ("jr", rx.into(), Flow::Jump, None)
                }
                (1, 0) => {
                    delay_slots = 1;
                    ("jr", "$ra".into(), Flow::Return, None)
                }
                (2, 0) => {
                    delay_slots = 1;
                    ("jalr", format!("$ra, {rx}"), Flow::Call, None)
                }
                (4, 0) => ("jrc", rx.into(), Flow::Jump, None),
                (5, 0) => ("jrc", "$ra".into(), Flow::Return, None),
                (6, 0) => ("jalrc", format!("$ra, {rx}"), Flow::Call, None),
                (_, 0x02) => ("slt", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x03) => ("sltu", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x04) => ("sllv", format!("{ry}, {rx}"), Flow::Linear, None),
                (_, 0x05) => ("break", String::new(), Flow::Linear, None),
                (_, 0x06) => ("srlv", format!("{ry}, {rx}"), Flow::Linear, None),
                (_, 0x07) => ("srav", format!("{ry}, {rx}"), Flow::Linear, None),
                (_, 0x0a) => ("cmp", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x0b) => ("neg", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x0c) => ("and", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x0d) => ("or", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x0e) => ("xor", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x0f) => ("not", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x10) => ("mfhi", rx.into(), Flow::Linear, None),
                (_, 0x12) => ("mflo", rx.into(), Flow::Linear, None),
                (0, 0x11) => ("zeb", rx.into(), Flow::Linear, None),
                (1, 0x11) => ("zeh", rx.into(), Flow::Linear, None),
                (4, 0x11) => ("seb", rx.into(), Flow::Linear, None),
                (5, 0x11) => ("seh", rx.into(), Flow::Linear, None),
                (_, 0x18) => ("mult", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x19) => ("multu", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x1a) => ("div", format!("{rx}, {ry}"), Flow::Linear, None),
                (_, 0x1b) => ("divu", format!("{rx}, {ry}"), Flow::Linear, None),
                _ => ("rr", format!("0x{hw0:04x}"), Flow::Linear, None),
            }
        }
        _ => ("mips16", format!("0x{hw0:04x}"), Flow::Linear, None),
    };
    Some(Instruction {
        address,
        size: 2,
        mnemonic: mnem.into(),
        operands: ops,
        flow,
        target,
        data_target,
        delay_slots,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_core_avr_instructions_without_yaxpeax() {
        // nop (0x0000)
        let nop = decode_avr(&[0x00, 0x00], 0x100).unwrap();
        assert_eq!(nop.mnemonic, "nop");
        assert_eq!(nop.size, 2);

        // ldi r16, 0x42 -> 0xE402 (LE: 02 E4)
        let ldi = decode_avr(&[0x02, 0xE4], 0x102).unwrap();
        assert_eq!(ldi.mnemonic, "ldi");
        assert_eq!(ldi.operands, "r16, 0x42");

        // rjmp +2 words (+4 bytes from 0x104+2 = 0x10a) -> 0xC002
        let rjmp = decode_avr(&[0x02, 0xC0], 0x104).unwrap();
        assert_eq!(rjmp.mnemonic, "rjmp");
        assert_eq!(rjmp.flow, Flow::Jump);
        assert_eq!(rjmp.target, Some(0x10A));

        // 32-bit call 0x000200 (word 0x100) -> 0x940E 0x0100
        let call = decode_avr(&[0x0E, 0x94, 0x00, 0x01], 0x106).unwrap();
        assert_eq!(call.mnemonic, "call");
        assert_eq!(call.size, 4);
        assert_eq!(call.flow, Flow::Call);
        assert_eq!(call.target, Some(0x200));

        // ret (0x9508) & reti (0x9518)
        assert_eq!(decode_avr(&[0x08, 0x95], 0x10A).unwrap().flow, Flow::Return);
        assert_eq!(decode_avr(&[0x18, 0x95], 0x10C).unwrap().flow, Flow::Return);
    }

    #[test]
    fn decodes_mips_fp_loads_and_stores_with_fp_regs() {
        // ldc1 $f2, 0x2258($v0) BE = 0xd4422258
        let ldc1 = decode_mips(Endian::Big, &0xd442_2258_u32.to_be_bytes(), 0x41b57c).unwrap();
        assert_eq!(ldc1.mnemonic, "ldc1");
        assert_eq!(ldc1.operands, "$f2, 0x2258($v0)");

        // lwc1 $f4, -0x10($sp) BE: opc=0x31, rs=29, rt=4, imm=-0x10 (0xfff0)
        let lwc1_word = (0x31u32 << 26) | (29 << 21) | (4 << 16) | 0xfff0;
        let lwc1 = decode_mips(Endian::Big, &lwc1_word.to_be_bytes(), 0x1000).unwrap();
        assert_eq!(lwc1.mnemonic, "lwc1");
        assert_eq!(lwc1.operands, "$f4, -0x10($sp)");

        // swc1 $f6, 0x8($a0) LE: opc=0x39, rs=4, rt=6, imm=0x8
        let swc1_word = (0x39u32 << 26) | (4 << 21) | (6 << 16) | 0x8;
        let swc1 = decode_mips(Endian::Little, &swc1_word.to_le_bytes(), 0x1004).unwrap();
        assert_eq!(swc1.mnemonic, "swc1");
        assert_eq!(swc1.operands, "$f6, 0x8($a0)");

        // sdc1 $f12, 0x20($fp) LE: opc=0x3d, rs=30, rt=12, imm=0x20
        let sdc1_word = (0x3du32 << 26) | (30 << 21) | (12 << 16) | 0x20;
        let sdc1 = decode_mips(Endian::Little, &sdc1_word.to_le_bytes(), 0x1008).unwrap();
        assert_eq!(sdc1.mnemonic, "sdc1");
        assert_eq!(sdc1.operands, "$f12, 0x20($fp)");
    }

    #[test]
    fn decodes_mips16e_core_and_extend_instructions() {
        // save $ra, $s0, 32: op=01100, func=100, save=1, ra=1, s0=1, s1=0, f=4 -> 0x64e4
        let save = decode_mips16e(Endian::Little, &0x64e4_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(save.mnemonic, "save");
        assert_eq!(save.operands, "$ra, $s0, 32");
        assert_eq!(save.flow, Flow::Linear);

        // restore $ra, $s0, 32 -> 0x6464
        let restore = decode_mips16e(Endian::Little, &0x6464_u16.to_le_bytes(), 0x4020).unwrap();
        assert_eq!(restore.mnemonic, "restore");
        assert_eq!(restore.operands, "$ra, $s0, 32");
        assert_eq!(restore.flow, Flow::Return);

        // PC-relative lw $v0, 0xc($pc): op=10110 (0xb000), rx=2 ($v0), imm8=3 -> 0xb203
        let lw_pc = decode_mips16e(Endian::Little, &0xb203_u16.to_le_bytes(), 0x402160).unwrap();
        assert_eq!(lw_pc.mnemonic, "lw");
        assert_eq!(lw_pc.data_target, Some(0x40216c));

        // PC-relative addiu $a0, $pc, 0x10: op=00001 (0x0800), rx=4 ($a0), imm8=4 -> 0x0c04
        let la_pc = decode_mips16e(Endian::Little, &0x0c04_u16.to_le_bytes(), 0x401002).unwrap();
        assert_eq!(la_pc.mnemonic, "addiu");
        assert_eq!(la_pc.data_target, Some(0x401010));

        // jalx 0x401040: op=00011, x=1 (0x1c00), hw1=0x0410 -> target = (0x400004 & ~0x0fffffff) | (0x100410 << 2)
        let jalx = decode_mips16e(Endian::Little, &[0x00, 0x1c, 0x10, 0x04], 0x400000).unwrap();
        assert_eq!(jalx.mnemonic, "jalx");
        assert_eq!(jalx.size, 4);
        assert_eq!(jalx.flow, Flow::Call);
        assert_eq!(jalx.delay_slots, 1);

        // beqz $v0, +8 -> 0x2204
        let beqz = decode_mips16e(Endian::Little, &0x2204_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(beqz.mnemonic, "beqz");
        assert_eq!(beqz.flow, Flow::Conditional);
        assert_eq!(beqz.target, Some(0x400a));

        // cmpi $s0, 0xa -> 0x700a
        let cmpi = decode_mips16e(Endian::Little, &0x700a_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(cmpi.mnemonic, "cmpi");
        assert_eq!(cmpi.operands, "$s0, 0xa");

        // move $v0, $a0 (MOVR32: op=01100, func=111, ry=2($v0), r32=4($a0)) -> 0x6744
        let mov = decode_mips16e(Endian::Little, &0x6744_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(mov.mnemonic, "move");
        assert_eq!(mov.operands, "$v0, $a0");

        // jr $ra -> 0xe820 (delay_slots=1), jrc $ra -> 0xe8a0 (delay_slots=0)
        let jr_ra = decode_mips16e(Endian::Little, &0xe820_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(jr_ra.mnemonic, "jr");
        assert_eq!(jr_ra.flow, Flow::Return);
        assert_eq!(jr_ra.delay_slots, 1);
        let jrc_ra = decode_mips16e(Endian::Little, &0xe8a0_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(jrc_ra.mnemonic, "jrc");
        assert_eq!(jrc_ra.flow, Flow::Return);
        assert_eq!(jrc_ra.delay_slots, 0);

        // Reserved i8 func=6 -> 0x6600 stays unmodeled
        let resv = decode_mips16e(Endian::Little, &0x6600_u16.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(resv.mnemonic, "i8");
    }

    #[test]
    fn decodes_mips_unconditional_branches_as_jump() {
        // beq $zero, $zero, +0x10 (0x10000004)
        let b_le = decode_mips(Endian::Little, &0x1000_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(b_le.mnemonic, "beq");
        assert_eq!(b_le.flow, Flow::Jump);
        assert_eq!(b_le.target, Some(0x4014));

        let b_be = decode_mips(Endian::Big, &0x1000_0004_u32.to_be_bytes(), 0x4000).unwrap();
        assert_eq!(b_be.mnemonic, "beq");
        assert_eq!(b_be.flow, Flow::Jump);
        assert_eq!(b_be.target, Some(0x4014));

        // bgez $zero, +0x10 (0x04010004)
        let bgez_z = decode_mips(Endian::Little, &0x0401_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(bgez_z.mnemonic, "bgez");
        assert_eq!(bgez_z.flow, Flow::Jump);

        // blez $zero, +0x10 (0x18000004)
        let blez_z = decode_mips(Endian::Little, &0x1800_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(blez_z.mnemonic, "blez");
        assert_eq!(blez_z.flow, Flow::Jump);

        // beq $v0, $zero, +0x10 (0x10400004) stays conditional
        let beq_cond = decode_mips(Endian::Little, &0x1040_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(beq_cond.mnemonic, "beq");
        assert_eq!(beq_cond.flow, Flow::Conditional);
        assert_eq!(beq_cond.target, Some(0x4014));

        // bgez $v0, +0x10 (0x04410004) stays conditional
        let bgez_cond =
            decode_mips(Endian::Little, &0x0441_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(bgez_cond.mnemonic, "bgez");
        assert_eq!(bgez_cond.flow, Flow::Conditional);

        // blez $v0, +0x10 (0x18400004) stays conditional
        let blez_cond =
            decode_mips(Endian::Little, &0x1840_0004_u32.to_le_bytes(), 0x4000).unwrap();
        assert_eq!(blez_cond.mnemonic, "blez");
        assert_eq!(blez_cond.flow, Flow::Conditional);
    }
}
