use crate::decode::{Flow, Instruction};
use yaxpeax_arch_02::{Decoder as YaxDecoder, LengthedInstruction, U8Reader};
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
            sleigh: None,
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
                0x01 => ("bgez", Flow::Conditional),
                0x02 => ("bltzl", Flow::Conditional),
                0x03 => ("bgezl", Flow::Conditional),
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
            let m = match opc {
                0x04 => "beq",
                0x05 => "bne",
                0x14 => "beql",
                _ => "bnel",
            };
            (
                m,
                format!("{r_rs}, {r_rt}, 0x{branch_target:x}"),
                Flow::Conditional,
                Some(branch_target),
            )
        }
        0x06 | 0x07 | 0x16 | 0x17 => {
            let m = match opc {
                0x06 => "blez",
                0x07 => "bgtz",
                0x16 => "blezl",
                _ => "bgtzl",
            };
            (
                m,
                format!("{r_rs}, 0x{branch_target:x}"),
                Flow::Conditional,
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
            (
                m,
                format!("{r_rt}, {}", fmt_mem(r_rs, simm16)),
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
        sleigh: None,
    })
}

pub fn decode_avr(bytes: &[u8], address: u64) -> Option<Instruction> {
    let mut reader = U8Reader::new(bytes);
    let decoder = yaxpeax_avr::InstDecoder::default();
    let insn = decoder.decode(&mut reader).ok()?;
    let size = insn.len().to_const() as u8;
    if size == 0 || usize::from(size) > bytes.len() {
        return None;
    }
    let formatted = format!("{insn}");
    let (mut mnemonic, operands) = split_generic(&formatted);
    if mnemonic == "j" && operands.starts_with('$') {
        mnemonic = "jr".into();
    }
    let flow = match mnemonic.as_str() {
        "ret" | "reti" => Flow::Return,
        "call" | "rcall" | "icall" | "eicall" => Flow::Call,
        "jmp" | "rjmp" | "ijmp" | "eijmp" => Flow::Jump,
        m if m.starts_with("br") => Flow::Conditional,
        _ => Flow::Linear,
    };
    Some(Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target: None,
        data_target: None,
        delay_slots: 0,
        sleigh: None,
    })
}

fn split_generic(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim().to_owned()),
        None => (trimmed.to_ascii_lowercase(), String::new()),
    }
}
