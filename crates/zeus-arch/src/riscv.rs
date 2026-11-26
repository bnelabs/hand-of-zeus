use crate::decode::{Flow, Instruction};
use raki::{BaseIOpcode, COpcode, Decode, InstFormat, Isa, OpcodeKind};
use zeus_core::arch::Architecture;

const ABI_REGS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

fn reg(index: Option<usize>) -> &'static str {
    index
        .and_then(|i| ABI_REGS.get(i).copied())
        .unwrap_or("zero")
}

pub fn decode_one(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    let isa = match arch {
        Architecture::RiscV32 => Isa::Rv32,
        Architecture::RiscV64 => Isa::Rv64,
        _ => return None,
    };
    let low = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
    let (decoded, size) = if (low & 0b11) != 0b11 {
        (low.decode(isa).ok()?, 2u8)
    } else {
        let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        (word.decode(isa).ok()?, 4u8)
    };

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

    Some(Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target,
        data_target: None,
        delay_slots: 0,
        sleigh: None,
    })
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
