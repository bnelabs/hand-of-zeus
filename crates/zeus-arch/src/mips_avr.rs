use crate::decode::{Flow, Instruction};
use yaxpeax_arch_02::{Decoder as YaxDecoder, LengthedInstruction, U8Reader};
use zeus_core::arch::Endian;

pub fn decode_mips(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let ordered = match endian {
        Endian::Big => raw,
        Endian::Little => [raw[3], raw[2], raw[1], raw[0]],
    };
    let mut reader = U8Reader::new(&ordered);
    let decoder = yaxpeax_mips::MipsDecoder::default();
    let insn = decoder.decode(&mut reader).ok()?;
    let formatted = format!("{insn}");
    let (mut mnemonic, operands) = split_generic(&formatted);
    if mnemonic == "j" && operands.starts_with('$') {
        mnemonic = "jr".into();
    }
    let flow = match mnemonic.as_str() {
        "jr" if operands.contains("$ra") || operands.contains("ra") => Flow::Return,
        "jal" | "jalr" | "bal" => Flow::Call,
        "j" | "jr" | "b" => Flow::Jump,
        m if m.starts_with("beq")
            || m.starts_with("bne")
            || m.starts_with("blez")
            || m.starts_with("bgtz")
            || m.starts_with("bltz")
            || m.starts_with("bgez") =>
        {
            Flow::Conditional
        }
        _ => Flow::Linear,
    };
    Some(Instruction {
        address,
        size: 4,
        mnemonic,
        operands,
        flow,
        target: None,
        data_target: None,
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
    })
}

fn split_generic(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim().to_owned()),
        None => (trimmed.to_ascii_lowercase(), String::new()),
    }
}
