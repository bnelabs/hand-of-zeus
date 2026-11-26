use crate::{arm64, armv7, mips_avr, riscv, x86};
use serde::{Deserialize, Serialize};
use zeus_core::arch::{Architecture, Endian};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Flow {
    Linear,
    Call,
    Conditional,
    Jump,
    Return,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub operands: String,
    pub flow: Flow,
    pub target: Option<u64>,
    pub data_target: Option<u64>,
}

/// 100% pure-Rust multi-architecture instruction decoder (zero external C libraries).
pub struct Decoder {
    architecture: Architecture,
    endian: Endian,
    invalid_stride: usize,
}

impl Decoder {
    pub fn new(architecture: Architecture, endian: Endian) -> Result<Self, String> {
        let invalid_stride = match architecture {
            Architecture::Arm64
            | Architecture::Arm
            | Architecture::Mips32
            | Architecture::Mips64 => 4,
            Architecture::Thumb
            | Architecture::RiscV32
            | Architecture::RiscV64
            | Architecture::Avr => 2,
            Architecture::X86 | Architecture::X86_64 => 1,
            Architecture::Other(cpu) => {
                return Err(format!(
                    "CPU 0x{cpu:X} has no supported pure-Rust instruction decoder."
                ));
            }
        };
        Ok(Self {
            architecture,
            endian,
            invalid_stride,
        })
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn invalid_stride(&self) -> usize {
        self.invalid_stride
    }

    /// Decode a single instruction at `address` from the head of `bytes`.
    pub fn decode_one(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        if bytes.is_empty() {
            return None;
        }
        match self.architecture {
            Architecture::X86 | Architecture::X86_64 => {
                x86::decode_one(self.architecture, bytes, address)
            }
            Architecture::Arm64 => arm64::decode_one(self.endian, bytes, address),
            Architecture::Arm | Architecture::Thumb => {
                armv7::decode_one(self.architecture, bytes, address)
            }
            Architecture::RiscV32 | Architecture::RiscV64 => {
                riscv::decode_one(self.architecture, bytes, address)
            }
            Architecture::Mips32 | Architecture::Mips64 => {
                mips_avr::decode_mips(self.endian, bytes, address)
            }
            Architecture::Avr => mips_avr::decode_avr(bytes, address),
            Architecture::Other(_) => None,
        }
    }

    /// Linearly decode a code section up to `limit` total entries in `output`.
    pub fn section(
        &mut self,
        code: &[u8],
        base: u64,
        limit: usize,
        output: &mut Vec<Instruction>,
    ) -> bool {
        let mut offset = 0;
        while offset < code.len() && output.len() < limit {
            let address = base + offset as u64;
            if let Some(insn) = self.decode_one(&code[offset..], address)
                && insn.size > 0
                && usize::from(insn.size) <= code.len() - offset
            {
                let size = usize::from(insn.size);
                output.push(insn);
                offset += size;
            } else {
                let size = self.invalid_stride.min(code.len() - offset);
                let operands = code[offset..offset + size]
                    .iter()
                    .map(|byte| format!("0x{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(Instruction {
                    address,
                    size: size as u8,
                    mnemonic: ".byte".into(),
                    operands,
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                });
                offset += size;
            }
        }
        offset == code.len()
    }
}

pub fn immediate(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches(['#', '$', '+']).trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

pub fn signed_immediate(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches(['#', '$']).trim();
    if let Some(negative) = text.strip_prefix('-') {
        i64::try_from(-i128::from(immediate(negative)?)).ok()
    } else {
        i64::try_from(immediate(text)?).ok()
    }
}

/// Split a decoded operand list without splitting a memory expression or register list.
pub fn split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(text[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if !text.trim().is_empty() {
        parts.push(text[start..].trim());
    }
    parts
}

pub(crate) fn arm_address_target(
    architecture: Architecture,
    mnemonic: &str,
    operands: &str,
    address: u64,
) -> Option<u64> {
    let mut args = operands.split(',').map(str::trim);
    args.next()?;
    let offset = match (mnemonic.trim_end_matches(".w"), args.next()?) {
        ("adr", offset) => signed_immediate(offset)?,
        ("add" | "addw", "pc") => signed_immediate(args.next()?)?,
        ("sub" | "subw", "pc") => signed_immediate(args.next()?)?.checked_neg()?,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let pc = match architecture {
        Architecture::Thumb => address.checked_add(4)? & !3,
        Architecture::Arm => address.checked_add(8)?,
        _ => return None,
    };
    pc.checked_add_signed(offset)
}
