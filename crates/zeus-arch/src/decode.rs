use crate::{arm64, armv7, mips_avr, riscv, sleigh_registry, x86};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeus_core::arch::{Architecture, Endian};
use zeus_sleigh::{SleighEngine, SleighFlow};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Flow {
    Linear,
    Call,
    Conditional,
    Jump,
    Return,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighPayload {
    pub endian: Endian,
    pub context: u32,
    pub delay_slots: u8,
    pub bytes: Vec<u8>,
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
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub delay_slots: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleigh: Option<Box<SleighPayload>>,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

impl Instruction {
    pub fn delay_slots(&self) -> u8 {
        self.sleigh
            .as_ref()
            .map_or(self.delay_slots, |s| s.delay_slots.max(self.delay_slots))
    }
}

/// 100% pure-Rust multi-architecture instruction decoder (zero external C libraries).
pub struct Decoder {
    architecture: Architecture,
    endian: Endian,
    invalid_stride: usize,
    custom_sleigh: Option<Arc<SleighEngine>>,
    context: u32,
    thumb_it_remaining: u8,
}

impl Decoder {
    pub fn new(architecture: Architecture, endian: Endian) -> Result<Self, String> {
        let invalid_stride = match architecture {
            Architecture::Arm64
            | Architecture::Arm
            | Architecture::Mips32
            | Architecture::Mips64
            | Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::Sparc32
            | Architecture::Sparc64
            | Architecture::Hexagon
            | Architecture::CellSpu => 4,
            Architecture::Thumb
            | Architecture::RiscV32
            | Architecture::RiscV64
            | Architecture::Avr
            | Architecture::M68k
            | Architecture::SuperH
            | Architecture::TriCore
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::Hcs12
            | Architecture::C166
            | Architecture::Rx
            | Architecture::S390x => 2,
            Architecture::X86
            | Architecture::X86_64
            | Architecture::Mos6502
            | Architecture::Wdc65816
            | Architecture::Z80
            | Architecture::Sm83
            | Architecture::Xtensa
            | Architecture::Mcs51
            | Architecture::Wasm => 1,
            Architecture::Ebpf => 8,
            Architecture::Other(cpu) => {
                return Err(format!(
                    "CPU 0x{cpu:X} has no supported pure-Rust instruction decoder."
                ));
            }
        };
        if !matches!(
            architecture,
            Architecture::Arm64
                | Architecture::Arm
                | Architecture::Thumb
                | Architecture::X86
                | Architecture::X86_64
                | Architecture::RiscV32
                | Architecture::RiscV64
                | Architecture::Mips32
                | Architecture::Mips64
                | Architecture::Avr
        ) && sleigh_registry::engine_for(architecture).is_none()
        {
            return Err(format!(
                "{} declarative ISA pack is not yet registered.",
                architecture.label()
            ));
        }
        let context = if architecture == Architecture::PowerPcVle {
            1
        } else {
            0
        };
        Ok(Self {
            architecture,
            endian,
            invalid_stride,
            custom_sleigh: None,
            context,
            thumb_it_remaining: 0,
        })
    }

    pub fn with_custom_sleigh(
        architecture: Architecture,
        endian: Endian,
        engine: Arc<SleighEngine>,
    ) -> Self {
        let invalid_stride = usize::from(engine.spec.alignment.max(1));
        Self {
            architecture,
            endian,
            invalid_stride,
            custom_sleigh: Some(engine),
            context: 0,
            thumb_it_remaining: 0,
        }
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn invalid_stride(&self) -> usize {
        self.invalid_stride
    }

    pub fn context(&self) -> u32 {
        self.context
    }

    pub fn set_context(&mut self, context: u32) {
        self.context = context;
    }

    /// Decode a single instruction at `address` from the head of `bytes`.
    pub fn decode_one(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        if bytes.is_empty() {
            return None;
        }
        if self.custom_sleigh.is_none() && self.architecture == Architecture::Wasm {
            return crate::wasm::decode_one(bytes, address);
        }
        if let Some(engine) = self
            .custom_sleigh
            .as_deref()
            .or_else(|| sleigh_registry::engine_for(self.architecture))
        {
            let ctx_in = self.context;
            let decoded = engine.decode(bytes, address, Some(self.endian), ctx_in)?;
            self.context = decoded.context_out;
            let size = usize::from(decoded.size);
            let raw_bytes = bytes.get(..size)?.to_vec();
            return Some(Instruction {
                address,
                size: decoded.size,
                mnemonic: decoded.mnemonic,
                operands: decoded.operands,
                flow: match decoded.flow {
                    SleighFlow::Linear => Flow::Linear,
                    SleighFlow::Call => Flow::Call,
                    SleighFlow::Conditional => Flow::Conditional,
                    SleighFlow::Jump => Flow::Jump,
                    SleighFlow::Return => Flow::Return,
                },
                target: decoded.target,
                data_target: decoded.data_target,
                delay_slots: decoded.delay_slots,
                sleigh: Some(Box::new(SleighPayload {
                    endian: self.endian,
                    context: ctx_in,
                    delay_slots: decoded.delay_slots,
                    bytes: raw_bytes,
                })),
            });
        }
        match self.architecture {
            Architecture::X86 | Architecture::X86_64 => {
                x86::decode_one(self.architecture, bytes, address)
            }
            Architecture::Arm64 => arm64::decode_one(self.endian, bytes, address),
            Architecture::Arm | Architecture::Thumb => {
                let mut insn = armv7::decode_one(self.architecture, bytes, address)?;
                if self.architecture == Architecture::Thumb {
                    let mnem = insn.mnemonic.trim_end_matches(".w");
                    if mnem.starts_with("it")
                        && (2..=5).contains(&mnem.len())
                        && mnem.as_bytes()[2..].iter().all(|&b| b == b't' || b == b'e')
                    {
                        self.thumb_it_remaining = (mnem.len() - 1) as u8;
                    } else if self.thumb_it_remaining > 0 {
                        self.thumb_it_remaining -= 1;
                        if insn.flow == Flow::Return
                            || (insn.flow == Flow::Jump && insn.target.is_none())
                        {
                            insn.flow = Flow::Linear;
                        } else if insn.flow == Flow::Jump && insn.target.is_some() {
                            insn.flow = Flow::Conditional;
                        }
                    }
                }
                Some(insn)
            }
            Architecture::RiscV32 | Architecture::RiscV64 => {
                riscv::decode_one(self.architecture, bytes, address)
            }
            Architecture::Mips32 | Architecture::Mips64 => {
                mips_avr::decode_mips(self.endian, bytes, address)
            }
            Architecture::Avr => mips_avr::decode_avr(bytes, address),
            _ => None,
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
        self.thumb_it_remaining = 0;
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
                self.thumb_it_remaining = 0;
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
                    delay_slots: 0,
                    sleigh: None,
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
