//! Pure-Rust instruction encoder/assembler helpers for binary patching.
//!
//! Uses `iced-x86` for x86/x86-64 and direct bitfield encoding for ARM64, ARM,
//! Thumb, RISC-V, MIPS, and AVR common patch instructions (NOP, RET, BRK/INT3,
//! direct branches, immediate zeroing).

use iced_x86::{Code, Encoder, Instruction as X86Insn, Register};
use zeus_core::arch::Architecture;

/// Return a single canonical NOP instruction encoding for the given architecture.
pub fn nop_bytes(arch: Architecture) -> Option<&'static [u8]> {
    match arch {
        Architecture::X86 | Architecture::X86_64 => Some(&[0x90]),
        Architecture::Arm64 => Some(&[0x1f, 0x20, 0x03, 0xd5]),
        Architecture::Arm => Some(&[0x00, 0xf0, 0x20, 0xe3]),
        Architecture::Thumb => Some(&[0x00, 0xbf]),
        Architecture::RiscV32 | Architecture::RiscV64 => Some(&[0x13, 0x00, 0x00, 0x00]),
        Architecture::Mips32 | Architecture::Mips64 => Some(&[0x00, 0x00, 0x00, 0x00]),
        Architecture::Avr => Some(&[0x00, 0x00]),
        Architecture::Other(_) => None,
    }
}

/// Fill a byte range of exact `length` with NOP sled bytes for the architecture.
pub fn nop_sled(arch: Architecture, length: usize) -> Result<Vec<u8>, String> {
    let unit = nop_bytes(arch).ok_or("Architecture does not have a built-in NOP encoding.")?;
    if !length.is_multiple_of(unit.len()) {
        return Err(format!(
            "NOP sled length {length} must be a multiple of {} bytes for {}.",
            unit.len(),
            arch.label()
        ));
    }
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        out.extend_from_slice(unit);
    }
    Ok(out)
}

/// Assemble a single common instruction line at `address` into machine-code bytes.
pub fn assemble_line(arch: Architecture, address: u64, text: &str) -> Result<Vec<u8>, String> {
    let cleaned = text.trim();
    if cleaned.is_empty() {
        return Err("Enter an instruction to assemble.".into());
    }
    let (mnem, rest) = match cleaned.split_once(char::is_whitespace) {
        Some((m, r)) => (m.to_ascii_lowercase(), r.trim()),
        None => (cleaned.to_ascii_lowercase(), ""),
    };

    if mnem == "nop" && rest.is_empty() {
        return nop_bytes(arch)
            .map(|b| b.to_vec())
            .ok_or_else(|| format!("Unsupported architecture {}", arch.label()));
    }

    match arch {
        Architecture::X86 | Architecture::X86_64 => assemble_x86(arch, address, &mnem, rest),
        Architecture::Arm64 => assemble_arm64(address, &mnem, rest),
        Architecture::Arm => assemble_arm(&mnem, rest),
        Architecture::Thumb => assemble_thumb(&mnem, rest),
        Architecture::RiscV32 | Architecture::RiscV64 => assemble_riscv(&mnem, rest),
        _ => Err(format!(
            "Assembler not yet implemented for {}.",
            arch.label()
        )),
    }
}

fn assemble_x86(
    arch: Architecture,
    address: u64,
    mnem: &str,
    operands: &str,
) -> Result<Vec<u8>, String> {
    let bitness = if arch == Architecture::X86_64 { 64 } else { 32 };
    let insn = match (mnem, operands) {
        ("ret", "") => X86Insn::with(if bitness == 64 {
            Code::Retnq
        } else {
            Code::Retnd
        }),
        ("int3", "") => X86Insn::with(Code::Int3),
        ("ud2", "") => X86Insn::with(Code::Ud2),
        ("jmp", target) => {
            let dst = parse_u64(target)?;
            X86Insn::with_branch(
                if bitness == 64 {
                    Code::Jmp_rel32_64
                } else {
                    Code::Jmp_rel32_32
                },
                dst,
            )
            .map_err(|e| format!("Could not encode jmp: {e}"))?
        }
        ("call", target) => {
            let dst = parse_u64(target)?;
            X86Insn::with_branch(
                if bitness == 64 {
                    Code::Call_rel32_64
                } else {
                    Code::Call_rel32_32
                },
                dst,
            )
            .map_err(|e| format!("Could not encode call: {e}"))?
        }
        ("xor", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or("Expected two register operands for xor.")?;
            let rl = parse_x86_reg(l.trim())?;
            let rr = parse_x86_reg(r.trim())?;
            let code = if rl.is_gpr64() {
                Code::Xor_rm64_r64
            } else {
                Code::Xor_rm32_r32
            };
            X86Insn::with2(code, rl, rr).map_err(|e| format!("Could not encode xor: {e}"))?
        }
        ("mov", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or("Expected destination and source operands for mov.")?;
            let rl = parse_x86_reg(l.trim())?;
            if let Ok(rr) = parse_x86_reg(r.trim()) {
                let code = if rl.is_gpr64() {
                    Code::Mov_rm64_r64
                } else {
                    Code::Mov_rm32_r32
                };
                X86Insn::with2(code, rl, rr).map_err(|e| format!("Could not encode mov: {e}"))?
            } else {
                let imm = parse_u64(r.trim())?;
                if rl.is_gpr64() {
                    X86Insn::with2(Code::Mov_r64_imm64, rl, imm)
                } else {
                    X86Insn::with2(Code::Mov_r32_imm32, rl, imm as u32)
                }
                .map_err(|e| format!("Could not encode mov imm: {e}"))?
            }
        }
        _ => {
            return Err(format!(
                "Unsupported x86 assembly form `{mnem} {operands}`."
            ));
        }
    };
    let mut encoder = Encoder::new(bitness);
    encoder
        .encode(&insn, address)
        .map_err(|e| format!("Encoding failed: {e}"))?;
    Ok(encoder.take_buffer())
}

fn assemble_arm64(address: u64, mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let word: u32 = match (mnem, operands) {
        ("ret", "") => 0xd65f_03c0,
        ("brk", "") | ("brk", "#0") | ("brk", "0") => 0xd420_0000,
        ("b" | "bl", target) => {
            let dst = parse_u64(target)?;
            let delta = dst.wrapping_sub(address) as i64;
            if delta % 4 != 0 || !(-0x0800_0000..0x0800_0000).contains(&delta) {
                return Err("ARM64 branch target out of 26-bit aligned range.".into());
            }
            let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
            let base = if mnem == "bl" {
                0x9400_0000
            } else {
                0x1400_0000
            };
            base | imm26
        }
        ("mov", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or("Expected two operands for ARM64 mov.")?;
            let (is64, rd) = parse_arm64_reg(l.trim())?;
            let imm = parse_u64(r.trim().trim_start_matches('#'))?;
            if imm > 0xffff {
                return Err("ARM64 mov immediate must fit in 16 bits (0..=0xFFFF).".into());
            }
            let sf = if is64 { 1u32 << 31 } else { 0 };
            sf | 0x5280_0000 | ((imm as u32) << 5) | u32::from(rd)
        }
        _ => {
            return Err(format!(
                "Unsupported ARM64 assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

fn assemble_arm(mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let word: u32 = match (mnem, operands) {
        ("bx", "lr") => 0xe12f_ff1e,
        ("bkpt", "") | ("bkpt", "#0") => 0xe120_0070,
        _ => {
            return Err(format!(
                "Unsupported ARM assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

fn assemble_thumb(mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let half: u16 = match (mnem, operands) {
        ("bx", "lr") => 0x4770,
        ("bkpt", "") | ("bkpt", "#0") => 0xbe00,
        _ => {
            return Err(format!(
                "Unsupported Thumb assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(half.to_le_bytes().to_vec())
}

fn assemble_riscv(mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let word: u32 = match (mnem, operands) {
        ("ret", "") => 0x0000_8067,
        ("ebreak", "") => 0x0010_0073,
        _ => {
            return Err(format!(
                "Unsupported RISC-V assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

fn parse_u64(text: &str) -> Result<u64, String> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex value `{text}`."))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("Invalid integer `{text}`."))
    }
}

fn parse_arm64_reg(text: &str) -> Result<(bool, u8), String> {
    let lower = text.to_ascii_lowercase();
    if let Some(n) = lower.strip_prefix('x') {
        let num: u8 = n
            .parse()
            .map_err(|_| format!("Invalid ARM64 register `{text}`."))?;
        if num <= 30 {
            return Ok((true, num));
        }
    } else if let Some(n) = lower.strip_prefix('w') {
        let num: u8 = n
            .parse()
            .map_err(|_| format!("Invalid ARM64 register `{text}`."))?;
        if num <= 30 {
            return Ok((false, num));
        }
    }
    Err(format!("Unsupported ARM64 register `{text}`."))
}

fn parse_x86_reg(text: &str) -> Result<Register, String> {
    match text.to_ascii_lowercase().as_str() {
        "eax" => Ok(Register::EAX),
        "ebx" => Ok(Register::EBX),
        "ecx" => Ok(Register::ECX),
        "edx" => Ok(Register::EDX),
        "esi" => Ok(Register::ESI),
        "edi" => Ok(Register::EDI),
        "ebp" => Ok(Register::EBP),
        "esp" => Ok(Register::ESP),
        "rax" => Ok(Register::RAX),
        "rbx" => Ok(Register::RBX),
        "rcx" => Ok(Register::RCX),
        "rdx" => Ok(Register::RDX),
        "rsi" => Ok(Register::RSI),
        "rdi" => Ok(Register::RDI),
        "rbp" => Ok(Register::RBP),
        "rsp" => Ok(Register::RSP),
        "r8" => Ok(Register::R8),
        "r9" => Ok(Register::R9),
        "r10" => Ok(Register::R10),
        "r11" => Ok(Register::R11),
        "r12" => Ok(Register::R12),
        "r13" => Ok(Register::R13),
        "r14" => Ok(Register::R14),
        "r15" => Ok(Register::R15),
        _ => Err(format!("Unsupported x86 register `{text}`.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Decoder;
    use zeus_core::arch::Endian;

    #[test]
    fn encodes_and_roundtrips_x86_64_and_arm64_patches() {
        let x86_bytes = assemble_line(Architecture::X86_64, 0x4000, "xor eax, eax").unwrap();
        let mut dec = Decoder::new(Architecture::X86_64, Endian::Little).unwrap();
        let insn = dec.decode_one(&x86_bytes, 0x4000).unwrap();
        assert_eq!(insn.mnemonic, "xor");

        let arm64_bytes = assemble_line(Architecture::Arm64, 0x1000, "bl 0x1020").unwrap();
        let mut dec64 = Decoder::new(Architecture::Arm64, Endian::Little).unwrap();
        let insn64 = dec64.decode_one(&arm64_bytes, 0x1000).unwrap();
        assert_eq!(insn64.mnemonic, "bl");
        assert_eq!(insn64.target, Some(0x1020));

        let sled = nop_sled(Architecture::Arm64, 8).unwrap();
        assert_eq!(sled.len(), 8);
    }
}
