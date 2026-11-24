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
        ("push", reg) => {
            let r = parse_x86_reg(reg.trim())?;
            let code = if r.is_gpr64() {
                Code::Push_r64
            } else {
                Code::Push_r32
            };
            X86Insn::with1(code, r).map_err(|e| format!("Could not encode push: {e}"))?
        }
        ("pop", reg) => {
            let r = parse_x86_reg(reg.trim())?;
            let code = if r.is_gpr64() {
                Code::Pop_r64
            } else {
                Code::Pop_r32
            };
            X86Insn::with1(code, r).map_err(|e| format!("Could not encode pop: {e}"))?
        }
        ("add" | "sub" | "cmp" | "test" | "xor", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or_else(|| format!("Expected two operands for `{mnem}`."))?;
            let rl = parse_x86_reg(l.trim())?;
            let r_trim = r.trim();
            if let Ok(rr) = parse_x86_reg(r_trim) {
                if rl.is_gpr64() != rr.is_gpr64() {
                    return Err(format!("Register width mismatch in `{mnem} {ops}`."));
                }
                let code = match (mnem, rl.is_gpr64()) {
                    ("add", true) => Code::Add_rm64_r64,
                    ("add", false) => Code::Add_rm32_r32,
                    ("sub", true) => Code::Sub_rm64_r64,
                    ("sub", false) => Code::Sub_rm32_r32,
                    ("cmp", true) => Code::Cmp_rm64_r64,
                    ("cmp", false) => Code::Cmp_rm32_r32,
                    ("test", true) => Code::Test_rm64_r64,
                    ("test", false) => Code::Test_rm32_r32,
                    ("xor", true) => Code::Xor_rm64_r64,
                    ("xor", false) => Code::Xor_rm32_r32,
                    _ => unreachable!(),
                };
                X86Insn::with2(code, rl, rr).map_err(|e| format!("Could not encode {mnem}: {e}"))?
            } else {
                let imm = parse_i64(r_trim)?;
                let imm32 = i32::try_from(imm)
                    .map_err(|_| format!("Immediate `{r_trim}` out of signed 32-bit range."))?;
                let code = match (mnem, rl.is_gpr64()) {
                    ("add", true) => Code::Add_rm64_imm32,
                    ("add", false) => Code::Add_rm32_imm32,
                    ("sub", true) => Code::Sub_rm64_imm32,
                    ("sub", false) => Code::Sub_rm32_imm32,
                    ("cmp", true) => Code::Cmp_rm64_imm32,
                    ("cmp", false) => Code::Cmp_rm32_imm32,
                    ("test", true) => Code::Test_rm64_imm32,
                    ("test", false) => Code::Test_rm32_imm32,
                    ("xor", true) => Code::Xor_rm64_imm32,
                    ("xor", false) => Code::Xor_rm32_imm32,
                    _ => unreachable!(),
                };
                X86Insn::with2(code, rl, imm32)
                    .map_err(|e| format!("Could not encode {mnem} imm: {e}"))?
            }
        }
        (
            "je" | "jz" | "jne" | "jnz" | "jl" | "jnge" | "jg" | "jnle" | "jle" | "jng" | "jge"
            | "jnl" | "ja" | "jnbe" | "jb" | "jc" | "jnae" | "jae" | "jnc" | "jnb" | "jbe" | "jna",
            target,
        ) => {
            let dst = parse_u64(target)?;
            let code = match (mnem, bitness == 64) {
                ("je" | "jz", true) => Code::Je_rel32_64,
                ("je" | "jz", false) => Code::Je_rel32_32,
                ("jne" | "jnz", true) => Code::Jne_rel32_64,
                ("jne" | "jnz", false) => Code::Jne_rel32_32,
                ("jl" | "jnge", true) => Code::Jl_rel32_64,
                ("jl" | "jnge", false) => Code::Jl_rel32_32,
                ("jg" | "jnle", true) => Code::Jg_rel32_64,
                ("jg" | "jnle", false) => Code::Jg_rel32_32,
                ("jle" | "jng", true) => Code::Jle_rel32_64,
                ("jle" | "jng", false) => Code::Jle_rel32_32,
                ("jge" | "jnl", true) => Code::Jge_rel32_64,
                ("jge" | "jnl", false) => Code::Jge_rel32_32,
                ("ja" | "jnbe", true) => Code::Ja_rel32_64,
                ("ja" | "jnbe", false) => Code::Ja_rel32_32,
                ("jb" | "jc" | "jnae", true) => Code::Jb_rel32_64,
                ("jb" | "jc" | "jnae", false) => Code::Jb_rel32_32,
                ("jae" | "jnc" | "jnb", true) => Code::Jae_rel32_64,
                ("jae" | "jnc" | "jnb", false) => Code::Jae_rel32_32,
                ("jbe" | "jna", true) => Code::Jbe_rel32_64,
                ("jbe" | "jna", false) => Code::Jbe_rel32_32,
                _ => unreachable!(),
            };
            X86Insn::with_branch(code, dst).map_err(|e| format!("Could not encode {mnem}: {e}"))?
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
            let r_trim = r.trim();
            if let Ok((is64_src, rm)) = parse_arm64_reg_or_zr(r_trim) {
                if is64 != is64_src {
                    return Err("ARM64 mov register width mismatch.".into());
                }
                let sf = if is64 { 1u32 << 31 } else { 0 };
                // ORR xd, xzr, xm
                sf | 0x2a00_03e0 | (u32::from(rm) << 16) | u32::from(rd)
            } else {
                let imm = parse_u64(r_trim)?;
                if imm > 0xffff {
                    return Err("ARM64 mov immediate must fit in 16 bits (0..=0xFFFF).".into());
                }
                let sf = if is64 { 1u32 << 31 } else { 0 };
                sf | 0x5280_0000 | ((imm as u32) << 5) | u32::from(rd)
            }
        }
        ("add" | "sub", ops) => {
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if parts.len() != 3 {
                return Err(format!("Expected 3 operands for ARM64 `{mnem}`."));
            }
            let (is64, rd) = parse_arm64_reg_or_sp(parts[0])?;
            let (is64_n, rn) = parse_arm64_reg_or_sp(parts[1])?;
            if is64 != is64_n {
                return Err("ARM64 register width mismatch.".into());
            }
            let sf = if is64 { 1u32 << 31 } else { 0 };
            let is_sub = mnem == "sub";
            if let Ok((is64_m, rm)) = parse_arm64_reg_or_zr(parts[2]) {
                if is64 != is64_m || rd == 31 || rn == 31 {
                    return Err("ARM64 register arithmetic does not accept SP as source/dest without extend.".into());
                }
                let op = if is_sub { 0x4b00_0000 } else { 0x0b00_0000 };
                sf | op | (u32::from(rm) << 16) | (u32::from(rn) << 5) | u32::from(rd)
            } else {
                let imm = parse_u64(parts[2])?;
                if imm > 0xfff {
                    return Err("ARM64 add/sub immediate must fit in 12 bits (0..=0xFFF).".into());
                }
                let op = if is_sub { 0x5100_0000 } else { 0x1100_0000 };
                sf | op | ((imm as u32) << 10) | (u32::from(rn) << 5) | u32::from(rd)
            }
        }
        ("cmp", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or("Expected two operands for ARM64 cmp.")?;
            let (is64, rn) = parse_arm64_reg_or_sp(l.trim())?;
            let sf = if is64 { 1u32 << 31 } else { 0 };
            if let Ok((is64_m, rm)) = parse_arm64_reg_or_zr(r.trim()) {
                if is64 != is64_m || rn == 31 {
                    return Err("ARM64 cmp register width mismatch.".into());
                }
                sf | 0x6b00_0000 | (u32::from(rm) << 16) | (u32::from(rn) << 5) | 31
            } else {
                let imm = parse_u64(r.trim())?;
                if imm > 0xfff {
                    return Err("ARM64 cmp immediate must fit in 12 bits (0..=0xFFF).".into());
                }
                sf | 0x7100_0000 | ((imm as u32) << 10) | (u32::from(rn) << 5) | 31
            }
        }
        ("cbz" | "cbnz", ops) => {
            let (reg_s, tgt_s) = ops
                .split_once(',')
                .ok_or_else(|| format!("Expected register and target for `{mnem}`."))?;
            let (is64, rt) = parse_arm64_reg_or_zr(reg_s.trim())?;
            let dst = parse_u64(tgt_s)?;
            let delta = dst.wrapping_sub(address) as i64;
            if (delta & 3) != 0 || !(-0x0010_0000..0x0010_0000).contains(&delta) {
                return Err("ARM64 cbz/cbnz target out of 19-bit aligned range.".into());
            }
            let imm19 = ((delta >> 2) as u32) & 0x0007_ffff;
            let sf = if is64 { 1u32 << 31 } else { 0 };
            let op = if mnem == "cbnz" {
                0x3500_0000
            } else {
                0x3400_0000
            };
            sf | op | (imm19 << 5) | u32::from(rt)
        }
        (m, target) if m.starts_with("b.") => {
            let cond_str = &m[2..];
            let cond: u32 = match cond_str {
                "eq" => 0,
                "ne" => 1,
                "cs" | "hs" => 2,
                "cc" | "lo" => 3,
                "mi" => 4,
                "pl" => 5,
                "vs" => 6,
                "vc" => 7,
                "hi" => 8,
                "ls" => 9,
                "ge" => 10,
                "lt" => 11,
                "gt" => 12,
                "le" => 13,
                "al" => 14,
                _ => return Err(format!("Unsupported ARM64 condition `{cond_str}`.")),
            };
            let dst = parse_u64(target)?;
            let delta = dst.wrapping_sub(address) as i64;
            if (delta & 3) != 0 || !(-0x0010_0000..0x0010_0000).contains(&delta) {
                return Err("ARM64 conditional branch target out of 19-bit aligned range.".into());
            }
            let imm19 = ((delta >> 2) as u32) & 0x0007_ffff;
            0x5400_0000 | (imm19 << 5) | cond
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

fn parse_i64(text: &str) -> Result<i64, String> {
    let t = text.trim().trim_start_matches('#');
    if let Some(neg) = t.strip_prefix('-') {
        let mag = parse_u64(neg)?;
        i64::try_from(mag)
            .map(|v| -v)
            .map_err(|_| format!("Signed integer overflow `{text}`."))
    } else {
        i64::try_from(parse_u64(t)?).map_err(|_| format!("Signed integer overflow `{text}`."))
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

fn parse_arm64_reg_or_sp(text: &str) -> Result<(bool, u8), String> {
    match text.trim().to_ascii_lowercase().as_str() {
        "sp" => Ok((true, 31)),
        "wsp" => Ok((false, 31)),
        _ => parse_arm64_reg(text),
    }
}

fn parse_arm64_reg_or_zr(text: &str) -> Result<(bool, u8), String> {
    match text.trim().to_ascii_lowercase().as_str() {
        "xzr" => Ok((true, 31)),
        "wzr" => Ok((false, 31)),
        _ => parse_arm64_reg(text),
    }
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
        let mut dec = Decoder::new(Architecture::X86_64, Endian::Little).unwrap();
        for (line, expected_mnem) in [
            ("xor eax, eax", "xor"),
            ("push rbp", "push"),
            ("pop rbp", "pop"),
            ("add rax, 0x10", "add"),
            ("sub rsp, 32", "sub"),
            ("cmp rdi, rsi", "cmp"),
            ("test eax, eax", "test"),
            ("jne 0x4040", "jne"),
        ] {
            let x86_bytes = assemble_line(Architecture::X86_64, 0x4000, line).unwrap();
            let insn = dec.decode_one(&x86_bytes, 0x4000).unwrap();
            assert_eq!(insn.mnemonic, expected_mnem, "for `{line}`");
        }

        let mut dec64 = Decoder::new(Architecture::Arm64, Endian::Little).unwrap();
        for (line, expected_mnem) in [
            ("bl 0x1020", "bl"),
            ("add x0, x1, #0x10", "add"),
            ("sub sp, sp, #32", "sub"),
            ("cmp x0, x1", "cmp"),
            ("b.ne 0x1040", "b.ne"),
            ("cbz x0, 0x1080", "cbz"),
            ("cbnz w1, 0x10c0", "cbnz"),
        ] {
            let arm64_bytes = assemble_line(Architecture::Arm64, 0x1000, line).unwrap();
            let insn64 = dec64.decode_one(&arm64_bytes, 0x1000).unwrap();
            assert_eq!(insn64.mnemonic, expected_mnem, "for `{line}`");
        }

        let sled = nop_sled(Architecture::Arm64, 8).unwrap();
        assert_eq!(sled.len(), 8);
    }
}
