//! Pure-Rust instruction encoder/assembler helpers for binary patching.
//!
//! Uses `iced-x86` for x86/x86-64 and direct bitfield encoding for ARM64, ARM,
//! Thumb, RISC-V, MIPS, and AVR common patch instructions (NOP, RET, BRK/INT3,
//! direct branches, immediate zeroing).

use iced_x86::{Code, Encoder, Instruction as X86Insn, MemoryOperand, Register};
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
        Architecture::Thumb => assemble_thumb(address, &mnem, rest),
        Architecture::RiscV32 | Architecture::RiscV64 => assemble_riscv(address, &mnem, rest),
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
        ("push", arg) => {
            if let Ok(r) = parse_x86_reg(arg.trim()) {
                let code = if r.is_gpr64() {
                    Code::Push_r64
                } else {
                    Code::Push_r32
                };
                X86Insn::with1(code, r).map_err(|e| format!("Could not encode push: {e}"))?
            } else {
                let imm = parse_i64(arg.trim())?;
                let imm32 = i32::try_from(imm)
                    .map_err(|_| format!("Immediate `{arg}` out of 32-bit range for push."))?;
                let code = if bitness == 64 {
                    Code::Pushq_imm32
                } else {
                    Code::Pushd_imm32
                };
                X86Insn::with1(code, imm32)
                    .map_err(|e| format!("Could not encode push imm: {e}"))?
            }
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
        ("add" | "sub" | "cmp" | "test" | "xor" | "and" | "or", ops) => {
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
                    ("and", true) => Code::And_rm64_r64,
                    ("and", false) => Code::And_rm32_r32,
                    ("or", true) => Code::Or_rm64_r64,
                    ("or", false) => Code::Or_rm32_r32,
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
                    ("and", true) => Code::And_rm64_imm32,
                    ("and", false) => Code::And_rm32_imm32,
                    ("or", true) => Code::Or_rm64_imm32,
                    ("or", false) => Code::Or_rm32_imm32,
                    _ => unreachable!(),
                };
                X86Insn::with2(code, rl, imm32)
                    .map_err(|e| format!("Could not encode {mnem} imm: {e}"))?
            }
        }
        ("shl" | "shr" | "sar", ops) => {
            let (l, r) = ops
                .split_once(',')
                .ok_or_else(|| format!("Expected register and shift count for `{mnem}`."))?;
            let rl = parse_x86_reg(l.trim())?;
            let count = parse_u64(r.trim())?;
            let shift = u32::try_from(count)
                .ok()
                .filter(|&c| c <= 63)
                .ok_or_else(|| format!("Shift count `{}` out of range.", r.trim()))?;
            let code = match (mnem, rl.is_gpr64()) {
                ("shl", true) => Code::Shl_rm64_imm8,
                ("shl", false) => Code::Shl_rm32_imm8,
                ("shr", true) => Code::Shr_rm64_imm8,
                ("shr", false) => Code::Shr_rm32_imm8,
                ("sar", true) => Code::Sar_rm64_imm8,
                ("sar", false) => Code::Sar_rm32_imm8,
                _ => unreachable!(),
            };
            X86Insn::with2(code, rl, shift).map_err(|e| format!("Could not encode {mnem}: {e}"))?
        }
        ("lea", ops) => {
            if bitness != 64 {
                return Err("RIP-relative lea requires x86-64.".into());
            }
            let (l, r) = ops
                .split_once(',')
                .ok_or("Expected destination register and [rip + disp] operand for lea.")?;
            let rl = parse_x86_reg(l.trim())?;
            if !rl.is_gpr64() {
                return Err("Expected 64-bit destination register for lea.".into());
            }
            let inner = r
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
                .ok_or("Expected memory bracket expression `[rip + disp]`.")?;
            let rest = inner
                .strip_prefix("rip")
                .map(str::trim)
                .ok_or("Supported lea form uses `[rip + disp]` or `[rip - disp]`.")?;
            let disp: i64 = if rest.is_empty() {
                0
            } else if let Some(rhs) = rest.strip_prefix('+') {
                parse_i64(rhs)?
            } else if let Some(rhs) = rest.strip_prefix('-') {
                -parse_i64(rhs)?
            } else {
                return Err("Unsupported RIP displacement expression.".into());
            };
            let target_va = address.wrapping_add(7).wrapping_add_signed(disp);
            let mem = MemoryOperand::with_base_displ(Register::RIP, target_va as i64);
            X86Insn::with2(Code::Lea_r64_m, rl, mem)
                .map_err(|e| format!("Could not encode lea: {e}"))?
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
        ("brk", "") => 0xd420_0000,
        ("brk", imm_s) => {
            let imm = parse_u64(imm_s)?;
            if imm > 0xffff {
                return Err("ARM64 brk immediate must fit in 16 bits (0..=0xFFFF).".into());
            }
            0xd420_0000 | ((imm as u32) << 5)
        }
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
        ("movz" | "movk", ops) => {
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if !(parts.len() == 2 || parts.len() == 3) {
                return Err(format!("Expected 2 or 3 operands for ARM64 `{mnem}`."));
            }
            let (is64, rd) = parse_arm64_reg(parts[0])?;
            let imm = parse_u64(parts[1])?;
            if imm > 0xffff {
                return Err("ARM64 movz/movk immediate must fit in 16 bits.".into());
            }
            let shift = if parts.len() == 3 {
                let lowered = parts[2].to_ascii_lowercase();
                let s = lowered
                    .strip_prefix("lsl")
                    .map(str::trim)
                    .ok_or("Expected `lsl #shift` third operand.")?;
                parse_u64(s)?
            } else {
                0
            };
            let hw = match (is64, shift) {
                (_, 0) => 0_u32,
                (_, 16) => 1,
                (true, 32) => 2,
                (true, 48) => 3,
                _ => return Err("ARM64 movz/movk shift must be 0, 16, 32, or 48.".into()),
            };
            let sf = if is64 { 1u32 << 31 } else { 0 };
            let opc = if mnem == "movz" {
                0x5280_0000
            } else {
                0x7280_0000
            };
            sf | opc | (hw << 21) | ((imm as u32) << 5) | u32::from(rd)
        }
        ("and" | "orr" | "eor", ops) => {
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if parts.len() != 3 {
                return Err(format!("Expected 3 operands for ARM64 `{mnem}`."));
            }
            let (is64, rd) = parse_arm64_reg_or_zr(parts[0])?;
            let (is64_n, rn) = parse_arm64_reg_or_zr(parts[1])?;
            let (is64_m, rm) = parse_arm64_reg_or_zr(parts[2])?;
            if is64 != is64_n || is64 != is64_m {
                return Err("ARM64 register width mismatch.".into());
            }
            let sf = if is64 { 1u32 << 31 } else { 0 };
            let op = match mnem {
                "and" => 0x0a00_0000,
                "orr" => 0x2a00_0000,
                "eor" => 0x4a00_0000,
                _ => unreachable!(),
            };
            sf | op | (u32::from(rm) << 16) | (u32::from(rn) << 5) | u32::from(rd)
        }
        ("lsl" | "lsr", ops) => {
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if parts.len() != 3 {
                return Err(format!("Expected 3 operands for ARM64 `{mnem}`."));
            }
            let (is64, rd) = parse_arm64_reg(parts[0])?;
            let (is64_n, rn) = parse_arm64_reg(parts[1])?;
            if is64 != is64_n {
                return Err("ARM64 register width mismatch.".into());
            }
            let max_shift = if is64 { 63 } else { 31 };
            let shift = u32::try_from(parse_u64(parts[2])?)
                .ok()
                .filter(|&s| s <= max_shift)
                .ok_or("ARM64 shift immediate out of range.")?;
            let (base, immr, imms) = if is64 {
                if mnem == "lsl" {
                    (0xd340_0000_u32, (64 - shift) & 63, 63 - shift)
                } else {
                    (0xd340_0000_u32, shift, 63)
                }
            } else if mnem == "lsl" {
                (0x5300_0000_u32, (32 - shift) & 31, 31 - shift)
            } else {
                (0x5300_0000_u32, shift, 31)
            };
            base | (immr << 16) | (imms << 10) | (u32::from(rn) << 5) | u32::from(rd)
        }
        ("ldr" | "str", ops) => {
            let (rt_s, mem_s) = ops
                .split_once(',')
                .ok_or_else(|| format!("Expected `reg, [base, #imm]` for ARM64 `{mnem}`."))?;
            let (is64, rt) = parse_arm64_reg_or_zr(rt_s.trim())?;
            let inner = mem_s
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
                .ok_or("Expected `[xN]` or `[xN, #imm]` memory operand.")?;
            let (rn_s, imm) = match inner.split_once(',') {
                Some((b, off)) => (b.trim(), parse_u64(off.trim())?),
                None => (inner, 0),
            };
            let (base_64, rn) = parse_arm64_reg_or_sp(rn_s)?;
            if !base_64 {
                return Err("ARM64 base address register must be 64-bit.".into());
            }
            let scale = if is64 { 8_u64 } else { 4_u64 };
            if !imm.is_multiple_of(scale) || imm / scale >= 4096 {
                return Err("ARM64 ldr/str offset must be aligned to register size and fit 12-bit scaled immediate.".into());
            }
            let imm12 = (imm / scale) as u32;
            let op = match (mnem, is64) {
                ("ldr", true) => 0xf940_0000_u32,
                ("ldr", false) => 0xb940_0000_u32,
                ("str", true) => 0xf900_0000_u32,
                ("str", false) => 0xb900_0000_u32,
                _ => unreachable!(),
            };
            op | (imm12 << 10) | (u32::from(rn) << 5) | u32::from(rt)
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

fn assemble_thumb(address: u64, mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let half: u16 = match (mnem, operands) {
        ("bx", "lr") => 0x4770,
        ("bkpt", "") | ("bkpt", "#0") => 0xbe00,
        ("movs", ops) => {
            let (reg_s, imm_s) = ops
                .split_once(',')
                .ok_or("Expected `r0..r7, #imm8` for Thumb movs.")?;
            let rd = parse_thumb_low_reg(reg_s.trim())?;
            let imm = parse_u64(imm_s.trim())?;
            if imm > 0xff {
                return Err("Thumb movs immediate must fit in 8 bits.".into());
            }
            0x2000 | (u16::from(rd) << 8) | (imm as u16)
        }
        ("b", target) => {
            let dst = parse_u64(target)?;
            let delta = dst.wrapping_sub(address.wrapping_add(4)) as i64;
            if (delta & 1) != 0 || !(-2048..2048).contains(&delta) {
                return Err("Thumb B target out of signed 11-bit halfword range.".into());
            }
            0xe000 | (((delta >> 1) as u16) & 0x07ff)
        }
        _ => {
            return Err(format!(
                "Unsupported Thumb assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(half.to_le_bytes().to_vec())
}

fn assemble_riscv(address: u64, mnem: &str, operands: &str) -> Result<Vec<u8>, String> {
    let word: u32 = match (mnem, operands) {
        ("ret", "") => 0x0000_8067,
        ("ebreak", "") => 0x0010_0073,
        ("addi", ops) => {
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if parts.len() != 3 {
                return Err("Expected `rd, rs1, imm12` for RISC-V addi.".into());
            }
            let rd = parse_riscv_reg(parts[0])?;
            let rs1 = parse_riscv_reg(parts[1])?;
            let imm = parse_i64(parts[2])?;
            if !(-2048..2048).contains(&imm) {
                return Err("RISC-V addi immediate out of signed 12-bit range.".into());
            }
            let imm12 = (imm as u32) & 0xfff;
            (imm12 << 20) | (u32::from(rs1) << 15) | (u32::from(rd) << 7) | 0x13
        }
        ("jal", ops) => {
            let (rd, tgt_s) = match ops.split_once(',') {
                Some((r, t)) => (parse_riscv_reg(r.trim())?, t.trim()),
                None => (1_u8, ops.trim()),
            };
            let dst = parse_u64(tgt_s)?;
            let delta = dst.wrapping_sub(address) as i64;
            if (delta & 1) != 0 || !(-0x0010_0000..0x0010_0000).contains(&delta) {
                return Err("RISC-V jal target out of signed 21-bit byte range.".into());
            }
            let imm = delta as u32;
            let bit20 = ((imm >> 20) & 1) << 31;
            let bits10_1 = ((imm >> 1) & 0x3ff) << 21;
            let bit11 = ((imm >> 11) & 1) << 20;
            let bits19_12 = ((imm >> 12) & 0xff) << 12;
            bit20 | bits10_1 | bit11 | bits19_12 | (u32::from(rd) << 7) | 0x6f
        }
        _ => {
            return Err(format!(
                "Unsupported RISC-V assembly form `{mnem} {operands}`."
            ));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

fn parse_thumb_low_reg(text: &str) -> Result<u8, String> {
    let lower = text.to_ascii_lowercase();
    let num: u8 = lower
        .strip_prefix('r')
        .and_then(|n| n.parse().ok())
        .filter(|&n: &u8| n <= 7)
        .ok_or_else(|| format!("Expected Thumb low register r0..r7, got `{text}`."))?;
    Ok(num)
}

fn parse_riscv_reg(text: &str) -> Result<u8, String> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(n) = lower.strip_prefix('x')
        && let Ok(num) = n.parse::<u8>()
        && num <= 31
    {
        return Ok(num);
    }
    match lower.as_str() {
        "zero" => Ok(0),
        "ra" => Ok(1),
        "sp" => Ok(2),
        "gp" => Ok(3),
        "tp" => Ok(4),
        "t0" => Ok(5),
        "t1" => Ok(6),
        "t2" => Ok(7),
        "s0" | "fp" => Ok(8),
        "s1" => Ok(9),
        "a0" => Ok(10),
        "a1" => Ok(11),
        "a2" => Ok(12),
        "a3" => Ok(13),
        "a4" => Ok(14),
        "a5" => Ok(15),
        "a6" => Ok(16),
        "a7" => Ok(17),
        "s2" => Ok(18),
        "s3" => Ok(19),
        "s4" => Ok(20),
        "s5" => Ok(21),
        "s6" => Ok(22),
        "s7" => Ok(23),
        "s8" => Ok(24),
        "s9" => Ok(25),
        "s10" => Ok(26),
        "s11" => Ok(27),
        "t3" => Ok(28),
        "t4" => Ok(29),
        "t5" => Ok(30),
        "t6" => Ok(31),
        _ => Err(format!("Unsupported RISC-V register `{text}`.")),
    }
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
            ("push 0x10", "push"),
            ("pop rbp", "pop"),
            ("add rax, 0x10", "add"),
            ("sub rsp, 32", "sub"),
            ("and rax, rbx", "and"),
            ("or eax, 0xff", "or"),
            ("shl rax, 3", "shl"),
            ("shr rcx, 1", "shr"),
            ("sar rdx, 2", "sar"),
            ("lea rax, [rip + 0x20]", "lea"),
            ("mov rax, 0x1122334455667788", "mov"),
            ("int3", "int3"),
            ("ud2", "ud2"),
            ("cmp rdi, rsi", "cmp"),
            ("test eax, eax", "test"),
            ("jne 0x4040", "jne"),
        ] {
            let x86_bytes = assemble_line(Architecture::X86_64, 0x4000, line).unwrap();
            let insn = dec.decode_one(&x86_bytes, 0x4000).unwrap();
            assert_eq!(insn.mnemonic, expected_mnem, "for `{line}`");
        }

        let mut dec64 = Decoder::new(Architecture::Arm64, Endian::Little).unwrap();
        for (line, expected_mnems) in [
            ("bl 0x1020", &["bl"][..]),
            ("add x0, x1, #0x10", &["add"]),
            ("sub sp, sp, #32", &["sub"]),
            ("cmp x0, x1", &["cmp"]),
            ("b.ne 0x1040", &["b.ne"]),
            ("cbz x0, 0x1080", &["cbz"]),
            ("cbnz w1, 0x10c0", &["cbnz"]),
            ("movz x0, #0x1234, lsl #16", &["movz"]),
            ("movk x0, #0x5678, lsl #32", &["movk"]),
            ("and x0, x1, x2", &["and"]),
            ("orr x3, x4, x5", &["orr"]),
            ("eor w0, w1, w2", &["eor"]),
            ("lsl x0, x1, #4", &["lsl", "ubfm"]),
            ("lsr w2, w3, #8", &["lsr", "ubfm"]),
            ("ldr x0, [sp, #16]", &["ldr"]),
            ("str w1, [x2, #8]", &["str"]),
            ("brk #0x1", &["brk"]),
        ] {
            let arm64_bytes = assemble_line(Architecture::Arm64, 0x1000, line).unwrap();
            let insn64 = dec64.decode_one(&arm64_bytes, 0x1000).unwrap();
            assert!(
                expected_mnems.contains(&insn64.mnemonic.as_str()),
                "for `{line}`, got `{}`",
                insn64.mnemonic
            );
        }

        let mut dec_thumb = Decoder::new(Architecture::Thumb, Endian::Little).unwrap();
        for (line, expected_mnem) in [
            ("nop", "nop"),
            ("bx lr", "bx"),
            ("movs r0, #42", "movs"),
            ("b 0x1020", "b"),
        ] {
            let bytes = assemble_line(Architecture::Thumb, 0x1000, line).unwrap();
            let insn = dec_thumb.decode_one(&bytes, 0x1000).unwrap();
            assert_eq!(insn.mnemonic, expected_mnem, "for `{line}`");
        }

        let mut dec_rv = Decoder::new(Architecture::RiscV64, Endian::Little).unwrap();
        for (line, expected_mnem) in [
            ("ret", "ret"),
            ("addi sp, sp, -16", "addi"),
            ("jal ra, 0x1020", "jal"),
        ] {
            let bytes = assemble_line(Architecture::RiscV64, 0x1000, line).unwrap();
            let insn = dec_rv.decode_one(&bytes, 0x1000).unwrap();
            assert_eq!(insn.mnemonic, expected_mnem, "for `{line}`");
        }

        let sled = nop_sled(Architecture::Arm64, 8).unwrap();
        assert_eq!(sled.len(), 8);
    }
}
