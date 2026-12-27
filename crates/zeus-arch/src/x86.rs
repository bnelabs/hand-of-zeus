use crate::decode::{
    COMPACT_HAS_DATA_TARGET, COMPACT_HAS_TARGET, COMPACT_INDIRECT, COMPACT_INVALID, CompactInsn,
    Flow, Instruction,
};
use crate::structured::{MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, MemorySizeOptions,
    OpKind as IcedOpKind, Register,
};
use std::cell::RefCell;
use zeus_core::arch::Architecture;

thread_local! {
    static INSTRUCTION_TEXT: RefCell<(IntelFormatter, String)> =
        RefCell::new((intel_formatter(), String::with_capacity(96)));
}

pub fn decode_one(arch: Architecture, bytes: &[u8], address: u64) -> Option<Instruction> {
    let bitness = if arch == Architecture::X86_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, bytes, address, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let insn = decoder.decode();
    if insn.is_invalid() || insn.len() == 0 {
        return None;
    }

    let (mnemonic, operands) = INSTRUCTION_TEXT.with(|text| {
        let (formatter, formatted) = &mut *text.borrow_mut();
        formatted.clear();
        formatter.format(&insn, formatted);
        if formatted.contains('[') {
            split_instruction(&normalize_x86_text(formatted))
        } else {
            split_instruction(formatted)
        }
    });

    let flow = match insn.flow_control() {
        FlowControl::Return => Flow::Return,
        FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump,
        FlowControl::ConditionalBranch => Flow::Conditional,
        _ => Flow::Linear,
    };

    let target = match insn.flow_control() {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
            let t = insn.near_branch_target();
            (t != 0 || insn.near_branch64() == 0).then_some(t)
        }
        _ => None,
    };

    let data_target = insn
        .is_ip_rel_memory_operand()
        .then(|| insn.ip_rel_memory_address());

    let structured = Some(build_structured_x86(arch, &insn));

    Some(Instruction {
        address,
        size: insn.len() as u8,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured,
    })
}

fn format_x86_instruction(
    arch: Architecture,
    insn: &iced_x86::Instruction,
    address: u64,
) -> Instruction {
    let (mnemonic, operands) = INSTRUCTION_TEXT.with(|text| {
        let (formatter, formatted) = &mut *text.borrow_mut();
        formatted.clear();
        formatter.format(insn, formatted);
        if formatted.contains('[') {
            split_instruction(&normalize_x86_text(formatted))
        } else {
            split_instruction(formatted)
        }
    });

    let fc = insn.flow_control();
    let flow = match fc {
        FlowControl::Return => Flow::Return,
        FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump,
        FlowControl::ConditionalBranch => Flow::Conditional,
        _ => Flow::Linear,
    };

    let target = match fc {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
            let t = insn.near_branch_target();
            (t != 0 || insn.near_branch64() == 0).then_some(t)
        }
        _ => None,
    };

    let data_target = insn
        .is_ip_rel_memory_operand()
        .then(|| insn.ip_rel_memory_address());

    let structured = Some(build_structured_x86(arch, insn));

    Instruction {
        address,
        size: insn.len() as u8,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured,
    }
}

/// Fast zero-allocation x86/x86_64 compact section decoder reusing a single `iced_x86::Decoder`.
pub fn decode_compact_section(
    arch: Architecture,
    bytes: &[u8],
    base_addr: u64,
    base_file_offset: u32,
    limit: usize,
    out: &mut Vec<CompactInsn>,
) -> bool {
    let bitness = if arch == Architecture::X86_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, bytes, base_addr, DecoderOptions::NONE);
    let mut insn = iced_x86::Instruction::default();
    let mut rel = 0usize;
    while rel < bytes.len() && out.len() < limit {
        let ip = base_addr + rel as u64;
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut insn);
        if insn.is_invalid() || insn.len() == 0 {
            out.push(CompactInsn {
                address: ip,
                target_or_data: 0,
                file_offset: base_file_offset.saturating_add(rel as u32),
                size: 1,
                flags: CompactInsn::encode_flow(Flow::Linear) | COMPACT_INVALID,
                packet_flags: 0,
                aux: 0,
            });
            rel += 1;
            let _ = decoder.set_position(rel);
            decoder.set_ip(base_addr + rel as u64);
            continue;
        }
        let len = insn.len();
        let fc = insn.flow_control();
        let flow = match fc {
            FlowControl::Return => Flow::Return,
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump,
            FlowControl::ConditionalBranch => Flow::Conditional,
            _ => Flow::Linear,
        };
        let mut flags = CompactInsn::encode_flow(flow);
        let mut target_or_data = 0u64;
        if matches!(
            fc,
            FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        ) {
            let t = insn.near_branch_target();
            if t != 0 || insn.near_branch64() == 0 {
                flags |= COMPACT_HAS_TARGET;
                target_or_data = t;
            }
        } else if insn.is_ip_rel_memory_operand() {
            flags |= COMPACT_HAS_DATA_TARGET;
            target_or_data = insn.ip_rel_memory_address();
        }
        if matches!(fc, FlowControl::IndirectBranch | FlowControl::IndirectCall) {
            flags |= COMPACT_INDIRECT;
        }
        out.push(CompactInsn {
            address: ip,
            target_or_data,
            file_offset: base_file_offset.saturating_add(rel as u32),
            size: len as u8,
            flags,
            packet_flags: 0,
            aux: 0,
        });
        rel += len;
    }
    rel == bytes.len()
}

/// Decode a contiguous x86/x86_64 byte slice reusing a single `iced_x86::Decoder`.
pub fn decode_slice(
    arch: Architecture,
    bytes: &[u8],
    base_addr: u64,
    limit: usize,
    out: &mut Vec<Instruction>,
) -> bool {
    let bitness = if arch == Architecture::X86_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, bytes, base_addr, DecoderOptions::NONE);
    let mut insn = iced_x86::Instruction::default();
    let mut rel = 0usize;
    while rel < bytes.len() && out.len() < limit {
        let ip = base_addr + rel as u64;
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut insn);
        if insn.is_invalid() || insn.len() == 0 {
            out.push(Instruction {
                address: ip,
                size: 1,
                mnemonic: ".byte".into(),
                operands: format!("0x{:02X}", bytes[rel]),
                flow: Flow::Linear,
                target: None,
                data_target: None,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: None,
            });
            rel += 1;
            let _ = decoder.set_position(rel);
            decoder.set_ip(base_addr + rel as u64);
            continue;
        }
        let len = insn.len();
        out.push(format_x86_instruction(arch, &insn, ip));
        rel += len;
    }
    rel == bytes.len()
}

fn reg_to_op(arch: Architecture, reg: Register) -> RegOp {
    if reg.is_vector_register() {
        let bits = (reg.size() * 8).max(16) as u16;
        let idx = reg.number() as u16;
        return RegOp::new(format!("xmm{idx}"), 1000 + idx, bits);
    }
    if reg.is_k() {
        let idx = reg.number() as u16;
        return RegOp::new(format!("k{idx}"), 1100 + idx, 64);
    }
    if reg.is_ip() {
        let name = if arch == Architecture::X86_64 {
            "rip"
        } else {
            "eip"
        };
        return RegOp::new(name, 900, (reg.size() * 8).max(32) as u16);
    }
    if reg.is_gpr() {
        let parent = if arch == Architecture::X86_64 {
            reg.full_register()
        } else {
            reg.full_register32()
        };
        let name = format!("{parent:?}").to_ascii_lowercase();
        let bits = (reg.size() * 8).max(8) as u16;
        let subreg_offset = if matches!(
            reg,
            Register::AH | Register::BH | Register::CH | Register::DH
        ) {
            8
        } else {
            0
        };
        return RegOp::new(name, parent as u16, bits).with_subreg_offset(subreg_offset);
    }
    let name = format!("{reg:?}").to_ascii_lowercase();
    let bits = (reg.size() * 8).max(1) as u16;
    RegOp::new(name, reg as u16, bits)
}

fn build_structured_x86(arch: Architecture, insn: &iced_x86::Instruction) -> StructuredInsn {
    let opcode = format!("{:?}", insn.mnemonic()).to_ascii_lowercase();
    let op_mask = insn.op_mask();
    let opmask = if op_mask != Register::None && op_mask.is_k() {
        op_mask.number() as u8
    } else {
        0
    };
    let prefixes = PrefixFlags {
        rep: insn.has_rep_prefix(),
        repe: insn.has_repe_prefix(),
        repne: insn.has_repne_prefix(),
        lock: insn.has_lock_prefix(),
        opmask,
        zeroing_mask: insn.zeroing_masking(),
        ..PrefixFlags::default()
    };

    let mem_bits = (insn.memory_size().size() * 8) as u16;
    let seg_prefix = (insn.segment_prefix() != Register::None)
        .then(|| format!("{:?}", insn.segment_prefix()).to_ascii_lowercase());
    let mut operands = Vec::with_capacity(insn.op_count() as usize);
    for idx in 0..insn.op_count() {
        let kind = match insn.op_kind(idx) {
            IcedOpKind::Register => OpKind::Reg(reg_to_op(arch, insn.op_register(idx))),
            IcedOpKind::Immediate8 => OpKind::Imm {
                value: i64::from(insn.immediate8()),
                bits: 8,
                signed: false,
            },
            IcedOpKind::Immediate8_2nd => OpKind::Imm {
                value: i64::from(insn.immediate8_2nd()),
                bits: 8,
                signed: false,
            },
            IcedOpKind::Immediate16 => OpKind::Imm {
                value: i64::from(insn.immediate16()),
                bits: 16,
                signed: false,
            },
            IcedOpKind::Immediate32 => OpKind::Imm {
                value: i64::from(insn.immediate32()),
                bits: 32,
                signed: false,
            },
            IcedOpKind::Immediate64 => OpKind::Imm {
                value: insn.immediate64() as i64,
                bits: 64,
                signed: false,
            },
            IcedOpKind::Immediate8to16 => OpKind::Imm {
                value: i64::from(insn.immediate8to16()),
                bits: 16,
                signed: true,
            },
            IcedOpKind::Immediate8to32 => OpKind::Imm {
                value: i64::from(insn.immediate8to32()),
                bits: 32,
                signed: true,
            },
            IcedOpKind::Immediate8to64 => OpKind::Imm {
                value: insn.immediate8to64(),
                bits: 64,
                signed: true,
            },
            IcedOpKind::Immediate32to64 => OpKind::Imm {
                value: insn.immediate32to64(),
                bits: 64,
                signed: true,
            },
            IcedOpKind::NearBranch16 | IcedOpKind::NearBranch32 | IcedOpKind::NearBranch64 => {
                OpKind::BranchTarget(insn.near_branch_target())
            }
            IcedOpKind::FarBranch16 | IcedOpKind::FarBranch32 => {
                OpKind::BranchTarget(u64::from(insn.far_branch32()))
            }
            IcedOpKind::Memory => OpKind::Mem(MemOp {
                base: (insn.memory_base() != Register::None)
                    .then(|| reg_to_op(arch, insn.memory_base())),
                index: (insn.memory_index() != Register::None)
                    .then(|| reg_to_op(arch, insn.memory_index())),
                scale: insn.memory_index_scale() as u8,
                index_shift: None,
                disp: insn.memory_displacement64() as i64,
                seg: seg_prefix.clone(),
                bits: mem_bits,
                writeback_disp: None,
                is_post_index: false,
                is_pc_relative: insn.is_ip_rel_memory_operand(),
            }),
            IcedOpKind::MemorySegSI | IcedOpKind::MemorySegESI | IcedOpKind::MemorySegRSI => {
                let base_reg = match insn.op_kind(idx) {
                    IcedOpKind::MemorySegSI => Register::SI,
                    IcedOpKind::MemorySegESI => Register::ESI,
                    _ => Register::RSI,
                };
                let seg = if insn.segment_prefix() != Register::None {
                    seg_prefix.clone()
                } else {
                    Some(format!("{:?}", insn.memory_segment()).to_ascii_lowercase())
                };
                OpKind::Mem(MemOp {
                    base: Some(reg_to_op(arch, base_reg)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: false,
                })
            }
            IcedOpKind::MemorySegDI
            | IcedOpKind::MemorySegEDI
            | IcedOpKind::MemorySegRDI
            | IcedOpKind::MemoryESDI
            | IcedOpKind::MemoryESEDI
            | IcedOpKind::MemoryESRDI => {
                let base_reg = match insn.op_kind(idx) {
                    IcedOpKind::MemorySegDI | IcedOpKind::MemoryESDI => Register::DI,
                    IcedOpKind::MemorySegEDI | IcedOpKind::MemoryESEDI => Register::EDI,
                    _ => Register::RDI,
                };
                let seg = match insn.op_kind(idx) {
                    IcedOpKind::MemoryESDI | IcedOpKind::MemoryESEDI | IcedOpKind::MemoryESRDI => {
                        Some("es".to_owned())
                    }
                    _ if insn.segment_prefix() != Register::None => seg_prefix.clone(),
                    _ => Some(format!("{:?}", insn.memory_segment()).to_ascii_lowercase()),
                };
                OpKind::Mem(MemOp {
                    base: Some(reg_to_op(arch, base_reg)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg,
                    bits: mem_bits,
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: false,
                })
            }
        };
        operands.push(kind);
    }

    StructuredInsn {
        opcode,
        prefixes,
        operands,
    }
}

fn intel_formatter() -> IntelFormatter {
    let mut formatter = IntelFormatter::new();
    let opts = formatter.options_mut();
    opts.set_hex_prefix("0x");
    opts.set_hex_suffix("");
    opts.set_uppercase_hex(false);
    opts.set_uppercase_mnemonics(false);
    opts.set_uppercase_registers(false);
    opts.set_uppercase_keywords(false);
    opts.set_space_after_operand_separator(true);
    opts.set_show_branch_size(false);
    opts.set_rip_relative_addresses(true);
    opts.set_small_hex_numbers_in_decimal(true);
    opts.set_memory_size_options(MemorySizeOptions::Always);
    formatter
}

fn normalize_x86_text(text: &str) -> String {
    // iced-x86 emits `[rbp-4]` without spaces around +/-; normalize to `[rbp - 4]` / `[rip + 0x...]`
    // so downstream lifters and human readers see canonical Intel spacing.
    let mut out = String::with_capacity(text.len() + 8);
    let bytes = text.as_bytes();
    let mut in_brackets = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'[' => {
                in_brackets = true;
                out.push('[');
            }
            b']' => {
                in_brackets = false;
                out.push(']');
            }
            b'+' | b'-' if in_brackets => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i + 1).copied();
                if prev != Some(b' ') && prev != Some(b'[') {
                    out.push(' ');
                }
                out.push(b as char);
                if next != Some(b' ') && prev != Some(b'[') {
                    out.push(' ');
                }
            }
            _ => out.push(b as char),
        }
    }
    // Strip trailing `h` or normalize leading zeros in hex addresses like `0000000000004017`
    out
}

fn split_instruction(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((first, rest)) => {
            let first_low = first.to_ascii_lowercase();
            let rest_trimmed = rest.trim();
            if first_low == "notrack" && !rest_trimmed.is_empty() {
                return split_instruction(rest_trimmed);
            }
            if matches!(
                first_low.as_str(),
                "rep" | "repe" | "repz" | "repne" | "repnz" | "lock" | "xacquire" | "xrelease"
            ) && !rest_trimmed.is_empty()
            {
                match rest_trimmed.split_once(char::is_whitespace) {
                    Some((second, tail)) => (
                        format!("{first_low} {}", second.to_ascii_lowercase()),
                        tail.trim().to_owned(),
                    ),
                    None => (
                        format!("{first_low} {}", rest_trimmed.to_ascii_lowercase()),
                        String::new(),
                    ),
                }
            } else {
                (first_low, rest_trimmed.to_owned())
            }
        }
        None => (trimmed.to_ascii_lowercase(), String::new()),
    }
}

/// Width in bits of a decoded Intel operand with an explicit size.
pub fn operand_width(operand: &str) -> Option<u16> {
    if operand.contains('[') {
        return match operand.split_whitespace().next()? {
            "byte" => Some(8),
            "word" => Some(16),
            "dword" => Some(32),
            "qword" => Some(64),
            "xmmword" | "oword" => Some(128),
            "ymmword" => Some(256),
            "zmmword" => Some(512),
            _ => None,
        };
    }
    match operand {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => {
            Some(8)
        }
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(16),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => Some(32),
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" => Some(64),
        _ => {
            if let Some(rest) = operand.strip_prefix('k')
                && rest.parse::<u8>().is_ok_and(|n| n < 8)
            {
                return Some(64);
            }
            for (prefix, bits) in [("xmm", 128), ("ymm", 256), ("zmm", 512)] {
                if let Some(rest) = operand.strip_prefix(prefix)
                    && rest.parse::<u8>().is_ok_and(|n| n < 32)
                {
                    return Some(bits);
                }
            }
            let register = operand.strip_prefix('r')?;
            let digits = register
                .find(|ch: char| !ch.is_ascii_digit())
                .unwrap_or(register.len());
            if !(8..=15).contains(&register[..digits].parse::<u8>().ok()?) {
                return None;
            }
            match &register[digits..] {
                "b" => Some(8),
                "w" => Some(16),
                "d" => Some(32),
                "" => Some(64),
                _ => None,
            }
        }
    }
}

/// Mask link-time-variant displacements and branch/call immediates in one x86/x86_64 instruction.
pub(crate) fn mask_relocatable_x86(
    arch: Architecture,
    bytes: &[u8],
    address: u64,
    is_external_branch: bool,
) -> (Vec<u8>, Vec<bool>) {
    let mut masked = bytes.to_vec();
    let mut wildcards = vec![false; masked.len()];
    if masked.is_empty() {
        return (masked, wildcards);
    }
    let bitness = if arch == Architecture::X86_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(bitness, &masked, address, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return (masked, wildcards);
    }
    let insn = decoder.decode();
    if insn.is_invalid() || insn.len() == 0 {
        return (masked, wildcards);
    }
    let offsets = decoder.get_constant_offsets(&insn);
    let insn_len = insn.len().min(masked.len());
    masked.truncate(insn_len);
    wildcards.truncate(insn_len);

    let mut clear_span = |off: usize, size: usize| {
        if size > 0 && off + size <= masked.len() {
            for idx in off..off + size {
                masked[idx] = 0;
                wildcards[idx] = true;
            }
        }
    };

    let baseless_abs = insn.memory_base() == Register::None
        && insn.memory_index() == Register::None
        && offsets.has_displacement()
        && offsets.displacement_size() >= 4;
    if (insn.is_ip_rel_memory_operand() || baseless_abs) && offsets.has_displacement() {
        clear_span(offsets.displacement_offset(), offsets.displacement_size());
    }
    let is_call = matches!(
        insn.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    );
    let is_branch = matches!(
        insn.flow_control(),
        FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch
            | FlowControl::IndirectBranch
    );
    if is_call || (is_branch && is_external_branch) {
        if offsets.has_immediate() {
            clear_span(offsets.immediate_offset(), offsets.immediate_size());
        }
        if offsets.has_displacement() {
            clear_span(offsets.displacement_offset(), offsets.displacement_size());
        }
    }

    (masked, wildcards)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_decoder_matches_decode_one_on_x86_64() {
        // nop; call +5; jmp +2; je +2; jmp rax; lea rax, [rip+0x10]; call [rip+0x20]; ret; invalid 0x06
        let code: &[u8] = &[
            0x90, 0xE8, 0x05, 0x00, 0x00, 0x00, 0xEB, 0x02, 0x74, 0x02, 0xFF, 0xE0, 0x48, 0x8D,
            0x05, 0x10, 0x00, 0x00, 0x00, 0xFF, 0x15, 0x20, 0x00, 0x00, 0x00, 0xC3, 0x06,
        ];
        let base = 0x401000u64;
        let mut compact = Vec::new();
        assert!(decode_compact_section(
            Architecture::X86_64,
            code,
            base,
            0x100,
            1000,
            &mut compact
        ));
        assert_eq!(compact.len(), 9);
        assert_eq!(std::mem::size_of::<CompactInsn>(), 24);
        let mut offset = 0usize;
        for c in &compact {
            assert_eq!(c.address, base + offset as u64);
            assert_eq!(c.file_offset, 0x100 + offset as u32);
            if c.is_invalid() {
                assert!(decode_one(Architecture::X86_64, &code[offset..], c.address).is_none());
            } else {
                let full = decode_one(Architecture::X86_64, &code[offset..], c.address).unwrap();
                assert_eq!(c.size, full.size);
                assert_eq!(c.flow(), full.flow);
                assert_eq!(c.target(), full.target);
                assert_eq!(c.data_target(), full.data_target);
                assert_eq!(
                    c.is_indirect(),
                    matches!(full.flow, Flow::Jump | Flow::Call)
                        && full.target.is_none()
                        && !full.operands.trim().is_empty()
                );
            }
            offset += usize::from(c.size);
        }
    }

    #[test]
    fn notrack_jmp_strips_prefix_for_indirect_switch_decoding() {
        let code: &[u8] = &[0x3E, 0xFF, 0xE0]; // notrack jmp rax
        let insn = decode_one(Architecture::X86_64, code, 0x1000).unwrap();
        assert_eq!(insn.mnemonic, "jmp");
        assert_eq!(insn.operands, "rax");
        assert_eq!(insn.flow, Flow::Jump);
        assert_eq!(insn.target, None);
    }
}
