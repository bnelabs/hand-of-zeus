use crate::decode::{Flow, Instruction};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, MemorySizeOptions,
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

    Some(Instruction {
        address,
        size: insn.len() as u8,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        sleigh: None,
    })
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
        Some((mnemonic, rest)) => (mnemonic.to_ascii_lowercase(), rest.trim().to_owned()),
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
