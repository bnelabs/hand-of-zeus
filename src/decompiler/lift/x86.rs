use super::{Operands, Test, assign, atom};
use crate::{
    binary::Architecture,
    decode::Instruction,
    decompiler::frame::{Frame, intel_base},
};

pub(super) fn lower(
    arch: Architecture,
    row: &Instruction,
    args: &Operands<'_>,
    previous: Option<&Instruction>,
    frame: Frame,
) -> Option<String> {
    let op = row.mnemonic.as_str();
    let dest = args.get(0);
    let src = args.get(1);
    let read = |operand| value(arch, row, frame, operand);
    let expression = match (op, args.parts.len()) {
        ("nop", _) => return Some("nop();".into()),
        ("endbr32" | "endbr64", 0) => return Some(format!("{op}();")),
        ("push", 1) => return Some(format!("push({});", read(dest)?)),
        ("pop", 1) if !dest.contains('[') => "pop()".into(),
        ("leave", 0) => {
            return Some(if arch == Architecture::X86_64 {
                "rsp = rbp; rbp = pop();".into()
            } else {
                "esp = ebp; ebp = pop();".into()
            });
        }
        ("cdqe", 0) => return Some("rax = sign_extend32(eax);".into()),
        ("cwde", 0) => return Some("eax = sign_extend16(ax);".into()),
        ("cdq", 0) => return Some("edx = arithmetic_shift_right(eax, 31);".into()),
        ("cqo", 0) => return Some("rdx = arithmetic_shift_right(rax, 63);".into()),
        ("div" | "idiv", 1) => {
            let (quotient, remainder, numerator) = match width(dest)? {
                8 => ("al", "ah", "ax"),
                16 => ("ax", "dx", "dx, ax"),
                32 => ("eax", "edx", "edx, eax"),
                64 => ("rax", "rdx", "rdx, rax"),
                _ => return None,
            };
            let sign = if op == "idiv" { "signed" } else { "unsigned" };
            return Some(format!(
                "({quotient}, {remainder}) = {sign}_divide_with_remainder({numerator}, {}); flags = undefined;",
                read(dest)?
            ));
        }
        ("cmp" | "test", 2) => {
            return Some(format!("flags = {op}({}, {});", read(dest)?, read(src)?));
        }
        ("mov" | "movabs", 2) => read(src)?,
        ("movsx" | "movsxd" | "movzx", 2) => {
            let extend = if op == "movzx" {
                "zero_extend"
            } else {
                "sign_extend"
            };
            format!("{extend}{}({})", width(src)?, read(src)?)
        }
        ("lea", 2) => location(arch, row, frame, src)?,
        ("not", 1) => format!("~{}", read(dest)?),
        ("neg" | "inc" | "dec", 1) => format!("{op}_with_flags({})", read(dest)?),
        (
            "add" | "sub" | "and" | "or" | "xor" | "adc" | "sbb" | "shl" | "sal" | "shr" | "sar"
            | "rol" | "ror",
            2,
        ) => {
            if op == "xor" && dest == src && !dest.contains('[') {
                "zero_with_flags()".into()
            } else {
                format!("{op}_with_flags({}, {})", read(dest)?, read(src)?)
            }
        }
        ("imul", 2) => format!(
            "signed_multiply_with_flags({}, {})",
            read(dest)?,
            read(src)?
        ),
        ("imul", 3) => format!(
            "signed_multiply_with_flags({}, {})",
            read(src)?,
            read(args.get(2))?
        ),
        ("xchg", 2) if !dest.contains('[') && !src.contains('[') => {
            return Some(format!("swap({dest}, {src});"));
        }
        (op, 2) if op.starts_with("cmov") => {
            let test = flag_condition(arch, &op[4..], previous, frame)?;
            format!("select({test}, {}, {})", read(src)?, read(dest)?)
        }
        (op, 1) if op.starts_with("set") => {
            let test = flag_condition(arch, &op[3..], previous, frame)?;
            format!("{test} ? 1 : 0")
        }
        _ => return None,
    };
    if dest.contains('[') {
        let address = location(arch, row, frame, dest)?;
        Some(format!("store{}({address}, {expression});", width(dest)?))
    } else {
        Some(assign(dest, expression))
    }
}

pub(super) fn flag_condition(
    arch: Architecture,
    flag: &str,
    previous: Option<&Instruction>,
    frame: Frame,
) -> Option<String> {
    let (name, test) = match flag {
        "e" | "z" => ("equal", Some(Test::Eq)),
        "ne" | "nz" => ("not_equal", Some(Test::Ne)),
        "l" | "nge" => ("signed_less", Some(Test::SignedLt)),
        "le" | "ng" => ("signed_less_equal", Some(Test::SignedLe)),
        "g" | "nle" => ("signed_greater", Some(Test::SignedGt)),
        "ge" | "nl" => ("signed_greater_equal", Some(Test::SignedGe)),
        "b" | "c" | "nae" => ("carry", Some(Test::UnsignedLt)),
        "be" | "na" => ("below_equal", Some(Test::UnsignedLe)),
        "a" | "nbe" => ("above", Some(Test::UnsignedGt)),
        "ae" | "nb" | "nc" => ("no_carry", Some(Test::UnsignedGe)),
        "s" => ("negative", None),
        "ns" => ("nonnegative", None),
        "o" => ("overflow", None),
        "no" => ("no_overflow", None),
        "p" | "pe" => ("parity", None),
        "np" | "po" => ("no_parity", None),
        _ => return None,
    };
    if let (Some(test), Some(row)) = (test, previous) {
        let args = Operands::new(&row.operands);
        let left = args.get(0);
        let right = args.get(1);
        let zero_test = matches!(test, Test::Eq | Test::Ne);
        let read = |operand| value(arch, row, frame, operand);
        match row.mnemonic.as_str() {
            "cmp" => return Some(test.render(&read(left)?, &read(right)?, width(left))),
            "test" if zero_test => {
                let result = if left == right {
                    read(left)?
                } else {
                    format!("({} & {})", read(left)?, read(right)?)
                };
                return Some(test.render(&result, "0", width(left)));
            }
            "inc" | "dec" | "add" | "sub" | "and" | "or" | "xor"
                if zero_test && !left.contains('[') =>
            {
                return Some(test.render(left, "0", width(left)));
            }
            _ => {}
        }
    }
    Some(format!("flags.{name}"))
}

fn value(arch: Architecture, row: &Instruction, frame: Frame, text: &str) -> Option<String> {
    if text.contains('[') {
        let address = location(arch, row, frame, text)?;
        Some(format!("load{}({address})", width(text)?))
    } else {
        Some(atom(text))
    }
}

fn location(arch: Architecture, row: &Instruction, frame: Frame, operand: &str) -> Option<String> {
    let start = operand.find('[')?;
    let address = operand.get(start..)?;
    let inner = address.strip_prefix('[')?.strip_suffix(']')?;
    let prefix = operand.get(..start)?.trim();
    let address = if inner.starts_with("rip") {
        format!("0x{:X}", row.data_target?)
    } else if let Some((base, offset)) = intel_base(address) {
        frame.address(arch, base, offset)
    } else {
        inner.to_string()
    };
    if let Some(segment) = prefix
        .strip_suffix(':')
        .and_then(|prefix| prefix.split_whitespace().last())
    {
        Some(format!("{segment}_base + ({address})"))
    } else {
        Some(address)
    }
}

pub fn width(operand: &str) -> Option<u16> {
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
