use super::{Operands, Test, assign, atom, frame_address, integer};
use zeus_arch::decode::Instruction;
use zeus_core::arch::Architecture;
use zeus_ir::frame::Frame;

pub(super) fn lower(
    arch: Architecture,
    row: &Instruction,
    args: &Operands<'_>,
    frame: Frame,
) -> Option<String> {
    let mnemonic = row.mnemonic.as_str();
    let op = mnemonic.strip_prefix("c.").unwrap_or(mnemonic);
    let dest = args.get(0);
    let src = atom(args.get(1));
    let third = atom(args.get(2));
    let code = match (op, args.parts.len()) {
        ("nop", 0) => return Some("nop();".into()),
        ("mv" | "li", 2) => src,
        ("sext.w", 2) => format!("sign_extend32({src})"),
        ("not", 2) => format!("~{src}"),
        ("neg", 2) => format!("-{src}"),
        ("seqz", 2) => format!("{src} == 0"),
        ("snez", 2) => format!("{src} != 0"),
        ("add" | "sub" | "and" | "or" | "xor" | "sll" | "srl" | "sra" | "mul", 2)
            if mnemonic.starts_with("c.") =>
        {
            arithmetic(op, &atom(dest), &src)?
        }
        ("addi16sp", 2) if mnemonic.starts_with("c.") => format!("{dest} + {src}"),
        ("addi" | "andi" | "slli" | "srli" | "srai", 2) if mnemonic.starts_with("c.") => {
            arithmetic(op, &atom(dest), &src)?
        }
        (
            "addw" | "addiw" | "subw" | "sllw" | "srlw" | "sraw" | "slliw" | "srliw" | "sraiw"
            | "mulw",
            3,
        ) => {
            let value = arithmetic(op.strip_suffix('w')?, &format!("low32({src})"), &third)?;
            format!("sign_extend32({value})")
        }
        ("slt" | "slti" | "sltu" | "sltiu", 3) => {
            let test = if op.ends_with('u') {
                Test::UnsignedLt
            } else {
                Test::SignedLt
            };
            test.render(&src, &third, Some(bits(arch)))
        }
        ("lui", 2) if mnemonic == "lui" => format!("sign_extend32({src} << 12)"),
        ("auipc", 2) => format!("0x{:X} + sign_extend32({src} << 12)", row.address),
        (op, 3) => arithmetic(op, &src, &third)?,
        ("lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "lwsp" | "ldsp", 2) => {
            let address = location(arch, frame, args.get(1))?;
            let (size, signed) = match op {
                "lb" => (8, true),
                "lbu" => (8, false),
                "lh" => (16, true),
                "lhu" => (16, false),
                "lwu" => (32, false),
                "ld" | "ldsp" => (64, false),
                _ => (32, arch == Architecture::RiscV64),
            };
            format!("load{size}{}({address})", if signed { "s" } else { "" })
        }
        ("sb" | "sh" | "sw" | "sd" | "swsp" | "sdsp", 2) => {
            let address = location(arch, frame, args.get(1))?;
            let size = match op {
                "sb" => 8,
                "sh" => 16,
                "sd" | "sdsp" => 64,
                _ => 32,
            };
            return Some(format!("store{size}({address}, {});", atom(dest)));
        }
        _ => return None,
    };
    Some(assign(dest, code))
}

fn arithmetic(op: &str, left: &str, right: &str) -> Option<String> {
    let symbol = match op {
        "add" | "addi" => "+",
        "sub" => "-",
        "mul" => "*",
        "and" | "andi" => "&",
        "or" | "ori" => "|",
        "xor" | "xori" => "^",
        "sll" | "slli" => "<<",
        "srl" | "srli" => return Some(format!("logical_shift_right({left}, {right})")),
        "sra" | "srai" => return Some(format!("arithmetic_shift_right({left}, {right})")),
        _ => return None,
    };
    Some(format!("{left} {symbol} {right}"))
}

pub(super) fn condition(arch: Architecture, op: &str, args: &Operands<'_>) -> Option<String> {
    let (test, against_zero) = match op {
        "beq" => (Test::Eq, false),
        "bne" => (Test::Ne, false),
        "blt" => (Test::SignedLt, false),
        "bge" => (Test::SignedGe, false),
        "bltu" => (Test::UnsignedLt, false),
        "bgeu" => (Test::UnsignedGe, false),
        "beqz" | "c.beqz" => (Test::Eq, true),
        "bnez" | "c.bnez" => (Test::Ne, true),
        "blez" => (Test::SignedLe, true),
        "bltz" => (Test::SignedLt, true),
        "bgez" => (Test::SignedGe, true),
        "bgtz" => (Test::SignedGt, true),
        _ => return None,
    };
    let rhs = if against_zero {
        "0".into()
    } else {
        atom(args.get(1))
    };
    Some(test.render(&atom(args.get(0)), &rhs, Some(bits(arch))))
}

fn bits(arch: Architecture) -> u16 {
    if arch == Architecture::RiscV64 {
        64
    } else {
        32
    }
}

fn location(arch: Architecture, frame: Frame, operand: &str) -> Option<String> {
    let (offset, register) = operand.split_once('(')?;
    let register = register.strip_suffix(')')?;
    let offset = if offset.trim().is_empty() {
        0
    } else {
        integer(offset)?
    };
    Some(frame_address(frame, arch, register, offset))
}
