use super::{Operands, Test, add_offset, assign, atom, frame_address, integer};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Architecture;
use zeus_ir::frame::Frame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FlagEffect {
    Sets,
    Preserves,
    Clobbers,
}

pub(super) fn lower(
    arch: Architecture,
    row: &Instruction,
    args: &Operands<'_>,
    previous: Option<&Instruction>,
    frame: Frame,
) -> Option<String> {
    let op = row.mnemonic.trim_end_matches(".w");
    let dest = args.get(0);
    let first = atom(args.get(1));
    let second = atom(args.get(2));
    if let Some(memory) = memory(arch, op, args, frame) {
        return Some(memory);
    }
    if matches!(arch, Architecture::Arm | Architecture::Thumb)
        && matches!(op, "adr" | "add" | "sub" | "addw" | "subw")
        && let Some(address) = row.data_target
    {
        return Some(assign(dest, format!("0x{address:X}")));
    }
    let value = match (op, args.parts.len()) {
        ("nop", 0) => return Some("nop();".into()),
        ("push" | "pop", 1) => return Some(format!("{op}({dest});")),
        ("cmp" | "cmn" | "tst" | "teq", 2..=3) => {
            let right = shifted(&first, args.get(2))?;
            return Some(format!("flags = {op}({}, {right});", atom(dest)));
        }
        ("mov" | "movz" | "movn", 2..=3) => {
            let value = shifted(&first, args.get(2))?;
            if op == "movn" {
                format!("~({value})")
            } else {
                value
            }
        }
        ("movk", 2..=3) => {
            let shift = if args.parts.len() == 3 {
                integer(args.get(2).strip_prefix("lsl ")?)?
            } else {
                0
            };
            format!("insert16({dest}, {first}, {shift})")
        }
        ("mvn", 2..=3) => format!("~({})", shifted(&first, args.get(2))?),
        ("movs", 2) => format!("move_with_flags({first})"),
        ("adr" | "adrp", 2) => first,
        (
            "add" | "sub" | "adds" | "subs" | "and" | "ands" | "orr" | "eor" | "bic" | "bics"
            | "addw" | "subw" | "mul" | "lsl" | "lsr" | "asr" | "lsls" | "lsrs" | "asrs" | "orrs"
            | "eors" | "muls",
            2..=4,
        ) => {
            let two_operand = args.parts.len() == 2;
            let left = if two_operand { atom(dest) } else { first };
            let right = if two_operand {
                atom(args.get(1))
            } else {
                shifted(&second, args.get(3))?
            };
            match op {
                "add" | "addw" => format!("{left} + {right}"),
                "sub" | "subw" => format!("{left} - {right}"),
                "mul" => format!("{left} * {right}"),
                "and" => format!("{left} & {right}"),
                "orr" => format!("{left} | {right}"),
                "eor" => format!("{left} ^ {right}"),
                "bic" => format!("{left} & ~({right})"),
                "lsr" => format!("logical_shift_right({left}, {right})"),
                "asr" => format!("arithmetic_shift_right({left}, {right})"),
                "lsl" => format!("{left} << {right}"),
                _ => format!("{}_with_flags({left}, {right})", op.trim_end_matches('s')),
            }
        }
        ("neg" | "negs", 2..=3) => {
            let value = shifted(&first, args.get(2))?;
            if op == "neg" {
                format!("-({value})")
            } else {
                format!("neg_with_flags({value})")
            }
        }
        ("sdiv" | "udiv", 3) => {
            let signed = if op == "sdiv" { "signed" } else { "unsigned" };
            format!("{signed}_divide({first}, {second})")
        }
        ("madd" | "msub" | "mla" | "mls", 4) => {
            let third = atom(args.get(3));
            let sign = if matches!(op, "madd" | "mla") {
                "+"
            } else {
                "-"
            };
            format!("{third} {sign} ({first} * {second})")
        }
        ("mlas", 4) => format!("mla_with_flags({first}, {second}, {})", atom(args.get(3))),
        ("clz", 2) => format!("count_leading_zeros({first})"),
        ("rbit", 2) => format!("reverse_bits({first})"),
        ("rev", 2) => {
            if width(dest) == Some(64) {
                format!("byte_swap64({first})")
            } else {
                format!("byte_swap32({first})")
            }
        }
        ("rev16", 2) => format!("byte_swap16_lanes({first})"),
        ("revsh", 2) => format!("sign_extend16(byte_swap16({first}))"),
        ("ubfx", 4) => format!(
            "unsigned_bitfield_extract({first}, {}, {})",
            atom(args.get(2)),
            atom(args.get(3))
        ),
        ("sbfx", 4) => format!(
            "signed_bitfield_extract({first}, {}, {})",
            atom(args.get(2)),
            atom(args.get(3))
        ),
        ("bfi", 4) => format!(
            "bitfield_insert({dest}, {first}, {}, {})",
            atom(args.get(2)),
            atom(args.get(3))
        ),
        ("bfc", 3) => format!(
            "bitfield_clear({dest}, {}, {})",
            atom(args.get(1)),
            atom(args.get(2))
        ),
        ("sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "uxtw", 2) => {
            let bits = match op.as_bytes().last()? {
                b'b' => 8,
                b'h' => 16,
                _ => 32,
            };
            let extend = if op.starts_with('s') {
                "sign_extend"
            } else {
                "zero_extend"
            };
            format!("{extend}{bits}({first})")
        }
        ("csel" | "csinc" | "csinv" | "csneg", 4) => {
            let test = flag_condition(args.get(3), previous)?;
            let alternative = match op {
                "csinc" => format!("({second} + 1)"),
                "csinv" => format!("~{second}"),
                "csneg" => format!("-{second}"),
                _ => second,
            };
            format!("{test} ? {first} : {alternative}")
        }
        ("cset" | "csetm", 2) => {
            let test = flag_condition(args.get(1), previous)?;
            let on_true = if op == "cset" { 1 } else { -1 };
            format!("{test} ? {on_true} : 0")
        }
        // These are architectural hints on ARM64. Keep their locations visible.
        ("bti", _) | ("hint", 1) if arch == Architecture::Arm64 => {
            return Some(format!("{op}({});", row.operands));
        }
        _ => return None,
    };
    Some(assign(dest, value))
}

pub(super) fn invert_condition(flag: &str) -> Option<&'static str> {
    match flag {
        "eq" => Some("ne"),
        "ne" => Some("eq"),
        "cs" | "hs" => Some("cc"),
        "cc" | "lo" => Some("cs"),
        "mi" => Some("pl"),
        "pl" => Some("mi"),
        "vs" => Some("vc"),
        "vc" => Some("vs"),
        "hi" => Some("ls"),
        "ls" => Some("hi"),
        "ge" => Some("lt"),
        "lt" => Some("ge"),
        "gt" => Some("le"),
        "le" => Some("gt"),
        _ => None,
    }
}

pub(super) fn flag_effect(row: &Instruction, in_it: bool) -> FlagEffect {
    if row.flow == Flow::Call {
        return FlagEffect::Clobbers;
    }
    if matches!(row.flow, Flow::Conditional | Flow::Jump | Flow::Return) {
        return FlagEffect::Preserves;
    }
    let op = row.mnemonic.trim_end_matches(".w");
    if matches!(op, "cmp" | "cmn" | "tst" | "teq" | "ccmp" | "ccmn") {
        return FlagEffect::Sets;
    }
    if matches!(
        op,
        "adds"
            | "subs"
            | "adcs"
            | "sbcs"
            | "rsbs"
            | "ands"
            | "orrs"
            | "eors"
            | "bics"
            | "orns"
            | "movs"
            | "mvns"
            | "lsls"
            | "lsrs"
            | "asrs"
            | "rors"
            | "rrxs"
            | "negs"
            | "muls"
            | "mlas"
    ) {
        return if in_it && row.size <= 2 {
            FlagEffect::Preserves
        } else {
            FlagEffect::Sets
        };
    }
    if matches!(
        op,
        "push"
            | "pop"
            | "nop"
            | "ldr"
            | "ldrb"
            | "ldrh"
            | "ldrsb"
            | "ldrsh"
            | "ldrsw"
            | "ldrd"
            | "ldur"
            | "ldurb"
            | "ldurh"
            | "ldursb"
            | "ldursh"
            | "ldursw"
            | "ldp"
            | "ldnp"
            | "ldpsw"
            | "ldm"
            | "ldmia"
            | "ldmdb"
            | "ldmib"
            | "ldmda"
            | "ldrex"
            | "ldrexb"
            | "ldrexh"
            | "ldrexd"
            | "str"
            | "strb"
            | "strh"
            | "strd"
            | "stur"
            | "sturb"
            | "sturh"
            | "stp"
            | "stnp"
            | "stm"
            | "stmia"
            | "stmdb"
            | "stmib"
            | "stmda"
            | "strex"
            | "strexb"
            | "strexh"
            | "strexd"
            | "mov"
            | "movw"
            | "movt"
            | "movz"
            | "movn"
            | "movk"
            | "mvn"
            | "adr"
            | "adrp"
            | "add"
            | "addw"
            | "sub"
            | "subw"
            | "adc"
            | "sbc"
            | "rsb"
            | "and"
            | "orr"
            | "orn"
            | "eor"
            | "bic"
            | "lsl"
            | "lsr"
            | "asr"
            | "ror"
            | "neg"
            | "mul"
            | "mla"
            | "mls"
            | "madd"
            | "msub"
            | "umull"
            | "smull"
            | "umlal"
            | "smlal"
            | "udiv"
            | "sdiv"
            | "clz"
            | "rbit"
            | "rev"
            | "rev16"
            | "revsh"
            | "ubfx"
            | "sbfx"
            | "bfi"
            | "bfc"
            | "sxtb"
            | "sxth"
            | "sxtw"
            | "uxtb"
            | "uxth"
            | "uxtw"
            | "csel"
            | "csinc"
            | "csinv"
            | "csneg"
            | "cset"
            | "csetm"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "bti"
            | "hint"
    ) || (op.starts_with("it")
        && (2..=5).contains(&op.len())
        && op.as_bytes()[2..].iter().all(|&b| b == b't' || b == b'e'))
    {
        FlagEffect::Preserves
    } else {
        FlagEffect::Clobbers
    }
}

pub(super) fn flag_condition(flag: &str, previous: Option<&Instruction>) -> Option<String> {
    let test = match flag {
        "eq" => Some(Test::Eq),
        "ne" => Some(Test::Ne),
        "lt" => Some(Test::SignedLt),
        "le" => Some(Test::SignedLe),
        "gt" => Some(Test::SignedGt),
        "ge" => Some(Test::SignedGe),
        "lo" | "cc" => Some(Test::UnsignedLt),
        "ls" => Some(Test::UnsignedLe),
        "hi" => Some(Test::UnsignedGt),
        "hs" | "cs" => Some(Test::UnsignedGe),
        "mi" | "pl" | "vs" | "vc" => None,
        "al" => return Some("true".into()),
        _ => return None,
    };
    if let Some(row) = previous {
        let args = Operands::new(&row.operands);
        let dest = args.get(0);
        let prev_mnem = row.mnemonic.trim_end_matches(".w");
        if matches!(flag, "mi" | "pl")
            && matches!(
                prev_mnem,
                "lsls"
                    | "lsrs"
                    | "asrs"
                    | "adds"
                    | "subs"
                    | "ands"
                    | "orrs"
                    | "eors"
                    | "bics"
                    | "movs"
                    | "negs"
                    | "muls"
            )
            && !matches!(dest, "wzr" | "xzr" | "pc" | "r15")
            && let Some(bits) = width(dest)
        {
            let rel = if flag == "mi" { "<" } else { ">=" };
            return Some(format!("signed{bits}({dest}) {rel} 0"));
        }
        if let Some(test) = test {
            match prev_mnem {
                "cmp" if (2..=3).contains(&args.parts.len()) => {
                    let right = shifted(&atom(args.get(1)), args.get(2))?;
                    return Some(test.render(&atom(dest), &right, width(dest)));
                }
                "subs" | "adds" | "ands" | "tst" if matches!(test, Test::Eq | Test::Ne) => {
                    let value = if prev_mnem == "tst" {
                        let right = shifted(&atom(args.get(1)), args.get(2))?;
                        format!("({} & {right})", atom(dest))
                    } else if matches!(dest, "wzr" | "xzr" | "pc" | "r15") {
                        return Some(format!("flags.{flag}"));
                    } else {
                        dest.to_string()
                    };
                    return Some(test.render(&value, "0", width(dest)));
                }
                _ => {}
            }
        }
    }
    Some(format!("flags.{flag}"))
}

fn shifted(value: &str, modifier: &str) -> Option<String> {
    let (kind, shift) = modifier.split_once(' ').unwrap_or((modifier, ""));
    let shift = atom(shift);
    Some(match kind {
        "" => value.to_string(),
        "lsl" => format!("({value} << {shift})"),
        "lsr" => format!("logical_shift_right({value}, {shift})"),
        "asr" => format!("arithmetic_shift_right({value}, {shift})"),
        "ror" => format!("rotate_right({value}, {shift})"),
        "sxtb" | "sxth" | "sxtw" | "sxtx" | "uxtb" | "uxth" | "uxtw" | "uxtx" => {
            let sign = if kind.starts_with('s') {
                "sign_extend"
            } else {
                "zero_extend"
            };
            let bits = match kind.as_bytes()[3] {
                b'b' => 8,
                b'h' => 16,
                b'w' => 32,
                _ => 64,
            };
            let value = format!("{sign}{bits}({value})");
            if shift.is_empty() || shift == "0" {
                value
            } else {
                format!("({value} << {shift})")
            }
        }
        _ => return None,
    })
}

fn width(register: &str) -> Option<u16> {
    match register {
        "sp" | "fp" | "lr" => None,
        "wsp" | "wzr" => Some(32),
        "xzr" => Some(64),
        _ => {
            let (prefix, number) = register.split_at_checked(1)?;
            number.parse::<u8>().ok()?;
            match prefix {
                "w" | "r" | "s" => Some(32),
                "x" | "d" => Some(64),
                "q" => Some(128),
                "h" => Some(16),
                "b" => Some(8),
                _ => None,
            }
        }
    }
}

fn memory(arch: Architecture, op: &str, args: &Operands<'_>, frame: Frame) -> Option<String> {
    let (action, pair, size, signed) = match op {
        "ldr" | "ldur" => ("load", false, None, false),
        "ldrb" | "ldurb" => ("load", false, Some(8), false),
        "ldrh" | "ldurh" => ("load", false, Some(16), false),
        "ldrsb" | "ldursb" => ("load", false, Some(8), true),
        "ldrsh" | "ldursh" => ("load", false, Some(16), true),
        "ldrsw" | "ldursw" => ("load", false, Some(32), true),
        "ldp" | "ldnp" => ("load", true, None, false),
        "ldrd" => ("load", true, Some(32), false),
        "ldpsw" => ("load", true, Some(32), true),
        "str" | "stur" => ("store", false, None, false),
        "strb" | "sturb" => ("store", false, Some(8), false),
        "strh" | "sturh" => ("store", false, Some(16), false),
        "stp" | "stnp" => ("store", true, None, false),
        "strd" => ("store", true, Some(32), false),
        _ => return None,
    };
    let data = args.get(0);
    let bits = size
        .or_else(|| width(data))
        .unwrap_or(if arch == Architecture::Arm64 { 64 } else { 32 });
    let index = 1 + usize::from(pair);
    let operand = args.get(index);
    let post = args.get(index + 1);
    let pre = operand.ends_with('!');
    let (address, update) = if let Some(inner) = operand
        .trim_end_matches('!')
        .strip_prefix('[')
        .and_then(|operand| operand.strip_suffix(']'))
    {
        let components = Operands::new(inner);
        let base = components.get(0);
        let offset = components.get(1);
        let address = if offset.is_empty() {
            frame_address(frame, arch, base, 0)
        } else if let Some(offset) = integer(offset) {
            frame_address(frame, arch, base, offset)
        } else {
            let index = shifted(&atom(offset), components.get(2))?;
            format!("({}) + {index}", frame_address(frame, arch, base, 0))
        };
        let update = if pre || !post.is_empty() {
            let offset = if pre { offset } else { post };
            let delta = integer(offset).map_or_else(
                || format!("{base} + {}", atom(offset)),
                |offset| add_offset(base, offset),
            );
            Some(format!("{base} = {delta};"))
        } else {
            None
        };
        (address, update)
    } else if action == "load" && !pair && operand.starts_with('#') {
        (atom(operand), None)
    } else {
        return None;
    };
    let instruction = if action == "load" {
        let suffix = if signed { "s" } else { "" };
        if pair {
            format!(
                "({data}, {}) = load_pair{bits}{suffix}({address});",
                args.get(1)
            )
        } else {
            assign(data, format!("load{bits}{suffix}({address})"))
        }
    } else if pair {
        format!(
            "store_pair{bits}({address}, {}, {});",
            atom(data),
            atom(args.get(1))
        )
    } else {
        format!("store{bits}({address}, {});", atom(data))
    };
    Some(match update {
        Some(update) => format!("{instruction} {update}"),
        None => instruction,
    })
}
