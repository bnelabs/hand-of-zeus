mod arm;
mod riscv;
mod x86;

use super::frame::Frame;
pub use x86::width as x86_width;
use zeus_arch::decode::Instruction;
use zeus_core::arch::Architecture;

pub struct Operands<'a> {
    pub parts: Vec<&'a str>,
}

impl<'a> Operands<'a> {
    pub fn new(text: &'a str) -> Self {
        let mut pieces = Vec::new();
        let mut start = 0;
        let mut depth = 0_usize;
        for (index, ch) in text.char_indices() {
            match ch {
                '[' | '{' | '(' => depth += 1,
                ']' | '}' | ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    pieces.push(text[start..index].trim());
                    start = index + 1;
                }
                _ => {}
            }
        }
        if !text.is_empty() {
            pieces.push(text[start..].trim());
        }
        Self { parts: pieces }
    }

    pub fn get(&self, index: usize) -> &'a str {
        self.parts.get(index).copied().unwrap_or("")
    }
}

pub fn integer(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches('#');
    let (sign, digits) = if let Some(rest) = text.strip_prefix('-') {
        (-1_i128, rest)
    } else {
        (1_i128, text.trim_start_matches('+'))
    };
    let digits = digits.trim();
    let magnitude = if let Some(hex) = digits.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<u64>().ok()?
    };
    i64::try_from(i128::from(magnitude) * sign).ok()
}

pub fn add_offset(base: &str, offset: i64) -> String {
    match offset {
        0 => base.to_string(),
        offset if offset < 0 => format!("{base} - 0x{:X}", offset.unsigned_abs()),
        offset => format!("{base} + 0x{offset:X}"),
    }
}

fn atom(text: &str) -> String {
    match text {
        "xzr" | "wzr" | "zero" => "0".into(),
        _ => match integer(text) {
            Some(n @ -9..=9) => n.to_string(),
            _ => text.trim_start_matches('#').to_string(),
        },
    }
}

fn assign(dest: &str, expression: String) -> String {
    match dest {
        "zero" | "xzr" | "wzr" => format!("discard({expression});"),
        _ => format!("{dest} = {expression};"),
    }
}

pub fn lower(
    arch: Architecture,
    row: &Instruction,
    previous: Option<&Instruction>,
    frame: Frame,
) -> Option<String> {
    let args = Operands::new(&row.operands);
    match arch {
        Architecture::Arm64 | Architecture::Arm | Architecture::Thumb => {
            arm::lower(arch, row, &args, previous, frame)
        }
        Architecture::X86 | Architecture::X86_64 => x86::lower(arch, row, &args, previous, frame),
        Architecture::RiscV32 | Architecture::RiscV64 => riscv::lower(arch, row, &args, frame),
        Architecture::Mips32
        | Architecture::Mips64
        | Architecture::Avr
        | Architecture::Other(_) => None,
    }
}

pub fn condition(
    arch: Architecture,
    row: &Instruction,
    previous: Option<&Instruction>,
    frame: Frame,
) -> Option<String> {
    let args = Operands::new(&row.operands);
    let mnemonic = row.mnemonic.as_str();
    match arch {
        Architecture::Arm64 | Architecture::Arm | Architecture::Thumb => {
            let register = atom(args.get(0));
            match mnemonic.trim_end_matches(".w") {
                "cbz" => Some(format!("{register} == 0")),
                "cbnz" => Some(format!("{register} != 0")),
                "tbz" | "tbnz" => {
                    let bit = integer(args.get(1))?;
                    let relation = if mnemonic == "tbz" { "==" } else { "!=" };
                    Some(format!("bit({register}, {bit}) {relation} 0"))
                }
                _ => {
                    let flag = mnemonic
                        .trim_end_matches(".w")
                        .strip_prefix('b')?
                        .trim_start_matches('.');
                    arm::flag_condition(flag, previous)
                }
            }
        }
        Architecture::X86 | Architecture::X86_64 => match mnemonic {
            "jcxz" => Some("cx == 0".into()),
            "jecxz" => Some("ecx == 0".into()),
            "jrcxz" => Some("rcx == 0".into()),
            _ => x86::flag_condition(arch, mnemonic.strip_prefix('j')?, previous, frame),
        },
        Architecture::RiscV32 | Architecture::RiscV64 => riscv::condition(arch, mnemonic, &args),
        Architecture::Mips32
        | Architecture::Mips64
        | Architecture::Avr
        | Architecture::Other(_) => None,
    }
}

#[derive(Clone, Copy)]
enum Test {
    Eq,
    Ne,
    SignedLt,
    SignedLe,
    SignedGt,
    SignedGe,
    UnsignedLt,
    UnsignedLe,
    UnsignedGt,
    UnsignedGe,
}

impl Test {
    fn render(self, left: &str, right: &str, width: Option<u16>) -> String {
        let (op, cast) = match self {
            Self::Eq => ("==", ""),
            Self::Ne => ("!=", ""),
            Self::SignedLt => ("<", "signed"),
            Self::SignedLe => ("<=", "signed"),
            Self::SignedGt => (">", "signed"),
            Self::SignedGe => (">=", "signed"),
            Self::UnsignedLt => ("<", "unsigned"),
            Self::UnsignedLe => ("<=", "unsigned"),
            Self::UnsignedGt => (">", "unsigned"),
            Self::UnsignedGe => (">=", "unsigned"),
        };
        if cast.is_empty() {
            format!("{left} {op} {right}")
        } else {
            let bits = width.map_or_else(String::new, |bits| bits.to_string());
            format!("{cast}{bits}({left}) {op} {cast}{bits}({right})")
        }
    }
}
