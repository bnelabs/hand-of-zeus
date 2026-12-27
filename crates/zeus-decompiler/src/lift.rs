mod arm;
mod riscv;
mod x86;

use zeus_arch::decode::{Instruction, signed_immediate as integer, split_operands};
use zeus_core::arch::Architecture;
use zeus_ir::frame::Frame;

pub struct Operands<'a> {
    pub parts: Vec<&'a str>,
}

impl<'a> Operands<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            parts: split_operands(text),
        }
    }

    pub fn get(&self, index: usize) -> &'a str {
        self.parts.get(index).copied().unwrap_or("")
    }
}

fn frame_address(frame: Frame, arch: Architecture, register: &str, offset: i64) -> String {
    frame.relative_offset(arch, register, offset).map_or_else(
        || add_offset(register, offset),
        |relative| add_offset("entry_sp", relative),
    )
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

pub(crate) use arm::FlagEffect;

pub(crate) fn arm_flag_condition(flag: &str, previous: Option<&Instruction>) -> Option<String> {
    arm::flag_condition(flag, previous)
}

pub(crate) fn arm_flag_effect(row: &Instruction, in_it: bool) -> FlagEffect {
    arm::flag_effect(row, in_it)
}

pub(crate) fn arm_invert_condition(flag: &str) -> Option<&'static str> {
    arm::invert_condition(flag)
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
        _ => None,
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
        _ => None,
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
