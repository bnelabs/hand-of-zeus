use serde::{Deserialize, Serialize};
use zeus_core::arch::Architecture;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum CallingConvention {
    SysVAmd64,
    Win64,
    Aapcs64,
    Aapcs32,
    RiscVLp64,
    Cdecl,
    Stdcall,
    Fastcall,
    Unknown,
}

pub fn default_convention(arch: Architecture, format: &str) -> CallingConvention {
    match (arch, format) {
        (Architecture::X86_64, "PE") => CallingConvention::Win64,
        (Architecture::X86_64, _) => CallingConvention::SysVAmd64,
        (Architecture::Arm64, _) => CallingConvention::Aapcs64,
        (Architecture::Arm | Architecture::Thumb, _) => CallingConvention::Aapcs32,
        (Architecture::RiscV32 | Architecture::RiscV64, _) => CallingConvention::RiscVLp64,
        (Architecture::X86, _) => CallingConvention::Cdecl,
        _ => CallingConvention::Unknown,
    }
}

pub fn param_registers(conv: CallingConvention) -> &'static [&'static str] {
    match conv {
        CallingConvention::SysVAmd64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        CallingConvention::Win64 => &["rcx", "rdx", "r8", "r9"],
        CallingConvention::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        CallingConvention::Aapcs32 => &["r0", "r1", "r2", "r3"],
        CallingConvention::RiscVLp64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        CallingConvention::Fastcall => &["ecx", "edx"],
        CallingConvention::Cdecl | CallingConvention::Stdcall | CallingConvention::Unknown => &[],
    }
}

pub fn return_register(conv: CallingConvention) -> &'static str {
    match conv {
        CallingConvention::SysVAmd64 | CallingConvention::Win64 => "rax",
        CallingConvention::Aapcs64 => "x0",
        CallingConvention::Aapcs32 => "r0",
        CallingConvention::RiscVLp64 => "a0",
        CallingConvention::Cdecl | CallingConvention::Stdcall | CallingConvention::Fastcall => {
            "eax"
        }
        CallingConvention::Unknown => "ret",
    }
}
