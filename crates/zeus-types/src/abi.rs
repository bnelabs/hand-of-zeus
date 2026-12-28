use crate::{FunctionSignature, TypeKind, TypeLibrary};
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
    PowerPcSysV,
    SuperHAbi,
    SparcAbi,
    S390xAbi,
    XtensaAbi,
    TriCoreAbi,
    Rh850Abi,
    HexagonAbi,
    EbpfAbi,
    CellSpuAbi,
    SwiftArm64,
    SwiftX64,
    ObjcStubArm64,
    ObjcStubX64,
    Unknown,
    Hcs12Abi,
    C166Keil,
    RxAbi,
    TiC28xAbi,
    GtmMcsAbi,
    Rl78Abi,
    Thiscall,
    Vectorcall,
    MipsO32,
    MipsN64,
    GoAbiX64,
    GoAbiArm64,
    WasmAbi,
}

pub fn default_convention(arch: Architecture, format: &str) -> CallingConvention {
    match (arch, format) {
        (Architecture::X86_64, "PE") => CallingConvention::Win64,
        (Architecture::X86_64, _) => CallingConvention::SysVAmd64,
        (Architecture::Arm64, _) => CallingConvention::Aapcs64,
        (Architecture::Arm | Architecture::Thumb, _) => CallingConvention::Aapcs32,
        (Architecture::RiscV32 | Architecture::RiscV64, _) => CallingConvention::RiscVLp64,
        (Architecture::Mips32, _) => CallingConvention::MipsO32,
        (Architecture::Mips64, _) => CallingConvention::MipsN64,
        (Architecture::X86, _) => CallingConvention::Cdecl,
        (Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle, _) => {
            CallingConvention::PowerPcSysV
        }
        (Architecture::SuperH, _) => CallingConvention::SuperHAbi,
        (Architecture::Sparc32 | Architecture::Sparc64, _) => CallingConvention::SparcAbi,
        (Architecture::S390x, _) => CallingConvention::S390xAbi,
        (Architecture::Xtensa, _) => CallingConvention::XtensaAbi,
        (Architecture::TriCore, _) => CallingConvention::TriCoreAbi,
        (Architecture::Rh850, _) => CallingConvention::Rh850Abi,
        (Architecture::Hcs12, _) => CallingConvention::Hcs12Abi,
        (Architecture::C166, _) => CallingConvention::C166Keil,
        (Architecture::Rx, _) => CallingConvention::RxAbi,
        (Architecture::TiC28x, _) => CallingConvention::TiC28xAbi,
        (Architecture::GtmMcs, _) => CallingConvention::GtmMcsAbi,
        (Architecture::Rl78, _) => CallingConvention::Rl78Abi,
        (Architecture::Hexagon, _) => CallingConvention::HexagonAbi,
        (Architecture::Ebpf, _) => CallingConvention::EbpfAbi,
        (Architecture::CellSpu, _) => CallingConvention::CellSpuAbi,
        (Architecture::Wasm, _) => CallingConvention::WasmAbi,
        _ => CallingConvention::Unknown,
    }
}

pub fn param_registers(conv: CallingConvention) -> &'static [&'static str] {
    match conv {
        CallingConvention::SysVAmd64 | CallingConvention::SwiftX64 => {
            &["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
        }
        CallingConvention::ObjcStubX64 => &["rdi", "rdx", "rcx", "r8", "r9"],
        CallingConvention::Win64 | CallingConvention::Vectorcall => &["rcx", "rdx", "r8", "r9"],
        CallingConvention::GoAbiX64 => {
            &["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]
        }
        CallingConvention::Aapcs64 | CallingConvention::SwiftArm64 => {
            &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
        }
        CallingConvention::GoAbiArm64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15",
        ],
        CallingConvention::ObjcStubArm64 => &["x0", "x2", "x3", "x4", "x5", "x6", "x7"],
        CallingConvention::Aapcs32 => &["r0", "r1", "r2", "r3"],
        CallingConvention::RiscVLp64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        CallingConvention::Fastcall => &["ecx", "edx"],
        CallingConvention::Thiscall => &["ecx"],
        CallingConvention::MipsO32 => &["a0", "a1", "a2", "a3"],
        CallingConvention::MipsN64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        CallingConvention::PowerPcSysV => &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
        CallingConvention::SuperHAbi => &["r4", "r5", "r6", "r7"],
        CallingConvention::SparcAbi => &["o0", "o1", "o2", "o3", "o4", "o5"],
        CallingConvention::S390xAbi => &["r2", "r3", "r4", "r5", "r6"],
        CallingConvention::XtensaAbi => &["a2", "a3", "a4", "a5", "a6", "a7"],
        CallingConvention::TriCoreAbi => &["d4", "d5", "d6", "d7"],
        CallingConvention::Rh850Abi => &["r6", "r7", "r8", "r9"],
        CallingConvention::Hcs12Abi => &["d", "x"],
        CallingConvention::C166Keil => &["r8", "r9", "r10", "r11", "r12"],
        CallingConvention::RxAbi => &["r1", "r2", "r3", "r4"],
        CallingConvention::TiC28xAbi => &["acc", "xar4", "xar5"],
        CallingConvention::GtmMcsAbi => &["r0", "r1", "r2", "r3"],
        CallingConvention::Rl78Abi => &["ax", "bc", "de", "hl"],
        CallingConvention::HexagonAbi => &["r0", "r1", "r2", "r3", "r4", "r5"],
        CallingConvention::EbpfAbi => &["r1", "r2", "r3", "r4", "r5"],
        CallingConvention::CellSpuAbi => &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
        CallingConvention::WasmAbi => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31",
        ],
        CallingConvention::Cdecl | CallingConvention::Stdcall | CallingConvention::Unknown => &[],
    }
}

pub fn return_register(conv: CallingConvention) -> &'static str {
    match conv {
        CallingConvention::SysVAmd64
        | CallingConvention::SwiftX64
        | CallingConvention::ObjcStubX64
        | CallingConvention::Win64
        | CallingConvention::Vectorcall
        | CallingConvention::GoAbiX64 => "rax",
        CallingConvention::Aapcs64
        | CallingConvention::SwiftArm64
        | CallingConvention::ObjcStubArm64
        | CallingConvention::GoAbiArm64 => "x0",
        CallingConvention::Aapcs32
        | CallingConvention::SuperHAbi
        | CallingConvention::HexagonAbi
        | CallingConvention::EbpfAbi
        | CallingConvention::WasmAbi => "r0",
        CallingConvention::RiscVLp64 => "a0",
        CallingConvention::MipsO32 | CallingConvention::MipsN64 => "v0",
        CallingConvention::PowerPcSysV | CallingConvention::CellSpuAbi => "r3",
        CallingConvention::Rh850Abi => "r10",
        CallingConvention::Hcs12Abi => "d",
        CallingConvention::C166Keil => "r4",
        CallingConvention::RxAbi => "r1",
        CallingConvention::TiC28xAbi => "acc",
        CallingConvention::GtmMcsAbi => "r0",
        CallingConvention::Rl78Abi => "ax",
        CallingConvention::SparcAbi => "o0",
        CallingConvention::TriCoreAbi => "d2",
        CallingConvention::S390xAbi => "r2",
        CallingConvention::XtensaAbi => "a2",
        CallingConvention::Cdecl
        | CallingConvention::Stdcall
        | CallingConvention::Fastcall
        | CallingConvention::Thiscall => "eax",
        CallingConvention::Unknown => "ret",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbiRegister {
    pub name: &'static str,
    pub bytes: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiLocation {
    Register(&'static str),
    Stack(i64),
}

impl AbiLocation {
    pub fn register(self) -> Option<&'static str> {
        match self {
            Self::Register(name) => Some(name),
            Self::Stack(_) => None,
        }
    }

    pub fn stack_offset(self) -> Option<i64> {
        match self {
            Self::Stack(offset) => Some(offset),
            Self::Register(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbiArgument {
    pub location: AbiLocation,
    pub bytes: u16,
}

impl AbiArgument {
    pub fn in_register(name: &'static str, bytes: u16) -> Self {
        Self {
            location: AbiLocation::Register(name),
            bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScalarAbi {
    pub arguments: Vec<AbiArgument>,
    pub result: Option<AbiRegister>,
    pub variadic: bool,
}

pub fn floating_registers(conv: CallingConvention) -> &'static [&'static str] {
    match conv {
        CallingConvention::Aapcs64
        | CallingConvention::SwiftArm64
        | CallingConvention::ObjcStubArm64 => &["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"],
        CallingConvention::GoAbiArm64 => &[
            "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13",
            "v14", "v15",
        ],
        CallingConvention::SysVAmd64
        | CallingConvention::SwiftX64
        | CallingConvention::ObjcStubX64 => &[
            "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
        ],
        CallingConvention::GoAbiX64 => &[
            "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
            "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
        ],
        CallingConvention::Win64 => &["xmm0", "xmm1", "xmm2", "xmm3"],
        CallingConvention::Vectorcall => &["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"],
        CallingConvention::MipsO32 => &["f12", "f14"],
        CallingConvention::MipsN64 => &["f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19"],
        CallingConvention::TiC28xAbi => &["r0h", "r1h", "r2h", "r3h", "r4h", "r5h", "r6h", "r7h"],
        _ => &[],
    }
}

pub fn float_return_register(conv: CallingConvention) -> Option<&'static str> {
    match conv {
        CallingConvention::Cdecl
        | CallingConvention::Stdcall
        | CallingConvention::Fastcall
        | CallingConvention::Thiscall => Some("st0"),
        _ => floating_registers(conv).first().copied(),
    }
}

impl ScalarAbi {
    /// Classify the supported scalar arguments without guessing aggregate ABI classes.
    pub fn classify(
        signature: &FunctionSignature,
        library: &TypeLibrary,
        default: CallingConvention,
    ) -> Option<Self> {
        use CallingConvention as C;
        let convention = match (default, signature.convention) {
            (
                C::Aapcs64
                | C::SwiftArm64
                | C::ObjcStubArm64
                | C::Aapcs32
                | C::SysVAmd64
                | C::SwiftX64
                | C::ObjcStubX64
                | C::Win64
                | C::GoAbiX64
                | C::GoAbiArm64
                | C::Cdecl
                | C::Stdcall
                | C::Fastcall
                | C::Thiscall,
                C::Unknown,
            ) => default,
            (
                C::Aapcs64 | C::SwiftArm64 | C::ObjcStubArm64 | C::GoAbiArm64,
                actual @ (C::Aapcs64 | C::SwiftArm64 | C::ObjcStubArm64 | C::GoAbiArm64),
            ) => actual,
            (C::Aapcs32, C::Aapcs32) => C::Aapcs32,
            (
                C::SysVAmd64 | C::SwiftX64 | C::ObjcStubX64 | C::GoAbiX64,
                actual @ (C::SysVAmd64 | C::SwiftX64 | C::ObjcStubX64 | C::GoAbiX64),
            ) => actual,
            (C::Win64, actual @ (C::Win64 | C::Vectorcall)) => actual,
            (
                C::Cdecl | C::Stdcall | C::Fastcall | C::Thiscall,
                actual @ (C::Cdecl | C::Stdcall | C::Fastcall | C::Thiscall),
            ) => actual,
            (C::MipsN64, C::MipsN64) => C::MipsN64,
            (C::WasmAbi, C::Unknown | C::WasmAbi) => C::WasmAbi,
            _ => return None,
        };
        if signature.variadic && !matches!(convention, C::Win64 | C::Vectorcall) {
            return None;
        }
        let gp = param_registers(convention);
        let fp = floating_registers(convention);
        let ptr_bytes: u16 = match convention {
            C::Aapcs32
            | C::Cdecl
            | C::Stdcall
            | C::Fastcall
            | C::Thiscall
            | C::MipsO32
            | C::WasmAbi => 4,
            _ => 8,
        };
        let kind = |ty: &TypeKind| match library.resolve_alias(ty) {
            Some(TypeKind::Bool) => Some((false, 1)),
            Some(TypeKind::Int { bits, .. } | TypeKind::Enum { bits, .. })
                if matches!(bits, 8 | 16 | 32 | 64) =>
            {
                Some((false, bits / 8))
            }
            Some(TypeKind::Pointer(_)) => Some((false, ptr_bytes)),
            Some(TypeKind::Float {
                bits: bits @ (32 | 64),
            }) => Some((true, bits / 8)),
            // Allow unresolved opaque pointers directly (e.g. Pointer(Named("SwiftClass"))).
            None if matches!(ty, TypeKind::Pointer(_)) => Some((false, ptr_bytes)),
            _ => None,
        };
        let mut next_gp = 0;
        let mut next_fp = 0;
        let is_x86_32 = matches!(
            convention,
            C::Cdecl | C::Stdcall | C::Fastcall | C::Thiscall
        );
        // Both x64 conventions push the return address. Win64 also reserves four shadow slots.
        // 32-bit x86 conventions push a 4-byte return address.
        let mut next_stack = if convention == C::Win64 {
            40
        } else if is_x86_32 {
            4
        } else {
            8
        };
        let mut arguments = Vec::with_capacity(signature.params.len().min(gp.len() + fp.len()));
        for (position, (pname, ty)) in signature.params.iter().enumerate() {
            if convention == C::SwiftArm64 {
                match pname.as_str() {
                    "self" => {
                        arguments.push(AbiArgument::in_register("x20", 8));
                        continue;
                    }
                    "swift_error" => {
                        arguments.push(AbiArgument::in_register("x21", 8));
                        continue;
                    }
                    "async_ctx" => {
                        arguments.push(AbiArgument::in_register("x22", 8));
                        continue;
                    }
                    _ => {}
                }
            } else if convention == C::SwiftX64 {
                match pname.as_str() {
                    "self" => {
                        arguments.push(AbiArgument::in_register("r13", 8));
                        continue;
                    }
                    "swift_error" => {
                        arguments.push(AbiArgument::in_register("r12", 8));
                        continue;
                    }
                    "async_ctx" => {
                        arguments.push(AbiArgument::in_register("r14", 8));
                        continue;
                    }
                    _ => {}
                }
            }
            let (floating, bytes) = kind(ty)?;
            let (bank, next) = if floating && convention != C::WasmAbi {
                (fp, &mut next_fp)
            } else {
                (gp, &mut next_gp)
            };
            let slot = if convention == C::Win64 {
                position
            } else {
                *next
            };
            let location = if is_x86_32 {
                if !floating
                    && bytes <= 4
                    && let Some(&name) = bank.get(*next)
                {
                    *next += 1;
                    AbiLocation::Register(name)
                } else {
                    let offset = next_stack;
                    next_stack += i64::from(bytes.max(4));
                    AbiLocation::Stack(offset)
                }
            } else if let Some(&name) = bank.get(slot) {
                AbiLocation::Register(name)
            } else if matches!(convention, C::Win64 | C::SysVAmd64) {
                let offset = next_stack;
                next_stack += 8;
                AbiLocation::Stack(offset)
            } else {
                return None;
            };
            arguments.push(AbiArgument { location, bytes });
            if !is_x86_32 {
                *next += 1;
            }
        }
        let result = if *library.resolve_alias(&signature.return_type)? == TypeKind::Void {
            None
        } else {
            let (floating, bytes) = kind(&signature.return_type)?;
            let name = if floating && convention != C::WasmAbi {
                float_return_register(convention)?
            } else {
                return_register(convention)
            };
            let ret_bytes = if is_x86_32 && floating { 8 } else { bytes };
            Some(AbiRegister {
                name,
                bytes: ret_bytes,
            })
        };
        Some(Self {
            arguments,
            result,
            variadic: signature.variadic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_scalar_arguments_use_the_platform_register_positions() {
        let mut library = TypeLibrary::default();
        library
            .load_c_header(
                "typedef double Sample; Sample convert(float gain, uint32_t count, Sample bias, void *out);",
            )
            .unwrap();
        let signature = library.get_function("convert").unwrap();
        for (convention, names, output) in [
            (CallingConvention::Aapcs64, ["v0", "x0", "v1", "x1"], "v0"),
            (
                CallingConvention::SysVAmd64,
                ["xmm0", "rdi", "xmm1", "rsi"],
                "xmm0",
            ),
            (
                CallingConvention::Win64,
                ["xmm0", "rdx", "xmm2", "r9"],
                "xmm0",
            ),
        ] {
            let layout = ScalarAbi::classify(signature, &library, convention).unwrap();
            assert_eq!(
                layout.arguments,
                names
                    .into_iter()
                    .zip([4, 4, 8, 8])
                    .map(|(name, bytes)| AbiArgument::in_register(name, bytes))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                layout.result,
                Some(AbiRegister {
                    name: output,
                    bytes: 8
                })
            );
        }
        let mut stack = signature.clone();
        stack
            .params
            .push(("stack".into(), TypeKind::Float { bits: 64 }));
        assert_eq!(
            ScalarAbi::classify(&stack, &library, CallingConvention::Win64)
                .unwrap()
                .arguments[4],
            AbiArgument {
                location: AbiLocation::Stack(40),
                bytes: 8
            }
        );
        stack.variadic = true;
        assert!(ScalarAbi::classify(&stack, &library, CallingConvention::SysVAmd64).is_none());

        let swift_sig = FunctionSignature {
            convention: CallingConvention::SwiftArm64,
            return_type: Box::new(TypeKind::Int {
                bits: 64,
                signed: true,
            }),
            params: vec![
                (
                    "a0".into(),
                    TypeKind::Int {
                        bits: 64,
                        signed: true,
                    },
                ),
                (
                    "scale".into(),
                    TypeKind::Int {
                        bits: 64,
                        signed: true,
                    },
                ),
                (
                    "self".into(),
                    TypeKind::Pointer(Box::new(TypeKind::Named("Vault".into()))),
                ),
                (
                    "swift_error".into(),
                    TypeKind::Pointer(Box::new(TypeKind::Void)),
                ),
            ],
            variadic: false,
            noreturn: false,
            format_arg_index: None,
        };
        let swift_abi =
            ScalarAbi::classify(&swift_sig, &library, CallingConvention::Aapcs64).unwrap();
        assert_eq!(
            swift_abi
                .arguments
                .iter()
                .map(|a| a.location)
                .collect::<Vec<_>>(),
            vec![
                AbiLocation::Register("x0"),
                AbiLocation::Register("x1"),
                AbiLocation::Register("x20"),
                AbiLocation::Register("x21"),
            ]
        );

        assert_eq!(
            default_convention(Architecture::Mips32, "ELF"),
            CallingConvention::MipsO32
        );
        assert_eq!(
            default_convention(Architecture::Mips64, "ELF"),
            CallingConvention::MipsN64
        );
        assert_eq!(param_registers(CallingConvention::Thiscall), &["ecx"]);
        assert_eq!(return_register(CallingConvention::Thiscall), "eax");
        assert_eq!(
            param_registers(CallingConvention::Vectorcall),
            &["rcx", "rdx", "r8", "r9"]
        );
        assert_eq!(
            floating_registers(CallingConvention::Vectorcall),
            &["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"]
        );
        assert_eq!(
            param_registers(CallingConvention::MipsO32),
            &["a0", "a1", "a2", "a3"]
        );
        assert_eq!(return_register(CallingConvention::MipsO32), "v0");
        assert_eq!(
            param_registers(CallingConvention::MipsN64),
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
        );
        assert_eq!(
            param_registers(CallingConvention::GoAbiX64),
            &["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]
        );
        assert_eq!(return_register(CallingConvention::GoAbiX64), "rax");
        assert_eq!(param_registers(CallingConvention::GoAbiArm64).len(), 16);
        assert_eq!(return_register(CallingConvention::GoAbiArm64), "x0");
    }
}
