use serde::{Deserialize, Serialize};
use std::fmt;
use zeus_core::arch::Architecture;

use crate::arm64::{Condition, FlagOperation};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Space {
    Register,
    Ram,
    Stack,
    Constant,
    Temp,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct VarNode {
    pub space: Space,
    pub offset: u64,
    pub size: u16,
    pub name: Option<String>,
    /// SSA version subscript (0 = pre-SSA / initial entry value).
    #[serde(default)]
    pub version: u32,
}

impl VarNode {
    pub fn reg(name: impl Into<String>, size: u16) -> Self {
        let name = name.into();
        let offset = fnv1a_64(name.as_bytes());
        Self {
            space: Space::Register,
            offset,
            size,
            name: Some(name),
            version: 0,
        }
    }

    pub fn temp(id: u64, size: u16) -> Self {
        Self {
            space: Space::Temp,
            offset: id,
            size,
            name: Some(format!("t{id}")),
            version: 0,
        }
    }

    pub fn constant(value: u64, size: u16) -> Self {
        Self {
            space: Space::Constant,
            offset: value,
            size,
            name: None,
            version: 0,
        }
    }

    pub fn stack(offset: i64, size: u16) -> Self {
        let name = if offset < 0 {
            format!("local_{:x}", offset.unsigned_abs())
        } else {
            format!("arg_stack_{:x}", offset as u64)
        };
        Self {
            space: Space::Stack,
            offset: offset as u64,
            size,
            name: Some(name),
            version: 0,
        }
    }

    pub fn base_key(&self) -> (Space, u64) {
        (self.space, self.offset)
    }

    pub fn is_ssa_trackable(&self) -> bool {
        matches!(self.space, Space::Register | Space::Temp | Space::Stack)
    }

    pub fn with_version(&self, version: u32) -> Self {
        let mut copy = self.clone();
        copy.version = version;
        copy
    }
}

impl fmt::Display for VarNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.space {
            Space::Constant => {
                if self.offset <= 9 {
                    write!(f, "{}", self.offset)
                } else {
                    write!(f, "0x{:X}", self.offset)
                }
            }
            _ => {
                let base = self.name.as_deref().unwrap_or("v");
                if self.version > 0 {
                    write!(f, "{base}_{}", self.version)
                } else {
                    write!(f, "{base}")
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Op {
    Copy,
    Load,
    Store,
    Add,
    Sub,
    Mul,
    UMulH,
    SMulH,
    UDiv,
    SDiv,
    URem,
    SRem,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FCmp,
    IntToFloat,
    FloatToInt,
    And,
    Or,
    Xor,
    Not,
    Neg,
    Shl,
    LShr,
    AShr,
    ZExt,
    SExt,
    Trunc,
    Eq,
    Ne,
    ULt,
    ULe,
    SLt,
    SLe,
    Select,
    Branch,
    CBranch,
    BranchInd,
    Call,
    CallInd,
    Return,
    Phi,
    Nop,
    /// An ABI or an opaque effect leaves the output without a known value.
    Clobber,
    Unimplemented,
    /// Unmodeled instruction whose explicit read/write operand hints and memory clobber are preserved.
    Opaque,
    Arm64Flags(FlagOperation),
    Arm64Condition(Condition),
    X86Flags(crate::x86::FlagOperation),
    X86Condition(crate::x86::Condition),
    /// Divide a double-width x86 dividend. Packs quotient then remainder, or traps.
    X86Divide {
        signed: bool,
    },
    X86InvalidOpcode,
    X86Breakpoint,
    X86Direction(bool),
    X86String {
        op: X86StringOp,
        repeat: X86Repeat,
        elem_bytes: u8,
    },
    UAddCarry,
    /// Insert a fixed-width slice at a bit offset into the old output value.
    InsertBits,
    /// User-defined SLEIGH p-code op or runtime intrinsic (`note` carries `"pcodeop:<name>"`).
    CallOther,
    Vector(crate::simd::VectorOp),
    Atomic(AtomicOp),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum AtomicOp {
    Fence,
    LoadAcquire,
    StoreRelease,
    LoadExclusive,
    StoreExclusive,
    Exchange,
    FetchAdd,
    FetchSub,
    FetchAnd,
    FetchOr,
    FetchXor,
    FetchMin,
    FetchMax,
    FetchUMin,
    FetchUMax,
    CompareExchange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum X86StringOp {
    Movs,
    Stos,
    Lods,
    Scas,
    Cmps,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum X86Repeat {
    None,
    Rep,
    Repe,
    Repne,
}

impl Op {
    pub fn may_write_memory(self) -> bool {
        matches!(
            self,
            Self::Store
                | Self::Call
                | Self::CallInd
                | Self::Unimplemented
                | Self::Opaque
                | Self::Vector(
                    crate::simd::VectorOp::MaskedStore { .. }
                        | crate::simd::VectorOp::CompressStore { .. }
                )
                | Self::X86String {
                    op: X86StringOp::Movs | X86StringOp::Stos,
                    ..
                }
                | Self::Atomic(_)
        )
    }

    pub fn has_side_effects(self) -> bool {
        self.may_write_memory()
            || matches!(
                self,
                Self::Branch
                    | Self::CBranch
                    | Self::BranchInd
                    | Self::Return
                    | Self::CallOther
                    | Self::X86Divide { .. }
                    | Self::X86InvalidOpcode
                    | Self::X86Breakpoint
                    | Self::X86Direction(_)
                    | Self::X86String { .. }
            )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZirInsn {
    pub address: u64,
    pub op: Op,
    pub output: Option<VarNode>,
    pub inputs: Vec<VarNode>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZirBlock {
    pub id: usize,
    pub start_address: u64,
    pub insns: Vec<ZirInsn>,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZirFunction {
    pub name: String,
    pub architecture: Architecture,
    pub entry: usize,
    pub blocks: Vec<ZirBlock>,
    pub is_ssa: bool,
}

impl ZirFunction {
    pub fn instruction_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
