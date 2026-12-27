#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum CondCode {
    Eq,
    Ne,
    Cs,
    Cc,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
    Al,
}

impl CondCode {
    pub fn from_suffix(suffix: &str) -> Option<Self> {
        let lower = suffix.trim().to_ascii_lowercase();
        Some(match lower.as_str() {
            "eq" | "z" => Self::Eq,
            "ne" | "nz" => Self::Ne,
            "cs" | "hs" | "ae" | "nb" | "nc" => Self::Cs,
            "cc" | "lo" | "b" | "c" | "nae" => Self::Cc,
            "mi" | "s" => Self::Mi,
            "pl" | "ns" => Self::Pl,
            "vs" | "o" => Self::Vs,
            "vc" | "no" => Self::Vc,
            "hi" | "a" | "nbe" => Self::Hi,
            "ls" | "be" | "na" => Self::Ls,
            "ge" | "nl" => Self::Ge,
            "lt" | "l" | "nge" => Self::Lt,
            "gt" | "g" | "nle" => Self::Gt,
            "le" | "ng" => Self::Le,
            "al" | "nv" => Self::Al,
            _ => return None,
        })
    }

    pub fn suffix(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Cs => "cs",
            Self::Cc => "cc",
            Self::Mi => "mi",
            Self::Pl => "pl",
            Self::Vs => "vs",
            Self::Vc => "vc",
            Self::Hi => "hi",
            Self::Ls => "ls",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Gt => "gt",
            Self::Le => "le",
            Self::Al => "al",
        }
    }

    pub fn invert(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Cs => Self::Cc,
            Self::Cc => Self::Cs,
            Self::Mi => Self::Pl,
            Self::Pl => Self::Mi,
            Self::Vs => Self::Vc,
            Self::Vc => Self::Vs,
            Self::Hi => Self::Ls,
            Self::Ls => Self::Hi,
            Self::Ge => Self::Lt,
            Self::Lt => Self::Ge,
            Self::Gt => Self::Le,
            Self::Le => Self::Gt,
            Self::Al => Self::Al,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ShiftExtend {
    Lsl(u8),
    Lsr(u8),
    Asr(u8),
    Ror(u8),
    Rrx,
    Uxtb(u8),
    Uxth(u8),
    Uxtw(u8),
    Uxtx(u8),
    Sxtb(u8),
    Sxth(u8),
    Sxtw(u8),
    Sxtx(u8),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PrefixFlags {
    pub rep: bool,
    pub repe: bool,
    pub repne: bool,
    pub lock: bool,
    pub writeback: bool,
    pub post_index: bool,
    pub sets_flags: bool,
    pub zeroing_mask: bool,
    pub opmask: u8,
    pub cond: Option<CondCode>,
    pub it_predicated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct RegOp {
    pub name: String,
    pub id: u16,
    pub bits: u16,
    pub subreg_offset: u16,
}

impl RegOp {
    pub fn new(name: impl Into<String>, id: u16, bits: u16) -> Self {
        Self {
            name: name.into(),
            id,
            bits,
            subreg_offset: 0,
        }
    }

    pub fn with_subreg_offset(mut self, offset: u16) -> Self {
        self.subreg_offset = offset;
        self
    }

    #[inline]
    pub fn bytes(&self) -> u16 {
        (self.bits / 8).max(1)
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        matches!(self.name.as_str(), "xzr" | "wzr" | "zero")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct MemOp {
    pub base: Option<RegOp>,
    pub index: Option<RegOp>,
    pub scale: u8,
    pub index_shift: Option<ShiftExtend>,
    pub disp: i64,
    pub seg: Option<String>,
    pub bits: u16,
    pub writeback_disp: Option<i64>,
    pub is_post_index: bool,
    pub is_pc_relative: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum OpKind {
    Reg(RegOp),
    Imm { value: i64, bits: u16, signed: bool },
    Mem(MemOp),
    BranchTarget(u64),
    RegList(Vec<RegOp>),
    Shift(ShiftExtend),
    ShiftedReg { reg: RegOp, shift: ShiftExtend },
    Special(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct StructuredInsn {
    pub opcode: String,
    pub prefixes: PrefixFlags,
    pub operands: Vec<OpKind>,
}
