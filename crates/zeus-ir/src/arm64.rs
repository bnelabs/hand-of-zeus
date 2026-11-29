//! AArch64 condition codes and the low-level operations that define NZCV.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

use crate::ir::VarNode;

const N: u64 = 8;
const Z: u64 = 4;
const C: u64 = 2;
const V: u64 = 1;
pub const UNKNOWN_NZCV: u64 = 16;

pub(crate) fn nzcv() -> VarNode {
    VarNode::reg("nzcv", 1)
}

pub fn canonical_register(name: &str) -> String {
    match name {
        "wsp" => return "sp".into(),
        "fp" => return "x29".into(),
        "lr" => return "x30".into(),
        _ => {}
    }
    if let Some((prefix, number)) = name.split_at_checked(1)
        && let Ok(index) = number.parse::<u8>()
    {
        match prefix {
            "w" if index <= 30 => return format!("x{index}"),
            "b" | "h" | "s" | "d" | "q" | "v" | "z" if index <= 31 => return format!("v{index}"),
            _ => {}
        }
    }
    name.to_owned()
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum FlagOperation {
    Add,
    Subtract,
    And,
    AndNot,
    FloatCompare,
    Unknown,
}

impl FlagOperation {
    /// The four NZCV bits are packed as a nibble in the IR register.
    pub fn evaluate(self, a: u64, b: u64, size: u16) -> Option<u64> {
        if self == Self::FloatCompare {
            let order = match size {
                4 => f32::from_bits(a as u32).partial_cmp(&f32::from_bits(b as u32)),
                8 => f64::from_bits(a).partial_cmp(&f64::from_bits(b)),
                _ => return None,
            };
            return Some(match order {
                Some(Ordering::Less) => N,
                Some(Ordering::Equal) => Z | C,
                Some(Ordering::Greater) => C,
                None => C | V,
            });
        }
        let mask = match size {
            4 => u64::from(u32::MAX),
            8 => u64::MAX,
            _ => return None,
        };
        let sign = (mask >> 1) + 1;
        let a = a & mask;
        let b = b & mask;
        let (result, carry, overflow) = match self {
            Self::Add => {
                let result = a.wrapping_add(b) & mask;
                (result, result < a, (a ^ result) & (b ^ result) & sign != 0)
            }
            Self::Subtract => {
                let result = a.wrapping_sub(b) & mask;
                (result, a >= b, (a ^ b) & (a ^ result) & sign != 0)
            }
            Self::And => (a & b, false, false),
            Self::AndNot => (a & !b, false, false),
            Self::FloatCompare | Self::Unknown => return None,
        };
        Some(
            (u64::from(result & sign != 0) * N)
                | (u64::from(result == 0) * Z)
                | (u64::from(carry) * C)
                | (u64::from(overflow) * V),
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Add => "arm64_add_flags",
            Self::Subtract => "arm64_sub_flags",
            Self::And => "arm64_and_flags",
            Self::AndNot => "arm64_bics_flags",
            Self::FloatCompare => "arm64_fcmp_flags",
            Self::Unknown => "arm64_unknown_flags",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum Condition {
    Eq,
    Ne,
    Hs,
    Lo,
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
    Always,
}

impl Condition {
    pub(crate) fn from_suffix(suffix: &str) -> Option<Self> {
        Some(match suffix {
            "eq" | "none" => Self::Eq,
            "ne" | "any" => Self::Ne,
            "cs" | "hs" | "nlast" => Self::Hs,
            "cc" | "lo" | "last" => Self::Lo,
            "mi" | "first" => Self::Mi,
            "pl" | "nfirst" => Self::Pl,
            "vs" => Self::Vs,
            "vc" => Self::Vc,
            "hi" | "pmore" => Self::Hi,
            "ls" | "plast" => Self::Ls,
            "ge" | "tcont" => Self::Ge,
            "lt" | "tstop" => Self::Lt,
            "gt" => Self::Gt,
            "le" => Self::Le,
            "al" | "nv" => Self::Always,
            _ => return None,
        })
    }

    pub fn suffix(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Hs => "hs",
            Self::Lo => "lo",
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
            Self::Always => "al",
        }
    }

    pub fn evaluate(self, nzcv: u64) -> Option<bool> {
        if self == Self::Always {
            return Some(true);
        }
        if nzcv > 0xf {
            return None;
        }
        let n = nzcv & N != 0;
        let z = nzcv & Z != 0;
        let c = nzcv & C != 0;
        let v = nzcv & V != 0;
        Some(match self {
            Self::Eq => z,
            Self::Ne => !z,
            Self::Hs => c,
            Self::Lo => !c,
            Self::Mi => n,
            Self::Pl => !n,
            Self::Vs => v,
            Self::Vc => !v,
            Self::Hi => c && !z,
            Self::Ls => !c || z,
            Self::Ge => n == v,
            Self::Lt => n != v,
            Self::Gt => !z && n == v,
            Self::Le => z || n != v,
            Self::Always => true,
        })
    }
}
