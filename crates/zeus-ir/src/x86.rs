use serde::{Deserialize, Serialize};

/// Evaluate DIV/IDIV before either result register is written.
pub fn divide(signed: bool, bytes: u16, low: u64, high: u64, divisor: u64) -> Option<u128> {
    if !matches!(bytes, 1 | 2 | 4 | 8) {
        return None;
    }
    let bits = u32::from(bytes) * 8;
    let mask = (1u128 << bits) - 1;
    let dividend = ((u128::from(high) & mask) << bits) | (u128::from(low) & mask);
    let divisor = u128::from(divisor) & mask;
    let (quotient, remainder) = if signed {
        let extend = |value: u128, bits| ((value << (128 - bits)) as i128) >> (128 - bits);
        let dividend = extend(dividend, bits * 2);
        let divisor = extend(divisor, bits);
        let quotient = dividend.checked_div(divisor)?;
        let sign = 1i128 << (bits - 1);
        if !(-sign..sign).contains(&quotient) {
            return None;
        }
        (quotient as u128, (dividend % divisor) as u128)
    } else {
        let quotient = dividend.checked_div(divisor)?;
        if quotient > mask {
            return None;
        }
        (quotient, dividend % divisor)
    };
    Some(((remainder & mask) << bits) | (quotient & mask))
}

const C: u64 = 1 << 0;
const P: u64 = 1 << 1;
const A: u64 = 1 << 2;
const Z: u64 = 1 << 3;
const S: u64 = 1 << 4;
const O: u64 = 1 << 5;
const ALL: u64 = C | P | A | Z | S | O;
const KNOWN_SHIFT: u32 = 8;
const STATUS_BITS: [(u64, u32); 6] = [
    (C, 1 << 0),
    (P, 1 << 2),
    (A, 1 << 4),
    (Z, 1 << 6),
    (S, 1 << 7),
    (O, 1 << 11),
];

pub(crate) fn flags() -> crate::VarNode {
    crate::VarNode::reg("x86_flags", 2)
}

fn pack(value: u64, known: u64) -> u64 {
    (value & known) | (known << KNOWN_SHIFT)
}

/// Convert the known arithmetic flags to their architectural EFLAGS positions.
pub fn architectural_status(flags: u64) -> u32 {
    STATUS_BITS
        .iter()
        .filter(|(internal, _)| flags & internal != 0)
        .fold(2, |status, (_, architectural)| status | architectural)
}

/// Apply edits to the modeled arithmetic flags, retaining the previous known mask.
pub fn edit_architectural_status(flags: u64, previous: u32, next: u32) -> Option<u64> {
    let mut edits = previous ^ next;
    let mut value = flags & ALL;
    let mut known = flags >> KNOWN_SHIFT;
    for (internal, architectural) in STATUS_BITS {
        if edits & architectural != 0 {
            edits &= !architectural;
            value ^= internal;
            known |= internal;
        }
    }
    (edits == 0).then(|| pack(value, known))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Condition {
    Overflow,
    NotOverflow,
    Below,
    AboveOrEqual,
    Equal,
    NotEqual,
    BelowOrEqual,
    Above,
    Sign,
    NotSign,
    Parity,
    NotParity,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    Greater,
}

impl Condition {
    pub(crate) fn from_suffix(suffix: &str) -> Option<Self> {
        use Condition::*;
        Some(match suffix {
            "o" => Overflow,
            "no" => NotOverflow,
            "b" | "c" | "nae" => Below,
            "ae" | "nb" | "nc" => AboveOrEqual,
            "e" | "z" => Equal,
            "ne" | "nz" => NotEqual,
            "be" | "na" => BelowOrEqual,
            "a" | "nbe" => Above,
            "s" => Sign,
            "ns" => NotSign,
            "p" | "pe" => Parity,
            "np" | "po" => NotParity,
            "l" | "nge" => Less,
            "ge" | "nl" => GreaterOrEqual,
            "le" | "ng" => LessOrEqual,
            "g" | "nle" => Greater,
            _ => return None,
        })
    }

    pub fn suffix(self) -> &'static str {
        use Condition::*;
        match self {
            Overflow => "o",
            NotOverflow => "no",
            Below => "b",
            AboveOrEqual => "ae",
            Equal => "e",
            NotEqual => "ne",
            BelowOrEqual => "be",
            Above => "a",
            Sign => "s",
            NotSign => "ns",
            Parity => "p",
            NotParity => "np",
            Less => "l",
            GreaterOrEqual => "ge",
            LessOrEqual => "le",
            Greater => "g",
        }
    }

    /// A condition consuming flags from an integer subtraction can use the original operands.
    pub fn subtraction_comparison(self) -> Option<(crate::Op, bool)> {
        use crate::Op;
        use Condition::*;
        Some(match self {
            Below => (Op::ULt, false),
            AboveOrEqual => (Op::ULe, true),
            Equal => (Op::Eq, false),
            NotEqual => (Op::Ne, false),
            BelowOrEqual => (Op::ULe, false),
            Above => (Op::ULt, true),
            Less => (Op::SLt, false),
            GreaterOrEqual => (Op::SLe, true),
            LessOrEqual => (Op::SLe, false),
            Greater => (Op::SLt, true),
            _ => return None,
        })
    }

    pub fn evaluate(self, flags: u64) -> Option<bool> {
        use Condition::*;
        let known = flags >> KNOWN_SHIFT;
        let bit = |mask| (known & mask != 0).then_some(flags & mask != 0);
        // A known true input is sufficient for a disjunction with an unknown input.
        let or = |a, b| match (a, b) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
        let signed_less = || Some(bit(S)? ^ bit(O)?);
        match self {
            Overflow => bit(O),
            NotOverflow => Some(!bit(O)?),
            Below => bit(C),
            AboveOrEqual => Some(!bit(C)?),
            Equal => bit(Z),
            NotEqual => Some(!bit(Z)?),
            BelowOrEqual => or(bit(C), bit(Z)),
            Above => Some(!or(bit(C), bit(Z))?),
            Sign => bit(S),
            NotSign => Some(!bit(S)?),
            Parity => bit(P),
            NotParity => Some(!bit(P)?),
            Less => signed_less(),
            GreaterOrEqual => Some(!signed_less()?),
            LessOrEqual => or(bit(Z), signed_less()),
            Greater => Some(!or(bit(Z), signed_less())?),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum FlagOperation {
    Unknown,
    Add,
    Subtract,
    AddCarry,
    SubtractBorrow,
    Increment,
    Decrement,
    And,
    Or,
    Xor,
    FloatCompare,
    ShiftLeft,
    ShiftRight,
    ShiftArithmetic,
    ClearCarry,
    SetCarry,
    ComplementCarry,
    BitTest,
}

impl FlagOperation {
    pub fn name(self) -> &'static str {
        use FlagOperation::*;
        match self {
            Unknown => "unknown_x86_flags",
            Add => "x86_add_flags",
            Subtract => "x86_sub_flags",
            AddCarry => "x86_adc_flags",
            SubtractBorrow => "x86_sbb_flags",
            Increment => "x86_inc_flags",
            Decrement => "x86_dec_flags",
            And => "x86_and_flags",
            Or => "x86_or_flags",
            Xor => "x86_xor_flags",
            FloatCompare => "x86_fp_compare_flags",
            ShiftLeft => "x86_shl_flags",
            ShiftRight => "x86_shr_flags",
            ShiftArithmetic => "x86_sar_flags",
            ClearCarry => "x86_clc_flags",
            SetCarry => "x86_stc_flags",
            ComplementCarry => "x86_cmc_flags",
            BitTest => "x86_bt_flags",
        }
    }

    pub fn evaluate(self, lhs: u64, rhs: u64, size: u16, extra: u64) -> u64 {
        use FlagOperation::*;
        if self == Unknown || !matches!(size, 1 | 2 | 4 | 8) {
            return 0;
        }
        if matches!(self, ClearCarry | SetCarry | ComplementCarry) {
            let known = lhs >> KNOWN_SHIFT;
            return match self {
                ClearCarry => pack(lhs & !C, known | C),
                SetCarry => pack(lhs | C, known | C),
                _ => pack(lhs ^ C, known),
            };
        }
        if self == BitTest {
            let bit = rhs & (u64::from(size) * 8 - 1);
            return pack(
                (lhs >> bit) & C | extra & Z,
                C | ((extra >> KNOWN_SHIFT) & Z),
            );
        }
        if self == FloatCompare {
            let fp = |value| {
                if size == 4 {
                    f64::from(f32::from_bits(value as u32))
                } else {
                    f64::from_bits(value)
                }
            };
            let bits = match fp(lhs).partial_cmp(&fp(rhs)) {
                Some(std::cmp::Ordering::Less) => C,
                Some(std::cmp::Ordering::Equal) => Z,
                Some(std::cmp::Ordering::Greater) => 0,
                None => Z | P | C,
            };
            return pack(bits, ALL);
        }
        let bits = u32::from(size) * 8;
        let mask = u64::MAX >> (64 - bits);
        let a = lhs & mask;
        let b = rhs & mask;
        let sign = 1 << (bits - 1);
        let sign_zero_parity = |result: u64| {
            let value = result & mask;
            (if value == 0 { Z } else { 0 })
                | (if value & sign != 0 { S } else { 0 })
                | (if (value as u8).count_ones().is_multiple_of(2) {
                    P
                } else {
                    0
                })
        };
        if matches!(self, And | Or | Xor) {
            let result = match self {
                And => a & b,
                Or => a | b,
                _ => a ^ b,
            };
            return pack(sign_zero_parity(result), ALL & !A);
        }
        if matches!(self, ShiftLeft | ShiftRight | ShiftArithmetic) {
            let count = (b & if bits == 64 { 63 } else { 31 }) as u32;
            if count == 0 {
                return extra;
            }
            let (result, carry) = match self {
                ShiftLeft if count < bits => (a << count, Some(a >> (bits - count) & 1)),
                ShiftRight if count < bits => (a >> count, Some(a >> (count - 1) & 1)),
                ShiftArithmetic => {
                    let signed = ((a << (64 - bits)) as i64) >> (64 - bits);
                    (
                        (signed >> count) as u64,
                        Some((signed >> (count - 1)) as u64 & 1),
                    )
                }
                _ => (0, None),
            };
            let overflow = (count == 1).then(|| match self {
                ShiftLeft => ((result & sign != 0) as u64 ^ carry.unwrap_or(0)) != 0,
                ShiftRight => a & sign != 0,
                _ => false,
            });
            let value = sign_zero_parity(result)
                | if carry == Some(1) { C } else { 0 }
                | if overflow == Some(true) { O } else { 0 };
            let known = (S | Z | P)
                | if carry.is_some() { C } else { 0 }
                | if overflow.is_some() { O } else { 0 };
            return pack(value, known);
        }
        let subtract = matches!(self, Subtract | SubtractBorrow | Decrement);
        let carry_in = u64::from(matches!(self, AddCarry | SubtractBorrow)) * (extra & 1);
        let (result, cf, of) = if subtract {
            let result = a.wrapping_sub(b).wrapping_sub(carry_in);
            let cf = u128::from(a) < u128::from(b) + u128::from(carry_in);
            (result, cf, (a ^ b) & (a ^ result) & sign != 0)
        } else {
            let sum = u128::from(a) + u128::from(b) + u128::from(carry_in);
            let result = sum as u64;
            (
                result,
                sum > u128::from(mask),
                !(a ^ b) & (a ^ result) & sign != 0,
            )
        };
        let aux = (a ^ b ^ result) & 0x10 != 0;
        let value = sign_zero_parity(result) | if of { O } else { 0 } | if aux { A } else { 0 };
        if matches!(self, Increment | Decrement) {
            pack(
                value | (extra & C),
                (ALL & !C) | ((extra >> KNOWN_SHIFT) & C),
            )
        } else {
            pack(value | if cf { C } else { 0 }, ALL)
        }
    }
}
