#![forbid(unsafe_code)]

//! TriCore multiword arithmetic and automotive FPU operations.

use std::cmp::Ordering;

pub(super) fn tricore_arithmetic(name: &str, args: [u64; 6]) -> Option<u64> {
    let [a, b, c, d, accumulator, operation] = args;
    let result = match name {
        "tricore_dvstep" => dvstep(a, b as u32, true),
        "tricore_dvstep_unsigned" => dvstep(a, b as u32, false),
        "tricore_dvadj" => dvadj(a, b as u32),
        "tricore_q_result" | "tricore_q_status" => {
            let (value, flags) =
                fixed_point(a as u32, b as u32, c as u32, d, accumulator, operation)?;
            if name == "tricore_q_status" {
                flags
            } else {
                value
            }
        }
        "tricore_fadd" | "tricore_fsub" | "tricore_fmul" | "tricore_fdiv" | "tricore_fmadd"
        | "tricore_fmsub" | "tricore_fcmp" | "tricore_ftoi" | "tricore_ftoiz" | "tricore_ftou"
        | "tricore_ftouz" | "tricore_itof" | "tricore_utof" => {
            fpu(name, a as u32, b as u32, c as u32, d as u32)
        }
        "tricore_df_result" | "tricore_df_status" => {
            let (value, status) = double_fpu(a, b as u32, c, d, accumulator)?;
            if name == "tricore_df_status" {
                u64::from(status)
            } else {
                value
            }
        }
        "tricore_pack" => u64::from(tricore_pack(a as u32, b, c as u32)),
        "tricore_unpack" => tricore_unpack(a as u32),
        _ => return None,
    };
    Some(result)
}

fn pack(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

fn tricore_pack(psw: u32, pair: u64, d_sign: u32) -> u32 {
    let exp = (pair >> 32) as i32;
    let mant = pair as u32;
    let sign = d_sign & SIGN;
    let psw_c = psw >> 31;
    let flag_rnd = ((mant >> 7) & 1) & (((mant >> 8) & 1) | u32::from((mant & 0x7f) != 0) | psw_c);
    let exp_frac = if (mant >> 31) == 0 && exp == 255 {
        INFINITY | ((mant >> 8) & FRACTION)
    } else if (mant >> 31) != 0 && exp >= 127 {
        INFINITY
    } else if ((mant >> 31) != 0 && exp <= -128) || mant == 0 {
        0
    } else {
        let temp_exp = if (mant >> 31) == 0 {
            0u32
        } else {
            (exp + 128) as u32
        };
        ((temp_exp << 23) | ((mant >> 8) & FRACTION)).wrapping_add(flag_rnd)
    };
    sign | (exp_frac & 0x7fff_ffff)
}

fn tricore_unpack(bits: u32) -> u64 {
    let fp_exp = ((bits >> 23) & 0xff) as i32;
    let fp_frac = bits & FRACTION;
    let (exp, mant) = if fp_exp == 255 {
        (255i32, fp_frac << 8)
    } else if fp_exp == 0 {
        if fp_frac == 0 {
            (0i32, 0u32)
        } else {
            (-127i32, fp_frac << 8)
        }
    } else {
        (fp_exp - 128, SIGN | (fp_frac << 8))
    };
    pack(exp as u32, mant)
}

fn dvstep(state: u64, divisor: u32, signed: bool) -> u64 {
    let mut remainder = (state >> 32) as u32;
    let mut quotient = state as u32;
    let dividend_negative = (remainder as i32) < 0;
    let quotient_negative = signed && (dividend_negative != ((divisor as i32) < 0));
    let addend = if quotient_negative {
        divisor
    } else {
        divisor.wrapping_neg()
    };
    for _ in 0..8 {
        remainder = (remainder << 1) | (quotient >> 31);
        quotient <<= 1;
        let trial = remainder.wrapping_add(addend);
        let accept = if signed {
            ((trial as i32) < 0) == dividend_negative
        } else {
            remainder >= divisor
        };
        if accept {
            remainder = trial;
        }
        quotient |= u32::from(accept != quotient_negative);
    }
    pack(remainder, quotient)
}

fn dvadj(state: u64, divisor: u32) -> u64 {
    let remainder = (state >> 32) as u32;
    let quotient = state as u32;
    let remainder_negative = (remainder as i32) < 0;
    let quotient_negative = remainder_negative != ((divisor as i32) < 0);
    let equal = remainder_negative && remainder == divisor;
    let opposite = remainder_negative && remainder == divisor.wrapping_neg();
    pack(
        if equal || opposite { 0 } else { remainder },
        quotient.wrapping_add(u32::from((quotient_negative && !opposite) || equal)),
    )
}

fn fixed_point(
    a: u32,
    b: u32,
    shift: u32,
    form: u64,
    accumulator: u64,
    op: u64,
) -> Option<(u64, u64)> {
    let lane = form & 0x1f;
    let pair = lane >= 0x18;
    let rounded = lane == 6 || lane == 7;
    let upper = |x: u32| i128::from((x >> 16) as i16);
    let lower = |x: u32| i128::from(x as i16);
    let word = |x: u32| i128::from(x as i32);
    let (lhs, rhs, scale) = match lane {
        0 => (word(a), upper(b), -16),
        1 => (word(a), lower(b), -16),
        2 => (word(a), word(b), -32),
        4 | 6 => (upper(a), upper(b), 0),
        5 | 7 => (lower(a), lower(b), 0),
        0x18 => (word(a), upper(b), 0),
        0x19 => (word(a), lower(b), 0),
        0x1b => (word(a), word(b), 0),
        0x1c => (upper(a), upper(b), 16),
        0x1d => (lower(a), lower(b), 16),
        _ => return None,
    };
    let shift = shift & 3;
    let halfword_product = matches!(lane, 4..=7 | 0x1c | 0x1d);
    let product = if halfword_product && lhs == -32768 && rhs == -32768 && shift == 1 {
        i128::from(i32::MAX)
    } else {
        (lhs * rhs) << shift
    };
    let product = if scale < 0 {
        product >> -scale
    } else {
        product << scale
    };
    let acc = if pair {
        i128::from(accumulator as i64)
    } else {
        word(accumulator as u32)
    };
    let result = match op {
        0 => product,
        1 => acc + product,
        2 => acc - product,
        _ => return None,
    } + if rounded { 0x8000 } else { 0 };
    let bits = if pair { 64 } else { 32 };
    let bound = 1i128 << (bits - 1);
    let overflow = result < -bound || result >= bound;
    let advanced = ((result >> (bits - 1)) ^ (result >> (bits - 2))) & 1;
    let flags = (advanced as u64) << 1 | u64::from(overflow);
    let result = if form & 0x20 != 0 {
        result.clamp(-bound, bound - 1)
    } else {
        result
    };
    let result = if rounded { result & !0xffff } else { result };
    if pair {
        Some((result as u64, flags))
    } else {
        Some(((flags << 32) | u64::from(result as u32), flags))
    }
}

const SIGN: u32 = 0x8000_0000;
const INFINITY: u32 = 0x7f80_0000;
const QUIET_NAN: u32 = 0x7fc0_0000;
const FRACTION: u32 = 0x007f_ffff;
const HIDDEN: u128 = 1 << 23;

const INVALID: u32 = 1 << 30;
const OVERFLOW: u32 = 1 << 29;
const DIVIDE_BY_ZERO: u32 = 1 << 28;
const UNDERFLOW: u32 = 1 << 27;
const INEXACT: u32 = 1 << 26;

const D_SIGN: u64 = 1 << 63;
const D_INFINITY: u64 = 0x7ff0_0000_0000_0000;
const D_QUIET_NAN: u64 = 0x7ff8_0000_0000_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rounding {
    Nearest,
    Up,
    Down,
    Zero,
}

impl Rounding {
    fn from_psw(psw: u32) -> Self {
        match (psw >> 24) & 3 {
            0 => Self::Nearest,
            1 => Self::Up,
            2 => Self::Down,
            _ => Self::Zero,
        }
    }

    fn raises_magnitude(self, negative: bool) -> bool {
        (!negative && self == Self::Up) || (negative && self == Self::Down)
    }

    fn integral(self, value: f64) -> f64 {
        match self {
            Self::Nearest => value.round_ties_even(),
            Self::Up => value.ceil(),
            Self::Down => value.floor(),
            Self::Zero => value.trunc(),
        }
    }
}

fn sign_bit(negative: bool) -> u32 {
    if negative { SIGN } else { 0 }
}

fn magnitude(raw: u32) -> u32 {
    raw & !SIGN
}

fn subnormal(raw: u32) -> bool {
    matches!(magnitude(raw), 1..=FRACTION)
}

fn signaling_nan(raw: u32) -> bool {
    (INFINITY + 1..QUIET_NAN).contains(&magnitude(raw))
}

fn flush(raw: u32) -> u32 {
    if subnormal(raw) { raw & SIGN } else { raw }
}

/// A finite value is sign × significand × 2^exponent. Fused operations retain
/// the exact product and round only once, after adding the accumulator.
#[derive(Clone, Copy)]
struct Finite {
    negative: bool,
    significand: u128,
    exponent: i32,
}

impl Finite {
    fn from_float(raw: u32) -> Self {
        let exp = (raw >> 23) & 0xff;
        let significand = if exp == 0 {
            0
        } else {
            HIDDEN | u128::from(raw & FRACTION)
        };
        Self {
            negative: raw & SIGN != 0,
            significand,
            exponent: exp as i32 - 150,
        }
    }

    fn from_double(raw: u64) -> Self {
        let exp = ((raw >> 52) & 0x7ff) as i32;
        Self {
            negative: raw & D_SIGN != 0,
            significand: u128::from((raw & ((1 << 52) - 1)) | (u64::from(exp != 0) << 52)),
            exponent: exp.max(1) - 1075,
        }
    }

    fn multiply(self, rhs: Self) -> Self {
        Self {
            negative: self.negative != rhs.negative,
            significand: self.significand * rhs.significand,
            exponent: self.exponent + rhs.exponent,
        }
    }

    fn divide(self, rhs: Self) -> Self {
        // Normalize subnormals before taking the quotient so that even the
        // smallest operand retains 72 fractional bits and a sticky bit.
        let left_shift = self.significand.leading_zeros() as i32 - 75;
        let right_shift = rhs.significand.leading_zeros() as i32 - 75;
        let numerator = self.significand << (left_shift + 72);
        let divisor = rhs.significand << right_shift;
        let quotient = numerator / divisor;
        let sticky = u128::from(!numerator.is_multiple_of(divisor));
        Self {
            negative: self.negative != rhs.negative,
            significand: quotient | sticky,
            exponent: self.exponent - rhs.exponent - left_shift + right_shift - 72,
        }
    }

    fn add(self, rhs: Self, rm: Rounding) -> Self {
        if self.significand == 0 && rhs.significand == 0 {
            let negative = if self.negative == rhs.negative {
                self.negative
            } else {
                rm == Rounding::Down
            };
            return Self { negative, ..self };
        }
        if self.significand == 0 {
            return rhs;
        }
        if rhs.significand == 0 {
            return self;
        }
        // The exact binary64 product needs up to 106 significant bits. Keep
        // close operands exact and jam distant contributions into the low bit.
        let top = |term: Self| term.exponent + 127 - term.significand.leading_zeros() as i32;
        let exponent = top(self).max(top(rhs)) - 120;
        let align = |term: Self| {
            let shift = term.exponent - exponent;
            let value = if shift >= 0 {
                term.significand << shift
            } else {
                let (whole, _, inexact) = discard(term.significand, -shift);
                whole | u128::from(inexact)
            } as i128;
            if term.negative { -value } else { value }
        };
        let sum = align(self) + align(rhs);
        Self {
            negative: sum < 0 || (sum == 0 && rm == Rounding::Down),
            significand: sum.unsigned_abs(),
            exponent,
        }
    }

    fn encode(self, rm: Rounding) -> (u32, u32) {
        let (bits, flags) = self.encode_bits(rm, 23, 127, true);
        (bits as u32, flags)
    }

    fn encode_bits(self, rm: Rounding, fraction: i32, bias: i32, flush_output: bool) -> (u64, u32) {
        let hidden = 1u128 << fraction;
        let sign = u64::from(self.negative) << if fraction == 23 { 31 } else { 63 };
        let infinity = ((2 * bias + 1) as u64) << fraction;
        if self.significand == 0 {
            return (sign, 0);
        }
        let top = 127 - self.significand.leading_zeros() as i32;
        let mut exponent = (top + self.exponent - fraction).max(1 - bias - fraction);
        let (mut mantissa, half, inexact) = discard(self.significand, exponent - self.exponent);
        if inexact
            && (rm.raises_magnitude(self.negative)
                || (rm == Rounding::Nearest
                    && (half == Ordering::Greater
                        || (half == Ordering::Equal && mantissa & 1 != 0))))
        {
            mantissa += 1;
        }
        if mantissa >= hidden * 2 {
            mantissa >>= 1;
            exponent += 1;
        }
        if exponent > bias - fraction {
            let overflow = if rm == Rounding::Nearest || rm.raises_magnitude(self.negative) {
                infinity
            } else {
                infinity - 1
            };
            return (sign | overflow, OVERFLOW | INEXACT);
        }
        if mantissa < hidden {
            if flush_output {
                return (sign, UNDERFLOW | INEXACT);
            }
            return (
                sign | mantissa as u64,
                if inexact { UNDERFLOW | INEXACT } else { 0 },
            );
        }
        let value = sign
            | (((exponent + bias + fraction) as u64) << fraction)
            | ((mantissa & (hidden - 1)) as u64);
        (value, if inexact { INEXACT } else { 0 })
    }
}

fn discard(value: u128, shift: i32) -> (u128, Ordering, bool) {
    if shift <= 0 {
        return (value << -shift, Ordering::Less, false);
    }
    if shift >= 128 {
        let half = if shift == 128 {
            value.cmp(&(1 << 127))
        } else {
            Ordering::Less
        };
        return (0, half, value != 0);
    }
    let remainder = value & ((1 << shift) - 1);
    (
        value >> shift,
        remainder.cmp(&(1 << (shift - 1))),
        remainder != 0,
    )
}

fn sum(a: u32, b: u32, rm: Rounding) -> (u32, u32) {
    if magnitude(a) == INFINITY || magnitude(b) == INFINITY {
        if a ^ b == SIGN && magnitude(a) == INFINITY {
            return (QUIET_NAN | 1, INVALID);
        }
        return (if magnitude(a) == INFINITY { a } else { b }, 0);
    }
    Finite::from_float(a)
        .add(Finite::from_float(b), rm)
        .encode(rm)
}

fn multiply(a: u32, b: u32, acc: Option<u32>, rm: Rounding, negate: bool) -> (u32, u32) {
    let sign = sign_bit(((a ^ b) & SIGN != 0) != negate);
    let a_inf = magnitude(a) == INFINITY;
    let b_inf = magnitude(b) == INFINITY;
    if (a_inf && magnitude(b) == 0) || (b_inf && magnitude(a) == 0) {
        return (QUIET_NAN | 2, INVALID);
    }
    if a_inf || b_inf {
        return acc.map_or((sign | INFINITY, 0), |c| sum(sign | INFINITY, c, rm));
    }
    let mut product = Finite::from_float(a).multiply(Finite::from_float(b));
    product.negative = sign != 0;
    if let Some(c) = acc {
        if magnitude(c) == INFINITY {
            return (c, 0);
        }
        product = product.add(Finite::from_float(c), rm);
    }
    product.encode(rm)
}

fn divide(a: u32, b: u32, rm: Rounding) -> (u32, u32) {
    let sign = (a ^ b) & SIGN;
    match (magnitude(a), magnitude(b)) {
        (0, 0) | (INFINITY, INFINITY) => (QUIET_NAN | 8, INVALID),
        (INFINITY, _) => (sign | INFINITY, 0),
        (_, 0) => (sign | INFINITY, DIVIDE_BY_ZERO),
        (0, _) | (_, INFINITY) => (sign, 0),
        _ => Finite::from_float(a)
            .divide(Finite::from_float(b))
            .encode(rm),
    }
}

fn compare(a: u32, b: u32) -> (u32, u32) {
    let relation = match f32::from_bits(a).partial_cmp(&f32::from_bits(b)) {
        Some(Ordering::Less) => 1,
        Some(Ordering::Equal) => 2,
        Some(Ordering::Greater) => 4,
        None => 8,
    };
    let denormals = (u32::from(subnormal(a)) << 4) | (u32::from(subnormal(b)) << 5);
    (
        relation | denormals,
        if signaling_nan(a) || signaling_nan(b) {
            INVALID
        } else {
            0
        },
    )
}

fn to_integer(raw: u32, rm: Rounding, unsigned: bool) -> (u32, u32) {
    let value = f64::from(f32::from_bits(flush(raw)));
    let rounded = rm.integral(value);
    let (bits, valid) = if unsigned {
        (
            rounded as u32,
            value >= 0.0 && rounded <= f64::from(u32::MAX),
        )
    } else {
        (
            (rounded as i32) as u32,
            (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded),
        )
    };
    (
        bits,
        if !valid {
            INVALID
        } else if rounded != value {
            INEXACT
        } else {
            0
        },
    )
}

fn integer_to_float(value: i64, rm: Rounding) -> (u32, u32) {
    Finite {
        negative: value < 0,
        significand: u128::from(value.unsigned_abs()),
        exponent: 0,
    }
    .encode(rm)
}

pub(super) fn rx_float(name: &str, fpsw: u32, a: u32, b: u32) -> Option<u64> {
    let mode = match fpsw & 3 {
        0 => Rounding::Nearest,
        1 => Rounding::Zero,
        2 => Rounding::Up,
        _ => Rounding::Down,
    };
    let flush_denormals = fpsw & (1 << 8) != 0;
    let numeric = if name == "rx_itof" {
        integer_to_float(i64::from(a as i32), mode)
    } else if !flush_denormals && (subnormal(a) || subnormal(b)) {
        return Some(pack((fpsw & !(0x3f << 2)) | (1 << 7), 0));
    } else if name == "rx_ftoi" {
        if magnitude(a) > INFINITY {
            (
                if a & SIGN == 0 { i32::MAX } else { i32::MIN } as u32,
                INVALID,
            )
        } else {
            to_integer(a, Rounding::Zero, false)
        }
    } else if magnitude(a) > INFINITY || magnitude(b) > INFINITY {
        let bits = if magnitude(a) > INFINITY { a } else { b };
        if signaling_nan(a) || signaling_nan(b) {
            (QUIET_NAN, INVALID)
        } else {
            (bits, 0)
        }
    } else {
        match name {
            "rx_fadd" => sum(flush(a), flush(b), mode),
            "rx_fsub" => sum(flush(a), flush(b) ^ SIGN, mode),
            "rx_fmul" => multiply(flush(a), flush(b), None, mode, false),
            "rx_fdiv" => divide(flush(a), flush(b), mode),
            _ => return None,
        }
    };
    let (value, mut flags) = numeric;
    let enables = (fpsw >> 10) & 0x1f;
    let unimplemented = flags & UNDERFLOW != 0 && !flush_denormals && enables & 8 == 0;
    if flags & UNDERFLOW != 0 || flags & OVERFLOW != 0 && enables & 2 != 0 {
        flags &= !INEXACT;
    }
    let mut causes = 0;
    for (index, flag) in [INVALID, OVERFLOW, DIVIDE_BY_ZERO, UNDERFLOW, INEXACT]
        .into_iter()
        .enumerate()
    {
        if flags & flag != 0 {
            causes |= 1 << index;
        }
    }
    let mut status = (fpsw & !((0x3f << 2) | SIGN)) | (causes << 2);
    if unimplemented {
        status |= 1 << 7;
    } else if causes & enables == 0 {
        status |= causes << 26;
    }
    if status & 0x3c00_0000 != 0 {
        status |= SIGN;
    }
    Some(pack(status, value))
}

fn fpu(name: &str, psw: u32, a: u32, b: u32, c: u32) -> u64 {
    let rm = Rounding::from_psw(psw);
    let (value, flags) = match name {
        "tricore_fcmp" => compare(a, b),
        "tricore_itof" | "tricore_utof" => {
            let value = if name == "tricore_itof" {
                i64::from(a as i32)
            } else {
                i64::from(a)
            };
            integer_to_float(value, rm)
        }
        "tricore_ftoi" => to_integer(a, rm, false),
        "tricore_ftoiz" => to_integer(a, Rounding::Zero, false),
        "tricore_ftou" => to_integer(a, rm, true),
        "tricore_ftouz" => to_integer(a, Rounding::Zero, true),
        _ if [a, b, c].into_iter().any(|raw| magnitude(raw) > INFINITY) => (
            QUIET_NAN,
            if [a, b, c].into_iter().any(signaling_nan) {
                INVALID
            } else {
                0
            },
        ),
        "tricore_fadd" => sum(flush(a), flush(b), rm),
        "tricore_fsub" => sum(flush(a), flush(b) ^ SIGN, rm),
        "tricore_fmul" => multiply(flush(a), flush(b), None, rm, false),
        "tricore_fdiv" => divide(flush(a), flush(b), rm),
        "tricore_fmadd" => multiply(flush(b), flush(c), Some(flush(a)), rm, false),
        "tricore_fmsub" => multiply(flush(b), flush(c), Some(flush(a)), rm, true),
        _ => unreachable!("invalid TriCore FPU operation"),
    };
    let psw = (psw & !SIGN) | flags | sign_bit(flags != 0);
    pack(psw, value)
}

fn double_fpu(operation: u64, psw: u32, a: u64, b: u64, c: u64) -> Option<(u64, u32)> {
    let rm = Rounding::from_psw(psw);
    let absolute = |bits| bits & !D_SIGN;
    let signaling = |bits| (D_INFINITY + 1..D_QUIET_NAN).contains(&absolute(bits));
    let (bits, flags) = match operation {
        6 => {
            let relation = match f64::from_bits(a).partial_cmp(&f64::from_bits(b)) {
                Some(Ordering::Less) => 1,
                Some(Ordering::Equal) => 2,
                Some(Ordering::Greater) => 4,
                None => 8,
            };
            let denormal = |bits| u64::from(matches!(absolute(bits), 1..=0x000f_ffff_ffff_ffff));
            (
                relation | (denormal(a) << 4) | (denormal(b) << 5),
                if signaling(a) || signaling(b) {
                    INVALID
                } else {
                    0
                },
            )
        }
        7 => {
            let word = a as u32;
            let bits = if magnitude(word) > INFINITY {
                (u64::from(word & SIGN) << 32)
                    | D_INFINITY
                    | u64::from(word & 0x1f_ffff)
                    | (u64::from((word >> 21) & 3) << 50)
            } else {
                f64::from(f32::from_bits(word)).to_bits()
            };
            (bits, if signaling_nan(word) { INVALID } else { 0 })
        }
        8 if absolute(a) > D_INFINITY => {
            let payload = (a & 0x1f_ffff) | (((a >> 50) & 3) << 21);
            (
                (a >> 32) & u64::from(SIGN)
                    | u64::from(INFINITY)
                    | if payload == 0 { 0x20_0000 } else { payload },
                if signaling(a) { INVALID } else { 0 },
            )
        }
        8 if absolute(a) == D_INFINITY => ((a >> 32) & u64::from(SIGN) | u64::from(INFINITY), 0),
        8 => Finite::from_double(a).encode_bits(rm, 23, 127, false),
        9 | 10 => {
            let value = f64::from_bits(a);
            let rounded = rm.integral(value);
            let (word, valid) = if operation == 9 {
                (
                    (rounded as i32) as u32,
                    (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded),
                )
            } else {
                (
                    rounded as u32,
                    (0.0..=f64::from(u32::MAX)).contains(&rounded),
                )
            };
            (
                u64::from(word),
                if !valid {
                    INVALID
                } else if value != rounded {
                    INEXACT
                } else {
                    0
                },
            )
        }
        11 => ((a as i32 as f64).to_bits(), 0),
        12 => ((a as u32 as f64).to_bits(), 0),
        0..=5 => double_arithmetic(operation, a, b, c, rm),
        _ => return None,
    };
    Some((bits, (psw & !SIGN) | flags | sign_bit(flags != 0)))
}

fn double_arithmetic(operation: u64, a: u64, b: u64, c: u64, rm: Rounding) -> (u64, u32) {
    let abs = |bits| bits & !D_SIGN;
    let is_nan = |bits| abs(bits) > D_INFINITY;
    let fused = operation >= 4;
    let (x, y) = if fused { (b, c) } else { (a, b) };
    let invalid_product =
        (abs(x) == D_INFINITY && abs(y) == 0) || (abs(y) == D_INFINITY && abs(x) == 0);
    if [x, y].into_iter().any(is_nan) || fused && is_nan(a) {
        let signals = [x, y, if fused { a } else { 0 }]
            .into_iter()
            .any(|bits| (D_INFINITY + 1..D_QUIET_NAN).contains(&abs(bits)));
        return (
            D_QUIET_NAN,
            if signals || fused && invalid_product {
                INVALID
            } else {
                0
            },
        );
    }
    let encode = |value: Finite| value.encode_bits(rm, 52, 1023, false);
    let sum = |lhs, rhs| {
        if abs(lhs) == D_INFINITY {
            if lhs ^ rhs == D_SIGN {
                (D_QUIET_NAN | 1, INVALID)
            } else {
                (lhs, 0)
            }
        } else if abs(rhs) == D_INFINITY {
            (rhs, 0)
        } else {
            encode(Finite::from_double(lhs).add(Finite::from_double(rhs), rm))
        }
    };
    let sign = ((x ^ y) & D_SIGN) ^ if operation == 5 { D_SIGN } else { 0 };
    match operation {
        0 => sum(a, b),
        1 => sum(a, b ^ D_SIGN),
        3 => match (abs(x), abs(y)) {
            (0, 0) | (D_INFINITY, D_INFINITY) => (D_QUIET_NAN | 8, INVALID),
            (D_INFINITY, _) => (sign | D_INFINITY, 0),
            (_, 0) => (sign | D_INFINITY, DIVIDE_BY_ZERO),
            (0, _) | (_, D_INFINITY) => (sign, 0),
            _ => encode(Finite::from_double(x).divide(Finite::from_double(y))),
        },
        _ if invalid_product => (D_QUIET_NAN | 2, INVALID),
        _ if abs(x) == D_INFINITY || abs(y) == D_INFINITY => {
            if fused {
                sum(sign | D_INFINITY, a)
            } else {
                (sign | D_INFINITY, 0)
            }
        }
        _ if fused && abs(a) == D_INFINITY => (a, 0),
        _ => {
            let mut product = Finite::from_double(x).multiply(Finite::from_double(y));
            product.negative = sign != 0;
            if fused {
                product = product.add(Finite::from_double(a), rm);
            }
            encode(product)
        }
    }
}

pub fn c28x_tmu(op_name: &str, arg0: u32, arg1: u32) -> u32 {
    const TWO_PI: f64 = core::f64::consts::TAU;
    const HALF_PI: f64 = core::f64::consts::FRAC_PI_2;
    const PI_OVER_6: f64 = core::f64::consts::FRAC_PI_6;
    const SQRT3: f64 = 1.7320508075688772935274463415059;
    const TAN_PI_OVER_12: f64 = 0.2679491924311227064725536584941;
    const QNAN_F32: u32 = 0x7FC0_0000;

    fn sin_poly(z: f64) -> f64 {
        let z2 = z * z;
        z * (1.0
            + z2 * (-1.0 / 6.0
                + z2 * (1.0 / 120.0
                    + z2 * (-1.0 / 5040.0 + z2 * (1.0 / 362_880.0 - z2 / 39_916_800.0)))))
    }

    fn cos_poly(z: f64) -> f64 {
        let z2 = z * z;
        1.0 + z2
            * (-0.5
                + z2 * (1.0 / 24.0
                    + z2 * (-1.0 / 720.0 + z2 * (1.0 / 40_320.0 - z2 / 3_628_800.0))))
    }

    fn trig_pu(x_bits: u32, phase_shift: f64) -> u32 {
        let x = f64::from(f32::from_bits(x_bits));
        if !x.is_finite() {
            return QNAN_F32;
        }
        let s = x + phase_shift;
        let whole = if (-2_147_483_648.0..2_147_483_648.0).contains(&s) {
            let mut w = (s as i64) as f64;
            if w > s {
                w -= 1.0;
            }
            w
        } else {
            s.floor()
        };
        let mut frac = s - whole;
        if frac >= 1.0 {
            frac -= 1.0;
        } else if frac < 0.0 {
            frac += 1.0;
        }
        let val = if frac < 0.125 {
            sin_poly(frac * TWO_PI)
        } else if frac < 0.375 {
            cos_poly((frac - 0.25) * TWO_PI)
        } else if frac < 0.625 {
            -sin_poly((frac - 0.5) * TWO_PI)
        } else if frac < 0.875 {
            -cos_poly((frac - 0.75) * TWO_PI)
        } else {
            sin_poly((frac - 1.0) * TWO_PI)
        };
        (val as f32).to_bits()
    }

    fn atan_pu(x_bits: u32) -> u32 {
        let x = f64::from(f32::from_bits(x_bits));
        if x.is_nan() {
            return QNAN_F32;
        }
        let neg = x < 0.0;
        let ax = if neg { -x } else { x };
        let angle = if ax == f64::INFINITY {
            HALF_PI
        } else {
            let recip = ax > 1.0;
            let u = if recip { 1.0 / ax } else { ax };
            let reduced = u > TAN_PI_OVER_12;
            let r = if reduced {
                (u * SQRT3 - 1.0) / (SQRT3 + u)
            } else {
                u
            };
            let r2 = r * r;
            let mut poly = r
                * (1.0
                    + r2 * (-1.0 / 3.0
                        + r2 * (1.0 / 5.0
                            + r2 * (-1.0 / 7.0
                                + r2 * (1.0 / 9.0
                                    + r2 * (-1.0 / 11.0 + r2 * (1.0 / 13.0 - r2 / 15.0)))))));
            if reduced {
                poly += PI_OVER_6;
            }
            if recip { HALF_PI - poly } else { poly }
        };
        let turns = (if neg { -angle } else { angle }) / TWO_PI;
        (turns as f32).to_bits()
    }

    match op_name {
        "c28x_divf32" => {
            let res = f32::from_bits(arg0) / f32::from_bits(arg1);
            if res.is_nan() {
                QNAN_F32
            } else {
                res.to_bits()
            }
        }
        "c28x_sqrtf32" => {
            let x = f32::from_bits(arg0);
            if x.is_nan() || x < 0.0 {
                QNAN_F32
            } else {
                x.sqrt().to_bits()
            }
        }
        "c28x_sinpuf32" => trig_pu(arg0, 0.0),
        "c28x_cospuf32" => trig_pu(arg0, 0.25),
        "c28x_atanpuf32" => atan_pu(arg0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_precision_rounding_and_status() {
        let one = 1f32.to_bits();
        let half_ulp = 2f32.powi(-24).to_bits();
        assert_eq!(
            fpu("tricore_fadd", 0, one, half_ulp, 0),
            pack(SIGN | INEXACT, one)
        );
        assert_eq!(
            fpu("tricore_fadd", 1 << 24, one, half_ulp, 0),
            pack(SIGN | INEXACT | (1 << 24), one + 1)
        );
        assert_eq!(
            fpu("tricore_fsub", 2 << 24, one, one, 0),
            pack(2 << 24, SIGN)
        );
        assert_eq!(
            fpu("tricore_fdiv", 0, one, 0, 0),
            pack(SIGN | DIVIDE_BY_ZERO, INFINITY)
        );
        assert_eq!(
            fpu(
                "tricore_fmul",
                0,
                f32::MIN_POSITIVE.to_bits(),
                0.5f32.to_bits(),
                0
            ),
            pack(SIGN | UNDERFLOW | INEXACT, 0)
        );
        assert_eq!(
            fpu("tricore_ftoiz", 0, QUIET_NAN, 0, 0),
            pack(SIGN | INVALID, 0)
        );
    }

    #[test]
    fn tricore_pack_and_unpack_roundtrip_and_edge_cases() {
        for sample in [
            0.0f32.to_bits(),
            (-0.0f32).to_bits(),
            1.0f32.to_bits(),
            (-12.5f32).to_bits(),
            1.0e-40f32.to_bits(),    // subnormal
            (-1.0e-40f32).to_bits(), // negative subnormal
            f32::INFINITY.to_bits(),
            f32::NEG_INFINITY.to_bits(),
            QUIET_NAN | 0x1234,
        ] {
            let unpacked = tricore_unpack(sample);
            let packed = tricore_pack(0, unpacked, sample);
            assert_eq!(packed, sample, "sample=0x{sample:08x}");
        }
        // Overflow & underflow
        assert_eq!(
            tricore_pack(0, pack(127, 0x8000_0000), SIGN),
            SIGN | INFINITY
        );
        assert_eq!(tricore_pack(0, pack((-128i32) as u32, 0x8000_0000), 0), 0);
        // Tie-to-even + PSW.C rounding (mant bit7 = 1, bit8 = 0, low bits = 0 -> PSW.C decides)
        let tie_pair = pack(-1i32 as u32, 0x8000_0080);
        assert_eq!(tricore_pack(0, tie_pair, 0), 1.0f32.to_bits());
        assert_eq!(tricore_pack(SIGN, tie_pair, 0), 1.0f32.to_bits() + 1);
    }

    #[test]
    fn fused_product_rounds_after_cancellation() {
        let x = f32::from_bits(0x3f80_0001);
        let y = f32::from_bits(0x3f7f_fffe);
        let accumulator = -1.0f32;
        let expected = x.mul_add(y, accumulator).to_bits();
        assert_ne!(expected, (x * y + accumulator).to_bits());
        assert_eq!(
            fpu(
                "tricore_fmadd",
                0,
                accumulator.to_bits(),
                x.to_bits(),
                y.to_bits()
            ),
            u64::from(expected)
        );
    }

    #[test]
    fn division_exposes_partial_quotient_and_signed_adjustment() {
        for dividend in [-157_001i32, -148, 0, 157_001] {
            for divisor in [-37i32, 37] {
                let mut pair = (i64::from(dividend)) as u64;
                for _ in 0..4 {
                    pair = dvstep(pair, divisor as u32, true);
                }
                assert_eq!(
                    dvadj(pair, divisor as u32),
                    pack((dividend % divisor) as u32, (dividend / divisor) as u32)
                );
            }
        }
        let mut pair = u64::from(u32::MAX);
        for _ in 0..4 {
            pair = dvstep(pair, 0x8000_0001, false);
        }
        assert_eq!(pair, pack(0x7fff_fffe, 1));
    }
}
