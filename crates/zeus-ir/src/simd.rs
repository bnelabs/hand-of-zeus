use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum VectorOp {
    Add(u8),
    Subtract(u8),
    Multiply(u8),
    Equal(u8),
    SignedGreater(u8),
    Shuffle32(u8),
    And,
    Or,
    Xor,
    Splat(u8),
    Extract { lane: u8, bytes: u8 },
    Insert { lane: u8, bytes: u8 },
}

impl VectorOp {
    pub fn name(self) -> String {
        match self {
            Self::Add(bytes) => format!("vector_add_u{}", bytes * 8),
            Self::Subtract(bytes) => format!("vector_sub_u{}", bytes * 8),
            Self::Multiply(bytes) => format!("vector_mul_u{}", bytes * 8),
            Self::Equal(bytes) => format!("vector_cmpeq_u{}", bytes * 8),
            Self::SignedGreater(bytes) => format!("vector_cmpgt_i{}", bytes * 8),
            Self::Shuffle32(selectors) => format!("vector_shuffle_u32_{selectors:02x}"),
            Self::And => "vector_and".into(),
            Self::Or => "vector_or".into(),
            Self::Xor => "vector_xor".into(),
            Self::Splat(bytes) => format!("vector_splat_u{}", bytes * 8),
            Self::Extract { lane, bytes } => format!("vector_get_u{}_lane{lane}", bytes * 8),
            Self::Insert { lane, bytes } => format!("vector_set_u{}_lane{lane}", bytes * 8),
        }
    }

    pub fn evaluate(self, a: u128, b: u128, size: u16) -> Option<u128> {
        if !matches!(size, 1 | 2 | 4 | 8 | 16) {
            return None;
        }
        let width = u32::from(size) * 8;
        let mask = |bits| u128::MAX >> (128 - bits);
        let packed = match self {
            Self::And => a & b,
            Self::Or => a | b,
            Self::Xor => a ^ b,
            Self::Shuffle32(selectors) => {
                if size != 16 {
                    return None;
                }
                let mut packed = 0;
                for lane in 0..4 {
                    let source = (selectors >> (2 * lane)) & 3;
                    packed |=
                        ((a >> (32 * u32::from(source))) & u128::from(u32::MAX)) << (32 * lane);
                }
                packed
            }
            Self::Extract { lane, bytes } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let shift = u32::from(lane) * u32::from(bytes) * 8;
                a.checked_shr(shift)? & mask(u32::from(bytes) * 8)
            }
            Self::Insert { lane, bytes } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let bits = u32::from(bytes) * 8;
                let shift = u32::from(lane) * bits;
                if shift + bits > width {
                    return None;
                }
                let span = mask(bits) << shift;
                (a & !span) | ((b << shift) & span)
            }
            Self::Add(bytes)
            | Self::Subtract(bytes)
            | Self::Multiply(bytes)
            | Self::Equal(bytes)
            | Self::SignedGreater(bytes)
            | Self::Splat(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let bits = u32::from(bytes) * 8;
                let lane_mask = mask(bits);
                let sign = 1u128 << (bits - 1);
                let mut packed = 0;
                for shift in (0..width).step_by(bits as usize) {
                    let lhs = (a >> shift) & lane_mask;
                    let rhs = (b >> shift) & lane_mask;
                    let value = match self {
                        Self::Add(_) => lhs + rhs,
                        Self::Subtract(_) => lhs.wrapping_sub(rhs),
                        Self::Multiply(_) => lhs * rhs,
                        Self::Equal(_) => {
                            if lhs == rhs {
                                lane_mask
                            } else {
                                0
                            }
                        }
                        Self::SignedGreater(_) => {
                            if (lhs ^ sign) > (rhs ^ sign) {
                                lane_mask
                            } else {
                                0
                            }
                        }
                        Self::Splat(_) => a,
                        _ => unreachable!(),
                    };
                    packed |= (value & lane_mask) << shift;
                }
                packed
            }
        };
        Some(packed & mask(width))
    }
}
