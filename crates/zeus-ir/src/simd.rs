use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum VectorCmpPred {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    ULt,
    ULe,
    UGt,
    UGe,
    Ord,
    Unord,
}

impl VectorCmpPred {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::ULt => "ult",
            Self::ULe => "ule",
            Self::UGt => "ugt",
            Self::UGe => "uge",
            Self::Ord => "ord",
            Self::Unord => "unord",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum VectorOp {
    Add(u8),
    Subtract(u8),
    Multiply(u8),
    MulU32To64,
    Equal(u8),
    SignedGreater(u8),
    UnsignedGreaterOrEqual(u8),
    Shuffle32(u8),
    ShuffleLow16(u8),
    ShuffleHigh16(u8),
    ShuffleBytes,
    TableLookup,
    ShiftBytesLeft(u8),
    ShiftBytesRight(u8),
    UnpackLow(u8),
    UnpackHigh(u8),
    UnzipLow(u8),
    UnzipHigh(u8),
    WidenZeroLow(u8),
    WidenZeroHigh(u8),
    PackUnsignedSaturate(u8),
    PackSignedSaturate(u8),
    And,
    AndNot,
    Or,
    Xor,
    Splat(u8),
    MoveMask(u8),
    Extract {
        lane: u8,
        bytes: u8,
    },
    Insert {
        lane: u8,
        bytes: u8,
    },
    Shl(u8),
    LShr(u8),
    AShr(u8),
    SMin(u8),
    SMax(u8),
    UMin(u8),
    UMax(u8),
    Neg(u8),
    Abs(u8),
    FAdd(u8),
    FSub(u8),
    FMul(u8),
    FDiv(u8),
    FMAdd(u8),
    FMSub(u8),
    FNMAdd(u8),
    FSqrt(u8),
    FMin(u8),
    FMax(u8),
    MaskCmpInt {
        bytes: u8,
        pred: VectorCmpPred,
    },
    MaskCmpFloat {
        bytes: u8,
        pred: VectorCmpPred,
    },
    SelectMask {
        bytes: u8,
        zeroing: bool,
    },
    MaskedLoad {
        bytes: u8,
        zeroing: bool,
        signed_ext: bool,
    },
    MaskedStore {
        bytes: u8,
    },
    CompressStore {
        bytes: u8,
    },
    ExpandLoad {
        bytes: u8,
        zeroing: bool,
    },
    MaskAnd,
    MaskOr,
    MaskAndNot,
    MaskXor,
    MaskNot,
    MaskShiftLeft(u8),
    MaskShiftRight(u8),
    PredicateTrue {
        bytes: u8,
        pattern: u8,
    },
    WhileLt {
        bytes: u8,
        signed: bool,
        inclusive: bool,
    },
    SveCnt {
        bytes: u8,
        pattern: u8,
        mul: u8,
    },
    Permute {
        bytes: u8,
    },
    PermuteImm {
        bytes: u8,
        imm: u8,
    },
    Compress {
        bytes: u8,
    },
    Expand {
        bytes: u8,
        zeroing: bool,
    },
    ReduceAdd {
        bytes: u8,
        signed: bool,
    },
    ReduceFAdd {
        bytes: u8,
    },
    Eor3,
    Xar {
        bytes: u8,
        rot: u8,
    },
    AesEnc,
    AesDec,
    Sm4Enc,
    CvtI32ToF32,
    CvtF32ToI32Trunc,
    ShuffleFloat32(u8),
}

impl VectorOp {
    pub fn name(self) -> String {
        match self {
            Self::Add(bytes) => format!("vector_add_u{}", bytes * 8),
            Self::Subtract(bytes) => format!("vector_sub_u{}", bytes * 8),
            Self::Multiply(bytes) => format!("vector_mul_u{}", bytes * 8),
            Self::MulU32To64 => "vector_pmuludq".into(),
            Self::Equal(bytes) => format!("vector_cmpeq_u{}", bytes * 8),
            Self::SignedGreater(bytes) => format!("vector_cmpgt_i{}", bytes * 8),
            Self::UnsignedGreaterOrEqual(bytes) => format!("vector_cmphs_u{}", bytes * 8),
            Self::Shuffle32(selectors) => format!("vector_shuffle_u32_{selectors:02x}"),
            Self::ShuffleLow16(selectors) => format!("vector_shuffle_low_u16_{selectors:02x}"),
            Self::ShuffleHigh16(selectors) => format!("vector_shuffle_high_u16_{selectors:02x}"),
            Self::ShuffleBytes => "vector_pshufb".into(),
            Self::TableLookup => "vector_tbl".into(),
            Self::ShiftBytesLeft(n) => format!("vector_pslldq_{n}"),
            Self::ShiftBytesRight(n) => format!("vector_psrldq_{n}"),
            Self::UnpackLow(bytes) => format!("vector_unpack_low_u{}", bytes * 8),
            Self::UnpackHigh(bytes) => format!("vector_unpack_high_u{}", bytes * 8),
            Self::UnzipLow(bytes) => format!("vector_uzp1_u{}", bytes * 8),
            Self::UnzipHigh(bytes) => format!("vector_uzp2_u{}", bytes * 8),
            Self::WidenZeroLow(bytes) => format!("vector_uxtl_u{}", bytes * 8),
            Self::WidenZeroHigh(bytes) => format!("vector_uxtl2_u{}", bytes * 8),
            Self::PackUnsignedSaturate(bytes) => format!("vector_packus_u{}", bytes * 8),
            Self::PackSignedSaturate(bytes) => format!("vector_packss_i{}", bytes * 8),
            Self::And => "vector_and".into(),
            Self::AndNot => "vector_andnot".into(),
            Self::Or => "vector_or".into(),
            Self::Xor => "vector_xor".into(),
            Self::Splat(bytes) => format!("vector_splat_u{}", bytes * 8),
            Self::MoveMask(bytes) => format!("vector_movemask_u{}", bytes * 8),
            Self::Extract { lane, bytes } => format!("vector_get_u{}_lane{lane}", bytes * 8),
            Self::Insert { lane, bytes } => format!("vector_set_u{}_lane{lane}", bytes * 8),
            Self::Shl(bytes) => format!("vector_shl_u{}", bytes * 8),
            Self::LShr(bytes) => format!("vector_lshr_u{}", bytes * 8),
            Self::AShr(bytes) => format!("vector_ashr_i{}", bytes * 8),
            Self::SMin(bytes) => format!("vector_min_i{}", bytes * 8),
            Self::SMax(bytes) => format!("vector_max_i{}", bytes * 8),
            Self::UMin(bytes) => format!("vector_min_u{}", bytes * 8),
            Self::UMax(bytes) => format!("vector_max_u{}", bytes * 8),
            Self::Neg(bytes) => format!("vector_neg_i{}", bytes * 8),
            Self::Abs(bytes) => format!("vector_abs_i{}", bytes * 8),
            Self::FAdd(bytes) => format!("vector_fadd_f{}", bytes * 8),
            Self::FSub(bytes) => format!("vector_fsub_f{}", bytes * 8),
            Self::FMul(bytes) => format!("vector_fmul_f{}", bytes * 8),
            Self::FDiv(bytes) => format!("vector_fdiv_f{}", bytes * 8),
            Self::FMAdd(bytes) => format!("vector_fmadd_f{}", bytes * 8),
            Self::FMSub(bytes) => format!("vector_fmsub_f{}", bytes * 8),
            Self::FNMAdd(bytes) => format!("vector_fnmadd_f{}", bytes * 8),
            Self::FSqrt(bytes) => format!("vector_fsqrt_f{}", bytes * 8),
            Self::FMin(bytes) => format!("vector_fmin_f{}", bytes * 8),
            Self::FMax(bytes) => format!("vector_fmax_f{}", bytes * 8),
            Self::MaskCmpInt { bytes, pred } => {
                format!("vector_mask_cmp_{}_u{}", pred.suffix(), bytes * 8)
            }
            Self::MaskCmpFloat { bytes, pred } => {
                format!("vector_mask_fcmp_{}_f{}", pred.suffix(), bytes * 8)
            }
            Self::SelectMask { bytes, zeroing } => {
                format!(
                    "vector_select_{}_u{}",
                    if zeroing { "z" } else { "m" },
                    bytes * 8
                )
            }
            Self::MaskedLoad {
                bytes,
                zeroing,
                signed_ext,
            } => format!(
                "vector_masked_load_{}_{}{}",
                if zeroing { "z" } else { "m" },
                if signed_ext { "i" } else { "u" },
                bytes * 8
            ),
            Self::MaskedStore { bytes } => format!("vector_masked_store_u{}", bytes * 8),
            Self::CompressStore { bytes } => format!("vector_compress_store_u{}", bytes * 8),
            Self::ExpandLoad { bytes, zeroing } => format!(
                "vector_expand_load_{}_u{}",
                if zeroing { "z" } else { "m" },
                bytes * 8
            ),
            Self::MaskAnd => "mask_and".into(),
            Self::MaskOr => "mask_or".into(),
            Self::MaskAndNot => "mask_andnot".into(),
            Self::MaskXor => "mask_xor".into(),
            Self::MaskNot => "mask_not".into(),
            Self::MaskShiftLeft(imm) => format!("mask_shl_{imm}"),
            Self::MaskShiftRight(imm) => format!("mask_shr_{imm}"),
            Self::PredicateTrue { bytes, pattern } => {
                format!("sve_ptrue_u{}_pat{pattern}", bytes * 8)
            }
            Self::WhileLt {
                bytes,
                signed,
                inclusive,
            } => format!(
                "sve_while{}{}_u{}",
                if inclusive { "le" } else { "lt" },
                if signed { "_s" } else { "_u" },
                bytes * 8
            ),
            Self::SveCnt {
                bytes,
                pattern,
                mul,
            } => format!("sve_cnt_u{}_pat{pattern}_x{mul}", bytes * 8),
            Self::Permute { bytes } => format!("vector_permute_u{}", bytes * 8),
            Self::PermuteImm { bytes, imm } => {
                format!("vector_permute_imm_{imm:02x}_u{}", bytes * 8)
            }
            Self::Compress { bytes } => format!("vector_compress_u{}", bytes * 8),
            Self::Expand { bytes, zeroing } => format!(
                "vector_expand_{}_u{}",
                if zeroing { "z" } else { "m" },
                bytes * 8
            ),
            Self::ReduceAdd { bytes, signed } => format!(
                "vector_reduce_add_{}{}",
                if signed { "i" } else { "u" },
                bytes * 8
            ),
            Self::ReduceFAdd { bytes } => format!("vector_reduce_fadd_f{}", bytes * 8),
            Self::Eor3 => "sve2_eor3".into(),
            Self::Xar { bytes, rot } => format!("sve2_xar_u{}_r{rot}", bytes * 8),
            Self::AesEnc => "sve2_aese".into(),
            Self::AesDec => "sve2_aesd".into(),
            Self::Sm4Enc => "sve2_sm4e".into(),
            Self::CvtI32ToF32 => "vector_cvti32_f32".into(),
            Self::CvtF32ToI32Trunc => "vector_cvtf32_i32_trunc".into(),
            Self::ShuffleFloat32(selectors) => format!("vector_shuf_f32_{selectors:02x}"),
        }
    }

    pub fn evaluate(self, a: u128, b: u128, size: u16) -> Option<u128> {
        if !matches!(size, 1 | 2 | 4 | 8 | 16) {
            return None;
        }
        let wa = [a as u64, (a >> 64) as u64, 0, 0, 0, 0, 0, 0];
        let wb = [b as u64, (b >> 64) as u64, 0, 0, 0, 0, 0, 0];
        let out = self.evaluate_wide(&wa, &wb, &[0; 8], size)?;
        let res = u128::from(out[0]) | (u128::from(out[1]) << 64);
        let bits = u32::from(size) * 8;
        let mask = if bits == 128 {
            u128::MAX
        } else {
            (1u128 << bits) - 1
        };
        Some(res & mask)
    }

    pub fn evaluate_wide(
        self,
        a: &[u64; 8],
        b: &[u64; 8],
        c: &[u64; 8],
        size: u16,
    ) -> Option<[u64; 8]> {
        if !matches!(size, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
            return None;
        }
        let mut out = [0u64; 8];
        let word_count = usize::from(size).div_ceil(8).min(8);

        let lane_read = |arr: &[u64; 8], lane: usize, bytes: u8| -> u64 {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            (arr[word] >> shift) & mask
        };
        let lane_write = |arr: &mut [u64; 8], lane: usize, bytes: u8, val: u64| {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            arr[word] = (arr[word] & !(mask << shift)) | ((val & mask) << shift);
        };
        let sext_lane = |val: u64, bytes: u8| -> i64 {
            match bytes {
                1 => i64::from(val as i8),
                2 => i64::from(val as i16),
                4 => i64::from(val as i32),
                _ => val as i64,
            }
        };

        match self {
            Self::And => {
                for i in 0..word_count {
                    out[i] = a[i] & b[i];
                }
            }
            Self::AndNot => {
                for i in 0..word_count {
                    out[i] = (!a[i]) & b[i];
                }
            }
            Self::Or => {
                for i in 0..word_count {
                    out[i] = a[i] | b[i];
                }
            }
            Self::Xor => {
                for i in 0..word_count {
                    out[i] = a[i] ^ b[i];
                }
            }
            Self::Eor3 => {
                for i in 0..word_count {
                    out[i] = a[i] ^ b[i] ^ c[i];
                }
            }
            Self::MaskAnd => out[0] = a[0] & b[0],
            Self::MaskOr => out[0] = a[0] | b[0],
            Self::MaskAndNot => out[0] = (!a[0]) & b[0],
            Self::MaskXor => out[0] = a[0] ^ b[0],
            Self::MaskNot => out[0] = !a[0],
            Self::MaskShiftLeft(imm) => out[0] = a[0].checked_shl(u32::from(imm)).unwrap_or(0),
            Self::MaskShiftRight(imm) => out[0] = a[0].checked_shr(u32::from(imm)).unwrap_or(0),
            Self::PredicateTrue { bytes, pattern } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let max_lanes = usize::from(size) / usize::from(bytes);
                let active = sve_pattern_count(pattern, max_lanes);
                out[0] = if active >= 64 {
                    u64::MAX
                } else {
                    (1u64 << active) - 1
                };
            }
            Self::WhileLt {
                bytes,
                signed,
                inclusive,
            } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let lanes = (usize::from(size) / usize::from(bytes)).min(64);
                let start = a[0];
                let limit = b[0];
                let mut mask = 0u64;
                for lane in 0..lanes {
                    let ok = if signed {
                        let Some(cur) = (start as i64).checked_add(lane as i64) else {
                            break;
                        };
                        let lim = limit as i64;
                        if inclusive { cur <= lim } else { cur < lim }
                    } else {
                        let Some(cur) = start.checked_add(lane as u64) else {
                            break;
                        };
                        if inclusive { cur <= limit } else { cur < limit }
                    };
                    if !ok {
                        break;
                    }
                    mask |= 1u64 << lane;
                }
                out[0] = mask;
            }
            Self::SelectMask { bytes, zeroing } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let mask = a[0];
                let lanes = usize::from(size) / usize::from(bytes);
                for lane in 0..lanes {
                    let active = (mask >> lane) & 1 != 0;
                    let val = if active {
                        lane_read(b, lane, bytes)
                    } else if zeroing {
                        0
                    } else {
                        lane_read(c, lane, bytes)
                    };
                    lane_write(&mut out, lane, bytes, val);
                }
            }
            Self::Compress { bytes } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let mask = a[0];
                let lanes = usize::from(size) / usize::from(bytes);
                let mut dst_lane = 0usize;
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let val = lane_read(b, lane, bytes);
                        lane_write(&mut out, dst_lane, bytes, val);
                        dst_lane += 1;
                    }
                }
            }
            Self::Expand { bytes, zeroing } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let mask = a[0];
                let lanes = usize::from(size) / usize::from(bytes);
                let mut src_lane = 0usize;
                for lane in 0..lanes {
                    let val = if (mask >> lane) & 1 != 0 {
                        let v = lane_read(b, src_lane, bytes);
                        src_lane += 1;
                        v
                    } else if zeroing {
                        0
                    } else {
                        lane_read(c, lane, bytes)
                    };
                    lane_write(&mut out, lane, bytes, val);
                }
            }
            Self::Permute { bytes } => {
                if !matches!(bytes, 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = usize::from(size) / usize::from(bytes);
                let lane_mask = lanes - 1;
                for lane in 0..lanes {
                    let idx = (lane_read(a, lane, bytes) as usize) & lane_mask;
                    let val = lane_read(b, idx, bytes);
                    lane_write(&mut out, lane, bytes, val);
                }
            }
            Self::PermuteImm { bytes, imm } => {
                if bytes != 8 || !size.is_multiple_of(32) {
                    return None;
                }
                let chunks = usize::from(size) / 32;
                for chunk in 0..chunks {
                    for sub in 0..4 {
                        let sel = usize::from((imm >> (2 * sub)) & 3);
                        out[chunk * 4 + sub] = a[chunk * 4 + sel];
                    }
                }
            }
            Self::ReduceAdd { bytes, signed } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let mask = a[0];
                let lanes = usize::from(size) / usize::from(bytes);
                let mut sum: u64 = 0;
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let v = lane_read(b, lane, bytes);
                        if signed {
                            sum = sum.wrapping_add(sext_lane(v, bytes) as u64);
                        } else {
                            sum = sum.wrapping_add(v);
                        }
                    }
                }
                out[0] = sum;
            }
            Self::ReduceFAdd { bytes } => {
                if !matches!(bytes, 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let mask = a[0];
                let lanes = usize::from(size) / usize::from(bytes);
                if bytes == 4 {
                    let mut sum = 0.0f32;
                    for lane in 0..lanes {
                        if (mask >> lane) & 1 != 0 {
                            sum += f32::from_bits(lane_read(b, lane, 4) as u32);
                        }
                    }
                    out[0] = u64::from(sum.to_bits());
                } else {
                    let mut sum = 0.0f64;
                    for lane in 0..lanes {
                        if (mask >> lane) & 1 != 0 {
                            sum += f64::from_bits(lane_read(b, lane, 8));
                        }
                    }
                    out[0] = sum.to_bits();
                }
            }
            Self::Shuffle32(selectors) => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                for chunk in 0..(usize::from(size) / 16) {
                    let base = chunk * 4;
                    for lane in 0..4 {
                        let src = usize::from((selectors >> (2 * lane)) & 3);
                        let val = lane_read(a, base + src, 4);
                        lane_write(&mut out, base + lane, 4, val);
                    }
                }
            }
            Self::ShuffleFloat32(selectors) => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                for chunk in 0..(usize::from(size) / 16) {
                    let base = chunk * 4;
                    for lane in 0..4 {
                        let src = usize::from((selectors >> (2 * lane)) & 3);
                        let src_vec = if lane < 2 { a } else { b };
                        let val = lane_read(src_vec, base + src, 4);
                        lane_write(&mut out, base + lane, 4, val);
                    }
                }
            }
            Self::ShuffleLow16(selectors) => {
                if size != 16 {
                    return None;
                }
                out[1] = a[1];
                for lane in 0..4 {
                    let src = usize::from((selectors >> (2 * lane)) & 3);
                    let val = lane_read(a, src, 2);
                    lane_write(&mut out, lane, 2, val);
                }
            }
            Self::ShuffleHigh16(selectors) => {
                if size != 16 {
                    return None;
                }
                out[0] = a[0];
                for lane in 0..4 {
                    let src = 4 + usize::from((selectors >> (2 * lane)) & 3);
                    let val = lane_read(a, src, 2);
                    lane_write(&mut out, 4 + lane, 2, val);
                }
            }
            Self::ShuffleBytes => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                for chunk in 0..(usize::from(size) / 16) {
                    let base = chunk * 16;
                    for i in 0..16 {
                        let ctrl = lane_read(b, base + i, 1) as u8;
                        let val = if (ctrl & 0x80) != 0 {
                            0
                        } else {
                            lane_read(a, base + usize::from(ctrl & 0x0f), 1)
                        };
                        lane_write(&mut out, base + i, 1, val);
                    }
                }
            }
            Self::TableLookup => {
                if !matches!(size, 8 | 16) {
                    return None;
                }
                let len = usize::from(size);
                for i in 0..len {
                    let idx = lane_read(b, i, 1) as usize;
                    let val = if idx < len { lane_read(a, idx, 1) } else { 0 };
                    lane_write(&mut out, i, 1, val);
                }
            }
            Self::ShiftBytesLeft(n) | Self::ShiftBytesRight(n) => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                let shift = usize::from(n);
                if shift < 16 {
                    for chunk in 0..(usize::from(size) / 16) {
                        let base = chunk * 16;
                        if matches!(self, Self::ShiftBytesLeft(_)) {
                            for i in shift..16 {
                                let val = lane_read(a, base + i - shift, 1);
                                lane_write(&mut out, base + i, 1, val);
                            }
                        } else {
                            for i in 0..(16 - shift) {
                                let val = lane_read(a, base + i + shift, 1);
                                lane_write(&mut out, base + i, 1, val);
                            }
                        }
                    }
                }
            }
            Self::UnpackLow(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes) * 2) {
                    return None;
                }
                let chunk_bytes = usize::from(size).min(16);
                let chunks = (usize::from(size) / chunk_bytes).max(1);
                let lanes_per_chunk = chunk_bytes / usize::from(bytes);
                for chunk in 0..chunks {
                    let base = chunk * lanes_per_chunk;
                    for i in 0..(lanes_per_chunk / 2) {
                        let la = lane_read(a, base + i, bytes);
                        let lb = lane_read(b, base + i, bytes);
                        lane_write(&mut out, base + 2 * i, bytes, la);
                        lane_write(&mut out, base + 2 * i + 1, bytes, lb);
                    }
                }
            }
            Self::UnpackHigh(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes) * 2) {
                    return None;
                }
                let chunk_bytes = usize::from(size).min(16);
                let chunks = (usize::from(size) / chunk_bytes).max(1);
                let lanes_per_chunk = chunk_bytes / usize::from(bytes);
                let half = lanes_per_chunk / 2;
                for chunk in 0..chunks {
                    let base = chunk * lanes_per_chunk;
                    for i in 0..half {
                        let la = lane_read(a, base + half + i, bytes);
                        let lb = lane_read(b, base + half + i, bytes);
                        lane_write(&mut out, base + 2 * i, bytes, la);
                        lane_write(&mut out, base + 2 * i + 1, bytes, lb);
                    }
                }
            }
            Self::UnzipLow(bytes) | Self::UnzipHigh(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes) * 2) {
                    return None;
                }
                let lanes = usize::from(size) / usize::from(bytes);
                let half = lanes / 2;
                let odd = usize::from(matches!(self, Self::UnzipHigh(_)));
                for i in 0..half {
                    lane_write(&mut out, i, bytes, lane_read(a, 2 * i + odd, bytes));
                    lane_write(&mut out, half + i, bytes, lane_read(b, 2 * i + odd, bytes));
                }
            }
            Self::WidenZeroLow(in_bytes) | Self::WidenZeroHigh(in_bytes) => {
                if !matches!(in_bytes, 1 | 2 | 4) || size != 16 {
                    return None;
                }
                let out_bytes = in_bytes * 2;
                let out_lanes = 16 / usize::from(out_bytes);
                let base_lane = if matches!(self, Self::WidenZeroHigh(_)) {
                    out_lanes
                } else {
                    0
                };
                for i in 0..out_lanes {
                    lane_write(
                        &mut out,
                        i,
                        out_bytes,
                        lane_read(a, base_lane + i, in_bytes),
                    );
                }
            }
            Self::PackUnsignedSaturate(dst_bytes) => {
                if !matches!(dst_bytes, 1 | 2) || !size.is_multiple_of(16) {
                    return None;
                }
                let src_bytes = dst_bytes * 2;
                let chunks = (usize::from(size) / 16).max(1);
                let src_lanes = 16 / usize::from(src_bytes);
                let dst_lanes = 16 / usize::from(dst_bytes);
                let clamp_u = |raw: u64| -> u64 {
                    if dst_bytes == 1 {
                        let s = (raw as u16) as i16;
                        s.clamp(0, i16::from(u8::MAX)) as u64
                    } else {
                        let s = (raw as u32) as i32;
                        s.clamp(0, i32::from(u16::MAX)) as u64
                    }
                };
                for chunk in 0..chunks {
                    let src_base = chunk * src_lanes;
                    let dst_base = chunk * dst_lanes;
                    for i in 0..src_lanes {
                        lane_write(
                            &mut out,
                            dst_base + i,
                            dst_bytes,
                            clamp_u(lane_read(a, src_base + i, src_bytes)),
                        );
                        lane_write(
                            &mut out,
                            dst_base + src_lanes + i,
                            dst_bytes,
                            clamp_u(lane_read(b, src_base + i, src_bytes)),
                        );
                    }
                }
            }
            Self::PackSignedSaturate(dst_bytes) => {
                if !matches!(dst_bytes, 1 | 2) || !size.is_multiple_of(16) {
                    return None;
                }
                let src_bytes = dst_bytes * 2;
                let chunks = (usize::from(size) / 16).max(1);
                let src_lanes = 16 / usize::from(src_bytes);
                let dst_lanes = 16 / usize::from(dst_bytes);
                let clamp_s = |raw: u64| -> u64 {
                    if dst_bytes == 1 {
                        let s = (raw as u16) as i16;
                        let clamped = s.clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8;
                        u64::from(clamped as u8)
                    } else {
                        let s = (raw as u32) as i32;
                        let clamped = s.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                        u64::from(clamped as u16)
                    }
                };
                for chunk in 0..chunks {
                    let src_base = chunk * src_lanes;
                    let dst_base = chunk * dst_lanes;
                    for i in 0..src_lanes {
                        lane_write(
                            &mut out,
                            dst_base + i,
                            dst_bytes,
                            clamp_s(lane_read(a, src_base + i, src_bytes)),
                        );
                        lane_write(
                            &mut out,
                            dst_base + src_lanes + i,
                            dst_bytes,
                            clamp_s(lane_read(b, src_base + i, src_bytes)),
                        );
                    }
                }
            }
            Self::Extract { lane, bytes } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let max_lanes = usize::from(size.max(16)) / usize::from(bytes);
                if usize::from(lane) >= max_lanes {
                    return None;
                }
                out[0] = lane_read(a, usize::from(lane), bytes);
            }
            Self::Insert { lane, bytes } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) {
                    return None;
                }
                let max_lanes = usize::from(size) / usize::from(bytes);
                if usize::from(lane) >= max_lanes {
                    return None;
                }
                out = *a;
                lane_write(&mut out, usize::from(lane), bytes, b[0]);
            }
            Self::Splat(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = usize::from(size) / usize::from(bytes);
                let val = lane_read(a, 0, bytes);
                for lane in 0..lanes {
                    lane_write(&mut out, lane, bytes, val);
                }
            }
            Self::MoveMask(bytes) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = (usize::from(size) / usize::from(bytes)).min(64);
                let sign_bit = u64::from(bytes) * 8 - 1;
                let mut mask = 0u64;
                for lane in 0..lanes {
                    let val = lane_read(a, lane, bytes);
                    if ((val >> sign_bit) & 1) != 0 {
                        mask |= 1u64 << lane;
                    }
                }
                out[0] = mask;
            }
            Self::MaskCmpInt { bytes, pred } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = (usize::from(size) / usize::from(bytes)).min(64);
                let mut mask = 0u64;
                for lane in 0..lanes {
                    let la = lane_read(a, lane, bytes);
                    let lb = lane_read(b, lane, bytes);
                    let sa = sext_lane(la, bytes);
                    let sb = sext_lane(lb, bytes);
                    let hit = match pred {
                        VectorCmpPred::Eq => la == lb,
                        VectorCmpPred::Ne => la != lb,
                        VectorCmpPred::Lt => sa < sb,
                        VectorCmpPred::Le => sa <= sb,
                        VectorCmpPred::Gt => sa > sb,
                        VectorCmpPred::Ge => sa >= sb,
                        VectorCmpPred::ULt => la < lb,
                        VectorCmpPred::ULe => la <= lb,
                        VectorCmpPred::UGt => la > lb,
                        VectorCmpPred::UGe => la >= lb,
                        VectorCmpPred::Ord | VectorCmpPred::Unord => false,
                    };
                    if hit {
                        mask |= 1u64 << lane;
                    }
                }
                out[0] = mask;
            }
            Self::MaskCmpFloat { bytes, pred } => {
                if !matches!(bytes, 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = (usize::from(size) / usize::from(bytes)).min(64);
                let mut mask = 0u64;
                for lane in 0..lanes {
                    let (fa, fb) = if bytes == 4 {
                        (
                            f64::from(f32::from_bits(lane_read(a, lane, 4) as u32)),
                            f64::from(f32::from_bits(lane_read(b, lane, 4) as u32)),
                        )
                    } else {
                        (
                            f64::from_bits(lane_read(a, lane, 8)),
                            f64::from_bits(lane_read(b, lane, 8)),
                        )
                    };
                    let hit = match pred {
                        VectorCmpPred::Eq => fa == fb,
                        VectorCmpPred::Ne => fa != fb,
                        VectorCmpPred::Lt | VectorCmpPred::ULt => fa < fb,
                        VectorCmpPred::Le | VectorCmpPred::ULe => fa <= fb,
                        VectorCmpPred::Gt | VectorCmpPred::UGt => fa > fb,
                        VectorCmpPred::Ge | VectorCmpPred::UGe => fa >= fb,
                        VectorCmpPred::Ord => !fa.is_nan() && !fb.is_nan(),
                        VectorCmpPred::Unord => fa.is_nan() || fb.is_nan(),
                    };
                    if hit {
                        mask |= 1u64 << lane;
                    }
                }
                out[0] = mask;
            }
            Self::Add(bytes)
            | Self::Subtract(bytes)
            | Self::Multiply(bytes)
            | Self::Equal(bytes)
            | Self::SignedGreater(bytes)
            | Self::UnsignedGreaterOrEqual(bytes)
            | Self::Shl(bytes)
            | Self::LShr(bytes)
            | Self::AShr(bytes)
            | Self::SMin(bytes)
            | Self::SMax(bytes)
            | Self::UMin(bytes)
            | Self::UMax(bytes)
            | Self::Neg(bytes)
            | Self::Abs(bytes)
            | Self::Xar { bytes, .. } => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let bits = u32::from(bytes) * 8;
                let lane_mask = if bytes == 8 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                let lanes = usize::from(size) / usize::from(bytes);
                for lane in 0..lanes {
                    let la = lane_read(a, lane, bytes);
                    let lb = lane_read(b, lane, bytes);
                    let sa = sext_lane(la, bytes);
                    let sb = sext_lane(lb, bytes);
                    let value = match self {
                        Self::Add(_) => la.wrapping_add(lb),
                        Self::Subtract(_) => la.wrapping_sub(lb),
                        Self::Multiply(_) => la.wrapping_mul(lb),
                        Self::Equal(_) => {
                            if la == lb {
                                lane_mask
                            } else {
                                0
                            }
                        }
                        Self::SignedGreater(_) => {
                            if sa > sb {
                                lane_mask
                            } else {
                                0
                            }
                        }
                        Self::UnsignedGreaterOrEqual(_) => {
                            if la >= lb {
                                lane_mask
                            } else {
                                0
                            }
                        }
                        Self::Shl(_) => {
                            if lb >= u64::from(bits) {
                                0
                            } else {
                                (la << (lb as u32)) & lane_mask
                            }
                        }
                        Self::LShr(_) => {
                            if lb >= u64::from(bits) {
                                0
                            } else {
                                la >> (lb as u32)
                            }
                        }
                        Self::AShr(_) => (sa >> (lb.min(u64::from(bits - 1)) as u32)) as u64,
                        Self::SMin(_) => (sa.min(sb)) as u64,
                        Self::SMax(_) => (sa.max(sb)) as u64,
                        Self::UMin(_) => la.min(lb),
                        Self::UMax(_) => la.max(lb),
                        Self::Neg(_) => la.wrapping_neg(),
                        Self::Abs(_) => sa.wrapping_abs() as u64,
                        Self::Xar { rot, .. } => {
                            let x = (la ^ lb) & lane_mask;
                            let r = u32::from(rot) % bits;
                            if r == 0 {
                                x
                            } else {
                                ((x >> r) | (x << (bits - r))) & lane_mask
                            }
                        }
                        _ => unreachable!(),
                    };
                    lane_write(&mut out, lane, bytes, value);
                }
            }
            Self::MulU32To64 => {
                if !size.is_multiple_of(8) {
                    return None;
                }
                for lane in 0..(usize::from(size) / 8) {
                    let lo_a = lane_read(a, lane, 8) & 0xffff_ffff;
                    let lo_b = lane_read(b, lane, 8) & 0xffff_ffff;
                    lane_write(&mut out, lane, 8, lo_a.wrapping_mul(lo_b));
                }
            }
            Self::FAdd(bytes)
            | Self::FSub(bytes)
            | Self::FMul(bytes)
            | Self::FDiv(bytes)
            | Self::FMAdd(bytes)
            | Self::FMSub(bytes)
            | Self::FNMAdd(bytes)
            | Self::FSqrt(bytes)
            | Self::FMin(bytes)
            | Self::FMax(bytes) => {
                if !matches!(bytes, 4 | 8) || !size.is_multiple_of(u16::from(bytes)) {
                    return None;
                }
                let lanes = usize::from(size) / usize::from(bytes);
                for lane in 0..lanes {
                    let va = lane_read(a, lane, bytes);
                    let vb = lane_read(b, lane, bytes);
                    let vc = lane_read(c, lane, bytes);
                    let res = if bytes == 4 {
                        let fa = f32::from_bits(va as u32);
                        let fb = f32::from_bits(vb as u32);
                        let fc = f32::from_bits(vc as u32);
                        let r = match self {
                            Self::FAdd(_) => fa + fb,
                            Self::FSub(_) => fa - fb,
                            Self::FMul(_) => fa * fb,
                            Self::FDiv(_) => fa / fb,
                            Self::FMAdd(_) => fa.mul_add(fb, fc),
                            Self::FMSub(_) => fa.mul_add(fb, -fc),
                            Self::FNMAdd(_) => (-fa).mul_add(fb, fc),
                            Self::FSqrt(_) => fa.sqrt(),
                            Self::FMin(_) => fa.min(fb),
                            Self::FMax(_) => fa.max(fb),
                            _ => unreachable!(),
                        };
                        u64::from(r.to_bits())
                    } else {
                        let fa = f64::from_bits(va);
                        let fb = f64::from_bits(vb);
                        let fc = f64::from_bits(vc);
                        let r = match self {
                            Self::FAdd(_) => fa + fb,
                            Self::FSub(_) => fa - fb,
                            Self::FMul(_) => fa * fb,
                            Self::FDiv(_) => fa / fb,
                            Self::FMAdd(_) => fa.mul_add(fb, fc),
                            Self::FMSub(_) => fa.mul_add(fb, -fc),
                            Self::FNMAdd(_) => (-fa).mul_add(fb, fc),
                            Self::FSqrt(_) => fa.sqrt(),
                            Self::FMin(_) => fa.min(fb),
                            Self::FMax(_) => fa.max(fb),
                            _ => unreachable!(),
                        };
                        r.to_bits()
                    };
                    lane_write(&mut out, lane, bytes, res);
                }
            }
            Self::CvtI32ToF32 => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                for lane in 0..(usize::from(size) / 4) {
                    let s = lane_read(a, lane, 4) as i32;
                    lane_write(&mut out, lane, 4, u64::from((s as f32).to_bits()));
                }
            }
            Self::CvtF32ToI32Trunc => {
                if !matches!(size, 16 | 32 | 64) {
                    return None;
                }
                for lane in 0..(usize::from(size) / 4) {
                    let f = f32::from_bits(lane_read(a, lane, 4) as u32);
                    let v = if f.is_nan() || f < (i32::MIN as f32) || f >= 2147483648.0f32 {
                        i32::MIN
                    } else {
                        f as i32
                    };
                    lane_write(&mut out, lane, 4, u64::from(v as u32));
                }
            }
            Self::MaskedLoad { .. }
            | Self::MaskedStore { .. }
            | Self::CompressStore { .. }
            | Self::ExpandLoad { .. }
            | Self::SveCnt { .. }
            | Self::AesEnc
            | Self::AesDec
            | Self::Sm4Enc => return None,
        }

        let mask_words = usize::from(size) / 8;
        if mask_words > 0 && mask_words < 8 {
            for slot in &mut out[mask_words..] {
                *slot = 0;
            }
        }
        Some(out)
    }
}

pub fn sve_pattern_count(pattern: u8, max_lanes: usize) -> usize {
    let want = match pattern {
        0 => max_lanes, // pow2 rounded down below
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 5,
        6 => 6,
        7 => 7,
        8 => 8,
        9 => 16,
        10 => 32,
        11 => 64,
        12 => 128,
        13 => 256,
        29 => max_lanes - (max_lanes % 4),
        30 => max_lanes - (max_lanes % 2),
        31 => max_lanes,
        _ => max_lanes,
    };
    if pattern == 0 {
        let mut p = 1;
        while p * 2 <= max_lanes {
            p *= 2;
        }
        p.min(max_lanes)
    } else {
        want.min(max_lanes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse2_byte_splat_sequence_broadcasts_lane_zero() {
        let mut v = 0x5Au128;
        v = VectorOp::UnpackLow(1).evaluate(v, v, 16).unwrap();
        assert_eq!(v & 0xFFFF, 0x5A5A);
        v = VectorOp::ShuffleLow16(0).evaluate(v, 0, 16).unwrap();
        assert_eq!(v & 0xFFFF_FFFF_FFFF_FFFF, 0x5A5A_5A5A_5A5A_5A5A);
        v = VectorOp::Shuffle32(0x44).evaluate(v, 0, 16).unwrap();
        assert_eq!(v, 0x5A5A_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A);
    }

    #[test]
    fn wide_512bit_masked_fma_and_compress_evaluate_accurately() {
        let a = [
            1u64 | (2 << 32),
            3 | (4 << 32),
            5 | (6 << 32),
            7 | (8 << 32),
            0,
            0,
            0,
            0,
        ];
        let b = [
            10u64 | (20 << 32),
            30 | (40 << 32),
            50 | (60 << 32),
            70 | (80 << 32),
            0,
            0,
            0,
            0,
        ];
        let sum = VectorOp::Add(4).evaluate_wide(&a, &b, &[0; 8], 64).unwrap();
        assert_eq!(sum[0], 11 | (22 << 32));
        // Mask keeps lanes 0, 2, 5 (0b0010_0101)
        let mask = [0b10_0101u64, 0, 0, 0, 0, 0, 0, 0];
        let sel = VectorOp::SelectMask {
            bytes: 4,
            zeroing: true,
        }
        .evaluate_wide(&mask, &sum, &[0; 8], 64)
        .unwrap();
        assert_eq!(sel[0], 11);
        assert_eq!(sel[1], 33);
        assert_eq!(sel[2], 66 << 32);

        let comp = VectorOp::Compress { bytes: 4 }
            .evaluate_wide(&mask, &sum, &[0; 8], 64)
            .unwrap();
        assert_eq!(comp[0], 11 | (33 << 32));
        assert_eq!(comp[1], 66);
    }

    #[test]
    fn neon_unzip_widen_cmphs_and_tbl_evaluate_accurately() {
        let mut a = [0u64; 8];
        a[0] = 0x0102_0304_0506_0708;
        a[1] = 0x090A_0B0C_0D0E_0F10;
        let mut b = [0u64; 8];
        b[0] = 0x0202_0202_0202_0202;
        b[1] = 0x0A0A_0A0A_0A0A_0A0A;
        let z = [0u64; 8];
        let cmp = VectorOp::UnsignedGreaterOrEqual(1)
            .evaluate_wide(&a, &b, &z, 16)
            .unwrap();
        assert_eq!(
            VectorOp::UnsignedGreaterOrEqual(1).name(),
            "vector_cmphs_u8"
        );
        assert_eq!(&cmp[..2], &[0x00FF_FFFF_FFFF_FFFF, 0x00FF_FFFF_FFFF_FFFF]);

        let mut ua = [0u64; 8];
        ua[0] = 0x0000_0002_0000_0001;
        ua[1] = 0x0000_0004_0000_0003;
        let mut ub = [0u64; 8];
        ub[0] = 0x0000_0006_0000_0005;
        ub[1] = 0x0000_0008_0000_0007;
        let uzp1 = VectorOp::UnzipLow(4)
            .evaluate_wide(&ua, &ub, &z, 16)
            .unwrap();
        let uzp2 = VectorOp::UnzipHigh(4)
            .evaluate_wide(&ua, &ub, &z, 16)
            .unwrap();
        assert_eq!(&uzp1[..2], &[0x0000_0003_0000_0001, 0x0000_0007_0000_0005]);
        assert_eq!(&uzp2[..2], &[0x0000_0004_0000_0002, 0x0000_0008_0000_0006]);

        let mut wsrc = [0u64; 8];
        wsrc[0] = 0x0706_0504_0302_0100;
        wsrc[1] = 0x0F0E_0D0C_0B0A_0908;
        let wlo = VectorOp::WidenZeroLow(1)
            .evaluate_wide(&wsrc, &z, &z, 16)
            .unwrap();
        assert_eq!(&wlo[..2], &[0x0003_0002_0001_0000, 0x0007_0006_0005_0004]);
        let whi = VectorOp::WidenZeroHigh(1)
            .evaluate_wide(&wsrc, &z, &z, 16)
            .unwrap();
        assert_eq!(&whi[..2], &[0x000B_000A_0009_0008, 0x000F_000E_000D_000C]);

        let mut tbl_src = [0u64; 8];
        tbl_src[0] = 0x7060_5040_3020_1000;
        tbl_src[1] = 0xF0E0_D0C0_B0A0_9080;
        let mut tbl_idx = [0u64; 8];
        tbl_idx[0] = 0x10_0F_00_01_02_03_04_05;
        tbl_idx[1] = 0xFF_0E_0C_0A_08_06_04_02;
        let tbl = VectorOp::TableLookup
            .evaluate_wide(&tbl_src, &tbl_idx, &z, 16)
            .unwrap();
        assert_eq!(VectorOp::TableLookup.name(), "vector_tbl");
        assert_eq!(
            &tbl[..2],
            &[0x00_F0_00_10_20_30_40_50, 0x00_E0_C0_A0_80_60_40_20]
        );

        let mut mm_src = [0u64; 8];
        mm_src[0] = 0x80_01_80_00_7F_80_00_FF;
        mm_src[1] = 0x80_7F_80_01_80_00_FF_7F;
        let mm = VectorOp::MoveMask(1)
            .evaluate_wide(&mm_src, &z, &z, 16)
            .unwrap();
        assert_eq!(VectorOp::MoveMask(1).name(), "vector_movemask_u8");
        assert_eq!(mm[0], 0xAA_A5);
    }
}
