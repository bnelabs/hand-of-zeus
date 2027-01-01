//! On-demand ISO C11 helper emission for WebAssembly scalar FP, trunc-sat,
//! reinterpret, and SIMD128 `Op::CallOther` operations in `export-c`.

use super::emit::FuncEmitCtx;
use std::collections::BTreeSet;
use zeus_ir::ir::ZirInsn;

const WASM_SIMD_COMMON_HEADER: &str = r#"#ifndef HOZ_WASM_SIMD_HELPERS_H
#define HOZ_WASM_SIMD_HELPERS_H
#include <math.h>
#include <stdint.h>
#include <string.h>

extern uint64_t hoz_wasm_mem_load(uint32_t ea, uint32_t bytes, uint32_t mem_idx);
extern void hoz_wasm_mem_store(uint32_t ea, uint64_t val, uint32_t bytes, uint32_t mem_idx);

static inline void hoz_w_unpack(hoz_u128 v, uint8_t out[16]) {
    memcpy(out, &v.lo, 8);
    memcpy(out + 8, &v.hi, 8);
}
static inline hoz_u128 hoz_w_pack(const uint8_t in[16]) {
    hoz_u128 r;
    memcpy(&r.lo, in, 8);
    memcpy(&r.hi, in + 8, 8);
    return r;
}
static inline uint16_t hoz_w_u16(const uint8_t b[16], int i) {
    uint16_t v; memcpy(&v, b + i * 2, 2); return v;
}
static inline void hoz_w_set_u16(uint8_t b[16], int i, uint16_t v) {
    memcpy(b + i * 2, &v, 2);
}
static inline uint32_t hoz_w_u32(const uint8_t b[16], int i) {
    uint32_t v; memcpy(&v, b + i * 4, 4); return v;
}
static inline void hoz_w_set_u32(uint8_t b[16], int i, uint32_t v) {
    memcpy(b + i * 4, &v, 4);
}
static inline uint64_t hoz_w_u64(const uint8_t b[16], int i) {
    uint64_t v; memcpy(&v, b + i * 8, 8); return v;
}
static inline void hoz_w_set_u64(uint8_t b[16], int i, uint64_t v) {
    memcpy(b + i * 8, &v, 8);
}
static inline float hoz_w_f32(uint32_t bits) {
    float f; memcpy(&f, &bits, 4); return f;
}
static inline uint32_t hoz_w_f32_bits(float f) {
    uint32_t u; memcpy(&u, &f, 4); return u;
}
static inline double hoz_w_f64(uint64_t bits) {
    double d; memcpy(&d, &bits, 8); return d;
}
static inline uint64_t hoz_w_f64_bits(double d) {
    uint64_t u; memcpy(&u, &d, 8); return u;
}
static inline float hoz_w_fmin_f32(float a, float b) {
    if (a != a || b != b) return hoz_w_f32(0x7fc00000u);
    if (a == 0.0f && b == 0.0f) return hoz_w_f32(hoz_w_f32_bits(a) | hoz_w_f32_bits(b));
    return a < b ? a : b;
}
static inline float hoz_w_fmax_f32(float a, float b) {
    if (a != a || b != b) return hoz_w_f32(0x7fc00000u);
    if (a == 0.0f && b == 0.0f) return hoz_w_f32(hoz_w_f32_bits(a) & hoz_w_f32_bits(b));
    return a > b ? a : b;
}
static inline double hoz_w_fmin_f64(double a, double b) {
    if (a != a || b != b) return hoz_w_f64(UINT64_C(0x7ff8000000000000));
    if (a == 0.0 && b == 0.0) return hoz_w_f64(hoz_w_f64_bits(a) | hoz_w_f64_bits(b));
    return a < b ? a : b;
}
static inline double hoz_w_fmax_f64(double a, double b) {
    if (a != a || b != b) return hoz_w_f64(UINT64_C(0x7ff8000000000000));
    if (a == 0.0 && b == 0.0) return hoz_w_f64(hoz_w_f64_bits(a) & hoz_w_f64_bits(b));
    return a > b ? a : b;
}
static inline int32_t hoz_w_trunc_sat_f32_s(float x) {
    if (x != x) return 0;
    if (x >= 2147483648.0f) return INT32_MAX;
    if (x < -2147483648.0f) return INT32_MIN;
    return (int32_t)x;
}
static inline uint32_t hoz_w_trunc_sat_f32_u(float x) {
    if (x != x || x <= -1.0f) return 0u;
    if (x >= 4294967296.0f) return UINT32_MAX;
    return (uint32_t)x;
}
static inline int32_t hoz_w_trunc_sat_f64_s(double x) {
    if (x != x) return 0;
    if (x >= 2147483648.0) return INT32_MAX;
    if (x <= -2147483649.0) return INT32_MIN;
    return (int32_t)x;
}
static inline uint32_t hoz_w_trunc_sat_f64_u(double x) {
    if (x != x || x <= -1.0) return 0u;
    if (x >= 4294967296.0) return UINT32_MAX;
    return (uint32_t)x;
}
static inline int64_t hoz_w_trunc_sat_f32_s64(float x) {
    if (x != x) return 0;
    if (x >= 9223372036854775808.0f) return INT64_MAX;
    if (x < -9223372036854775808.0f) return INT64_MIN;
    return (int64_t)x;
}
static inline uint64_t hoz_w_trunc_sat_f32_u64(float x) {
    if (x != x || x <= -1.0f) return 0ULL;
    if (x >= 18446744073709551616.0f) return UINT64_MAX;
    return (uint64_t)x;
}
static inline int64_t hoz_w_trunc_sat_f64_s64(double x) {
    if (x != x) return 0;
    if (x >= 9223372036854775808.0) return INT64_MAX;
    if (x < -9223372036854775808.0) return INT64_MIN;
    return (int64_t)x;
}
static inline uint64_t hoz_w_trunc_sat_f64_u64(double x) {
    if (x != x || x <= -1.0) return 0ULL;
    if (x >= 18446744073709551616.0) return UINT64_MAX;
    return (uint64_t)x;
}
static inline int8_t hoz_w_sat_i8(int32_t v) { return v < -128 ? -128 : (v > 127 ? 127 : (int8_t)v); }
static inline uint8_t hoz_w_sat_u8(int32_t v) { return v < 0 ? 0u : (v > 255 ? 255u : (uint8_t)v); }
static inline int16_t hoz_w_sat_i16(int32_t v) { return v < -32768 ? -32768 : (v > 32767 ? 32767 : (int16_t)v); }
static inline uint16_t hoz_w_sat_u16(int32_t v) { return v < 0 ? 0u : (v > 65535 ? 65535u : (uint16_t)v); }
static inline uint8_t hoz_w_pop8(uint8_t x) {
    uint8_t c = 0u;
    while (x) { c = (uint8_t)(c + (x & 1u)); x >>= 1; }
    return c;
}
static inline hoz_u128 hoz_w_v128_const(uint64_t lo, uint64_t hi) { hoz_u128 r = {lo, hi}; return r; }
static inline hoz_u128 hoz_w_v128_select(uint64_t c, hoz_u128 a, hoz_u128 b) { return c ? a : b; }
static inline hoz_u128 hoz_w_v128_load(uint32_t base, uint64_t off, uint32_t mem) {
    uint32_t ea = base + (uint32_t)off;
    hoz_u128 r = { hoz_wasm_mem_load(ea, 8u, mem), hoz_wasm_mem_load(ea + 8u, 8u, mem) };
    return r;
}
static inline void hoz_w_v128_store(uint32_t base, hoz_u128 v, uint64_t off, uint32_t mem) {
    uint32_t ea = base + (uint32_t)off;
    hoz_wasm_mem_store(ea, v.lo, 8u, mem);
    hoz_wasm_mem_store(ea + 8u, v.hi, 8u, mem);
}
static inline hoz_u128 hoz_w_v128_not(hoz_u128 a) { hoz_u128 r = {~a.lo, ~a.hi}; return r; }
static inline hoz_u128 hoz_w_v128_and(hoz_u128 a, hoz_u128 b) { hoz_u128 r = {a.lo & b.lo, a.hi & b.hi}; return r; }
static inline hoz_u128 hoz_w_v128_andnot(hoz_u128 a, hoz_u128 b) { hoz_u128 r = {a.lo & ~b.lo, a.hi & ~b.hi}; return r; }
static inline hoz_u128 hoz_w_v128_or(hoz_u128 a, hoz_u128 b) { hoz_u128 r = {a.lo | b.lo, a.hi | b.hi}; return r; }
static inline hoz_u128 hoz_w_v128_xor(hoz_u128 a, hoz_u128 b) { hoz_u128 r = {a.lo ^ b.lo, a.hi ^ b.hi}; return r; }
static inline hoz_u128 hoz_w_v128_bitselect(hoz_u128 a, hoz_u128 b, hoz_u128 c) {
    hoz_u128 r = {(a.lo & c.lo) | (b.lo & ~c.lo), (a.hi & c.hi) | (b.hi & ~c.hi)};
    return r;
}
static inline uint64_t hoz_w_v128_any_true(hoz_u128 a) { return (a.lo != 0ULL || a.hi != 0ULL) ? 1ULL : 0ULL; }
static inline hoz_u128 hoz_w_i8x16_shuffle(hoz_u128 a, hoz_u128 b, uint64_t lo, uint64_t hi) {
    uint8_t cat[32], out[16];
    hoz_w_unpack(a, cat);
    hoz_w_unpack(b, cat + 16);
    for (int i = 0; i < 8; i++) {
        out[i] = cat[((lo >> (i * 8)) & 0x1Fu)];
        out[8 + i] = cat[((hi >> (i * 8)) & 0x1Fu)];
    }
    return hoz_w_pack(out);
}
static inline hoz_u128 hoz_w_i8x16_swizzle(hoz_u128 a, hoz_u128 b) {
    uint8_t av[16], bv[16], out[16];
    hoz_w_unpack(a, av);
    hoz_w_unpack(b, bv);
    for (int i = 0; i < 16; i++) out[i] = bv[i] < 16u ? av[bv[i]] : 0u;
    return hoz_w_pack(out);
}
"#;

fn is_wasm_scalar_op(name: &str) -> bool {
    matches!(
        name,
        "wasm_ref_is_null"
            | "double_to_bits"
            | "double_from_bits"
            | "float_to_bits"
            | "float_from_bits"
            | "wasm_f32_abs"
            | "wasm_f32_neg"
            | "wasm_f32_ceil"
            | "wasm_f32_floor"
            | "wasm_f32_trunc"
            | "wasm_f32_nearest"
            | "wasm_f32_sqrt"
            | "wasm_f32_min"
            | "wasm_f32_max"
            | "wasm_f32_copysign"
            | "wasm_f32_demote_f64"
            | "wasm_f32_eq"
            | "wasm_f32_ne"
            | "wasm_f32_lt"
            | "wasm_f32_gt"
            | "wasm_f32_le"
            | "wasm_f32_ge"
            | "wasm_f64_abs"
            | "wasm_f64_neg"
            | "wasm_f64_ceil"
            | "wasm_f64_floor"
            | "wasm_f64_trunc"
            | "wasm_f64_nearest"
            | "wasm_f64_sqrt"
            | "wasm_f64_min"
            | "wasm_f64_max"
            | "wasm_f64_copysign"
            | "wasm_f64_promote_f32"
            | "wasm_f64_eq"
            | "wasm_f64_ne"
            | "wasm_f64_lt"
            | "wasm_f64_gt"
            | "wasm_f64_le"
            | "wasm_f64_ge"
            | "wasm_i32_trunc_sat_f32_s"
            | "wasm_i32_trunc_sat_f32_u"
            | "wasm_i32_trunc_sat_f64_s"
            | "wasm_i32_trunc_sat_f64_u"
            | "wasm_i64_trunc_sat_f32_s"
            | "wasm_i64_trunc_sat_f32_u"
            | "wasm_i64_trunc_sat_f64_s"
            | "wasm_i64_trunc_sat_f64_u"
    )
}

fn is_supported_wasm_simd_op(name: &str) -> bool {
    matches!(
        name,
        "wasm_v128_const"
            | "wasm_v128_select"
            | "wasm_v128_load"
            | "wasm_v128_store"
            | "wasm_v128_load8x8_s"
            | "wasm_v128_load8x8_u"
            | "wasm_v128_load16x4_s"
            | "wasm_v128_load16x4_u"
            | "wasm_v128_load32x2_s"
            | "wasm_v128_load32x2_u"
            | "wasm_v128_load8_splat"
            | "wasm_v128_load16_splat"
            | "wasm_v128_load32_splat"
            | "wasm_v128_load64_splat"
            | "wasm_v128_load32_zero"
            | "wasm_v128_load64_zero"
            | "wasm_v128_load8_lane"
            | "wasm_v128_load16_lane"
            | "wasm_v128_load32_lane"
            | "wasm_v128_load64_lane"
            | "wasm_v128_store8_lane"
            | "wasm_v128_store16_lane"
            | "wasm_v128_store32_lane"
            | "wasm_v128_store64_lane"
            | "wasm_v128_not"
            | "wasm_v128_and"
            | "wasm_v128_andnot"
            | "wasm_v128_or"
            | "wasm_v128_xor"
            | "wasm_v128_bitselect"
            | "wasm_v128_any_true"
            | "wasm_i8x16_shuffle"
            | "wasm_i8x16_swizzle"
            | "wasm_i8x16_splat"
            | "wasm_i16x8_splat"
            | "wasm_i32x4_splat"
            | "wasm_f32x4_splat"
            | "wasm_i64x2_splat"
            | "wasm_f64x2_splat"
            | "wasm_i8x16_extract_lane_s"
            | "wasm_i8x16_extract_lane_u"
            | "wasm_i16x8_extract_lane_s"
            | "wasm_i16x8_extract_lane_u"
            | "wasm_i32x4_extract_lane"
            | "wasm_f32x4_extract_lane"
            | "wasm_i64x2_extract_lane"
            | "wasm_f64x2_extract_lane"
            | "wasm_i8x16_replace_lane"
            | "wasm_i16x8_replace_lane"
            | "wasm_i32x4_replace_lane"
            | "wasm_f32x4_replace_lane"
            | "wasm_i64x2_replace_lane"
            | "wasm_f64x2_replace_lane"
            | "wasm_i8x16_all_true"
            | "wasm_i16x8_all_true"
            | "wasm_i32x4_all_true"
            | "wasm_i64x2_all_true"
            | "wasm_i8x16_bitmask"
            | "wasm_i16x8_bitmask"
            | "wasm_i32x4_bitmask"
            | "wasm_i64x2_bitmask"
            | "wasm_i8x16_shl"
            | "wasm_i8x16_shr_s"
            | "wasm_i8x16_shr_u"
            | "wasm_i16x8_shl"
            | "wasm_i16x8_shr_s"
            | "wasm_i16x8_shr_u"
            | "wasm_i32x4_shl"
            | "wasm_i32x4_shr_s"
            | "wasm_i32x4_shr_u"
            | "wasm_i64x2_shl"
            | "wasm_i64x2_shr_s"
            | "wasm_i64x2_shr_u"
            | "wasm_i8x16_abs"
            | "wasm_i8x16_neg"
            | "wasm_i8x16_popcnt"
            | "wasm_i8x16_add"
            | "wasm_i8x16_add_sat_s"
            | "wasm_i8x16_add_sat_u"
            | "wasm_i8x16_sub"
            | "wasm_i8x16_sub_sat_s"
            | "wasm_i8x16_sub_sat_u"
            | "wasm_i8x16_min_s"
            | "wasm_i8x16_min_u"
            | "wasm_i8x16_max_s"
            | "wasm_i8x16_max_u"
            | "wasm_i8x16_avgr_u"
            | "wasm_i8x16_narrow_i16x8_s"
            | "wasm_i8x16_narrow_i16x8_u"
            | "wasm_i8x16_eq"
            | "wasm_i8x16_ne"
            | "wasm_i8x16_lt_s"
            | "wasm_i8x16_lt_u"
            | "wasm_i8x16_gt_s"
            | "wasm_i8x16_gt_u"
            | "wasm_i8x16_le_s"
            | "wasm_i8x16_le_u"
            | "wasm_i8x16_ge_s"
            | "wasm_i8x16_ge_u"
            | "wasm_i16x8_abs"
            | "wasm_i16x8_neg"
            | "wasm_i16x8_add"
            | "wasm_i16x8_add_sat_s"
            | "wasm_i16x8_add_sat_u"
            | "wasm_i16x8_sub"
            | "wasm_i16x8_sub_sat_s"
            | "wasm_i16x8_sub_sat_u"
            | "wasm_i16x8_mul"
            | "wasm_i16x8_q15mulr_sat_s"
            | "wasm_i16x8_min_s"
            | "wasm_i16x8_min_u"
            | "wasm_i16x8_max_s"
            | "wasm_i16x8_max_u"
            | "wasm_i16x8_avgr_u"
            | "wasm_i16x8_narrow_i32x4_s"
            | "wasm_i16x8_narrow_i32x4_u"
            | "wasm_i16x8_extadd_pairwise_i8x16_s"
            | "wasm_i16x8_extadd_pairwise_i8x16_u"
            | "wasm_i16x8_extend_low_i8x16_s"
            | "wasm_i16x8_extend_high_i8x16_s"
            | "wasm_i16x8_extend_low_i8x16_u"
            | "wasm_i16x8_extend_high_i8x16_u"
            | "wasm_i16x8_extmul_low_i8x16_s"
            | "wasm_i16x8_extmul_high_i8x16_s"
            | "wasm_i16x8_extmul_low_i8x16_u"
            | "wasm_i16x8_extmul_high_i8x16_u"
            | "wasm_i16x8_eq"
            | "wasm_i16x8_ne"
            | "wasm_i16x8_lt_s"
            | "wasm_i16x8_lt_u"
            | "wasm_i16x8_gt_s"
            | "wasm_i16x8_gt_u"
            | "wasm_i16x8_le_s"
            | "wasm_i16x8_le_u"
            | "wasm_i16x8_ge_s"
            | "wasm_i16x8_ge_u"
            | "wasm_i32x4_abs"
            | "wasm_i32x4_neg"
            | "wasm_i32x4_add"
            | "wasm_i32x4_sub"
            | "wasm_i32x4_mul"
            | "wasm_i32x4_min_s"
            | "wasm_i32x4_min_u"
            | "wasm_i32x4_max_s"
            | "wasm_i32x4_max_u"
            | "wasm_i32x4_dot_i16x8_s"
            | "wasm_i32x4_extadd_pairwise_i16x8_s"
            | "wasm_i32x4_extadd_pairwise_i16x8_u"
            | "wasm_i32x4_extend_low_i16x8_s"
            | "wasm_i32x4_extend_high_i16x8_s"
            | "wasm_i32x4_extend_low_i16x8_u"
            | "wasm_i32x4_extend_high_i16x8_u"
            | "wasm_i32x4_extmul_low_i16x8_s"
            | "wasm_i32x4_extmul_high_i16x8_s"
            | "wasm_i32x4_extmul_low_i16x8_u"
            | "wasm_i32x4_extmul_high_i16x8_u"
            | "wasm_i32x4_trunc_sat_f32x4_s"
            | "wasm_i32x4_trunc_sat_f32x4_u"
            | "wasm_i32x4_trunc_sat_f64x2_s_zero"
            | "wasm_i32x4_trunc_sat_f64x2_u_zero"
            | "wasm_i32x4_eq"
            | "wasm_i32x4_ne"
            | "wasm_i32x4_lt_s"
            | "wasm_i32x4_lt_u"
            | "wasm_i32x4_gt_s"
            | "wasm_i32x4_gt_u"
            | "wasm_i32x4_le_s"
            | "wasm_i32x4_le_u"
            | "wasm_i32x4_ge_s"
            | "wasm_i32x4_ge_u"
            | "wasm_i64x2_abs"
            | "wasm_i64x2_neg"
            | "wasm_i64x2_add"
            | "wasm_i64x2_sub"
            | "wasm_i64x2_mul"
            | "wasm_i64x2_extend_low_i32x4_s"
            | "wasm_i64x2_extend_high_i32x4_s"
            | "wasm_i64x2_extend_low_i32x4_u"
            | "wasm_i64x2_extend_high_i32x4_u"
            | "wasm_i64x2_extmul_low_i32x4_s"
            | "wasm_i64x2_extmul_high_i32x4_s"
            | "wasm_i64x2_extmul_low_i32x4_u"
            | "wasm_i64x2_extmul_high_i32x4_u"
            | "wasm_i64x2_eq"
            | "wasm_i64x2_ne"
            | "wasm_i64x2_lt_s"
            | "wasm_i64x2_gt_s"
            | "wasm_i64x2_le_s"
            | "wasm_i64x2_ge_s"
            | "wasm_f32x4_abs"
            | "wasm_f32x4_neg"
            | "wasm_f32x4_sqrt"
            | "wasm_f32x4_ceil"
            | "wasm_f32x4_floor"
            | "wasm_f32x4_trunc"
            | "wasm_f32x4_nearest"
            | "wasm_f32x4_add"
            | "wasm_f32x4_sub"
            | "wasm_f32x4_mul"
            | "wasm_f32x4_div"
            | "wasm_f32x4_min"
            | "wasm_f32x4_max"
            | "wasm_f32x4_pmin"
            | "wasm_f32x4_pmax"
            | "wasm_f32x4_eq"
            | "wasm_f32x4_ne"
            | "wasm_f32x4_lt"
            | "wasm_f32x4_gt"
            | "wasm_f32x4_le"
            | "wasm_f32x4_ge"
            | "wasm_f32x4_convert_i32x4_s"
            | "wasm_f32x4_convert_i32x4_u"
            | "wasm_f32x4_demote_f64x2_zero"
            | "wasm_f64x2_abs"
            | "wasm_f64x2_neg"
            | "wasm_f64x2_sqrt"
            | "wasm_f64x2_ceil"
            | "wasm_f64x2_floor"
            | "wasm_f64x2_trunc"
            | "wasm_f64x2_nearest"
            | "wasm_f64x2_add"
            | "wasm_f64x2_sub"
            | "wasm_f64x2_mul"
            | "wasm_f64x2_div"
            | "wasm_f64x2_min"
            | "wasm_f64x2_max"
            | "wasm_f64x2_pmin"
            | "wasm_f64x2_pmax"
            | "wasm_f64x2_eq"
            | "wasm_f64x2_ne"
            | "wasm_f64x2_lt"
            | "wasm_f64x2_gt"
            | "wasm_f64x2_le"
            | "wasm_f64x2_ge"
            | "wasm_f64x2_convert_low_i32x4_s"
            | "wasm_f64x2_convert_low_i32x4_u"
            | "wasm_f64x2_promote_low_f32x4"
    )
}

pub(super) fn emit_wasm_call_other(
    ctx: &FuncEmitCtx<'_>,
    insn: &ZirInsn,
    raw_name: &str,
    helpers_used: &mut BTreeSet<String>,
) -> Option<String> {
    if !is_wasm_scalar_op(raw_name) && !is_supported_wasm_simd_op(raw_name) {
        return None;
    }
    let helper_name = format!(
        "hoz_w_{}",
        raw_name.strip_prefix("wasm_").unwrap_or(raw_name)
    );
    helpers_used.insert(helper_name.clone());

    let rs = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, false))
            .unwrap_or_else(|| "0ULL".to_owned())
    };
    let rv = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_vec128(v))
            .unwrap_or_else(|| "hoz_u128_zero()".to_owned())
    };

    if matches!(raw_name, "double_to_bits" | "double_from_bits") {
        let dst = insn.output.as_ref()?;
        return Some(ctx.write_scalar(dst, &rs(0)));
    }
    if matches!(raw_name, "float_to_bits" | "float_from_bits") {
        let dst = insn.output.as_ref()?;
        return Some(ctx.write_scalar(dst, &format!("(uint64_t)(uint32_t)({})", rs(0))));
    }
    if raw_name == "wasm_ref_is_null" {
        let dst = insn.output.as_ref()?;
        return Some(ctx.write_scalar(dst, &format!("((uint64_t)(({}) == UINT64_MAX))", rs(0))));
    }
    if is_wasm_scalar_op(raw_name) {
        let dst = insn.output.as_ref()?;
        let call = if insn.inputs.len() >= 2 {
            format!("{helper_name}({}, {})", rs(0), rs(1))
        } else {
            format!("{helper_name}({})", rs(0))
        };
        return Some(ctx.write_scalar(dst, &call));
    }

    match raw_name {
        "wasm_v128_const" => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(dst, &format!("hoz_w_v128_const({}, {})", rs(0), rs(1))))
        }
        "wasm_v128_select" => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(
                dst,
                &format!("hoz_w_v128_select({}, {}, {})", rs(0), rv(1), rv(2)),
            ))
        }
        "wasm_v128_load" => {
            let dst = insn.output.as_ref()?;
            helpers_used.insert("hoz_wasm_mem_load".into());
            Some(ctx.write_vec128(
                dst,
                &format!(
                    "hoz_w_v128_load((uint32_t)({}), {}, (uint32_t)({}))",
                    rs(0),
                    rs(1),
                    rs(2)
                ),
            ))
        }
        "wasm_v128_store" => {
            helpers_used.insert("hoz_wasm_mem_store".into());
            Some(format!(
                "hoz_w_v128_store((uint32_t)({}), {}, {}, (uint32_t)({}));",
                rs(0),
                rv(1),
                rs(2),
                rs(3)
            ))
        }
        "wasm_v128_load8x8_s"
        | "wasm_v128_load8x8_u"
        | "wasm_v128_load16x4_s"
        | "wasm_v128_load16x4_u"
        | "wasm_v128_load32x2_s"
        | "wasm_v128_load32x2_u"
        | "wasm_v128_load8_splat"
        | "wasm_v128_load16_splat"
        | "wasm_v128_load32_splat"
        | "wasm_v128_load64_splat"
        | "wasm_v128_load32_zero"
        | "wasm_v128_load64_zero" => {
            let dst = insn.output.as_ref()?;
            helpers_used.insert("hoz_wasm_mem_load".into());
            Some(ctx.write_vec128(
                dst,
                &format!(
                    "{helper_name}((uint32_t)({}), {}, (uint32_t)({}))",
                    rs(0),
                    rs(1),
                    rs(2)
                ),
            ))
        }
        "wasm_v128_load8_lane"
        | "wasm_v128_load16_lane"
        | "wasm_v128_load32_lane"
        | "wasm_v128_load64_lane" => {
            let dst = insn.output.as_ref()?;
            helpers_used.insert("hoz_wasm_mem_load".into());
            Some(ctx.write_vec128(
                dst,
                &format!(
                    "{helper_name}((uint32_t)({}), {}, {}, (uint32_t)({}), (uint32_t)({}))",
                    rs(0),
                    rv(1),
                    rs(2),
                    rs(3),
                    rs(4)
                ),
            ))
        }
        "wasm_v128_store8_lane"
        | "wasm_v128_store16_lane"
        | "wasm_v128_store32_lane"
        | "wasm_v128_store64_lane" => {
            helpers_used.insert("hoz_wasm_mem_store".into());
            Some(format!(
                "{helper_name}((uint32_t)({}), {}, {}, (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rv(1),
                rs(2),
                rs(3),
                rs(4)
            ))
        }
        "wasm_i8x16_shuffle" => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(
                dst,
                &format!(
                    "hoz_w_i8x16_shuffle({}, {}, {}, {})",
                    rv(0),
                    rv(1),
                    rs(2),
                    rs(3)
                ),
            ))
        }
        "wasm_i8x16_swizzle" => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(dst, &format!("hoz_w_i8x16_swizzle({}, {})", rv(0), rv(1))))
        }
        "wasm_v128_bitselect" => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(
                dst,
                &format!("hoz_w_v128_bitselect({}, {}, {})", rv(0), rv(1), rv(2)),
            ))
        }
        op if op.ends_with("_splat") => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(dst, &format!("{helper_name}({})", rs(0))))
        }
        op if op.contains("_extract_lane") => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_scalar(
                dst,
                &format!("{helper_name}({}, (uint32_t)({}))", rv(0), rs(1)),
            ))
        }
        op if op.contains("_replace_lane") => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(
                dst,
                &format!("{helper_name}({}, {}, (uint32_t)({}))", rv(0), rs(1), rs(2)),
            ))
        }
        op if op == "wasm_v128_any_true"
            || op.ends_with("_all_true")
            || op.ends_with("_bitmask") =>
        {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_scalar(dst, &format!("{helper_name}({})", rv(0))))
        }
        op if op.ends_with("_shl") || op.ends_with("_shr_s") || op.ends_with("_shr_u") => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(
                dst,
                &format!("{helper_name}({}, (uint32_t)({}))", rv(0), rs(1)),
            ))
        }
        _ if insn.inputs.len() == 1 => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(dst, &format!("{helper_name}({})", rv(0))))
        }
        _ => {
            let dst = insn.output.as_ref()?;
            Some(ctx.write_vec128(dst, &format!("{helper_name}({}, {})", rv(0), rv(1))))
        }
    }
}

pub(super) fn defs_for_helpers(helpers_used: &BTreeSet<String>) -> String {
    let wanted: Vec<&str> = helpers_used
        .iter()
        .map(String::as_str)
        .filter(|h| h.starts_with("hoz_w_") && !is_defined_in_common(h))
        .collect();
    let any_common = helpers_used.iter().any(|h| h.starts_with("hoz_w_"));
    if !any_common {
        return String::new();
    }
    let mut out = String::from("\n");
    out.push_str(WASM_SIMD_COMMON_HEADER);
    out.push('\n');
    for name in wanted {
        if let Some(def) = helper_def(name) {
            out.push_str(&def);
            out.push('\n');
        }
    }
    out.push_str("#endif /* HOZ_WASM_SIMD_HELPERS_H */\n");
    out
}

fn is_defined_in_common(name: &str) -> bool {
    matches!(
        name,
        "hoz_w_v128_const"
            | "hoz_w_v128_select"
            | "hoz_w_v128_load"
            | "hoz_w_v128_store"
            | "hoz_w_v128_not"
            | "hoz_w_v128_and"
            | "hoz_w_v128_andnot"
            | "hoz_w_v128_or"
            | "hoz_w_v128_xor"
            | "hoz_w_v128_bitselect"
            | "hoz_w_v128_any_true"
            | "hoz_w_i8x16_shuffle"
            | "hoz_w_i8x16_swizzle"
    )
}

fn helper_def(name: &str) -> Option<String> {
    if let Some(def) = scalar_helper_def(name) {
        return Some(def);
    }
    if let Some(def) = mem_splat_lane_def(name) {
        return Some(def);
    }
    if let Some(def) = reduction_shift_def(name) {
        return Some(def);
    }
    if let Some(def) = i8x16_def(name) {
        return Some(def);
    }
    if let Some(def) = i16x8_def(name) {
        return Some(def);
    }
    if let Some(def) = i32x4_def(name) {
        return Some(def);
    }
    if let Some(def) = i64x2_def(name) {
        return Some(def);
    }
    if let Some(def) = f32x4_def(name) {
        return Some(def);
    }
    f64x2_def(name)
}

fn scalar_helper_def(name: &str) -> Option<String> {
    let s = match name {
        "hoz_w_f32_abs" => {
            "static inline uint64_t hoz_w_f32_abs(uint64_t a) { return (uint64_t)hoz_w_f32_bits((float)__builtin_fabsf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_neg" => {
            "static inline uint64_t hoz_w_f32_neg(uint64_t a) { return (uint64_t)hoz_w_f32_bits(-hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_f32_ceil" => {
            "static inline uint64_t hoz_w_f32_ceil(uint64_t a) { return (uint64_t)hoz_w_f32_bits(ceilf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_floor" => {
            "static inline uint64_t hoz_w_f32_floor(uint64_t a) { return (uint64_t)hoz_w_f32_bits(floorf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_trunc" => {
            "static inline uint64_t hoz_w_f32_trunc(uint64_t a) { return (uint64_t)hoz_w_f32_bits(truncf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_nearest" => {
            "static inline uint64_t hoz_w_f32_nearest(uint64_t a) { return (uint64_t)hoz_w_f32_bits(rintf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_sqrt" => {
            "static inline uint64_t hoz_w_f32_sqrt(uint64_t a) { return (uint64_t)hoz_w_f32_bits(sqrtf(hoz_w_f32((uint32_t)a))); }"
        }
        "hoz_w_f32_min" => {
            "static inline uint64_t hoz_w_f32_min(uint64_t a, uint64_t b) { return (uint64_t)hoz_w_f32_bits(hoz_w_fmin_f32(hoz_w_f32((uint32_t)a), hoz_w_f32((uint32_t)b))); }"
        }
        "hoz_w_f32_max" => {
            "static inline uint64_t hoz_w_f32_max(uint64_t a, uint64_t b) { return (uint64_t)hoz_w_f32_bits(hoz_w_fmax_f32(hoz_w_f32((uint32_t)a), hoz_w_f32((uint32_t)b))); }"
        }
        "hoz_w_f32_copysign" => {
            "static inline uint64_t hoz_w_f32_copysign(uint64_t a, uint64_t b) { return (uint64_t)hoz_w_f32_bits(copysignf(hoz_w_f32((uint32_t)a), hoz_w_f32((uint32_t)b))); }"
        }
        "hoz_w_f32_demote_f64" => {
            "static inline uint64_t hoz_w_f32_demote_f64(uint64_t a) { return (uint64_t)hoz_w_f32_bits((float)hoz_w_f64(a)); }"
        }
        "hoz_w_f32_eq" => {
            "static inline uint64_t hoz_w_f32_eq(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) == hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f32_ne" => {
            "static inline uint64_t hoz_w_f32_ne(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) != hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f32_lt" => {
            "static inline uint64_t hoz_w_f32_lt(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) < hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f32_gt" => {
            "static inline uint64_t hoz_w_f32_gt(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) > hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f32_le" => {
            "static inline uint64_t hoz_w_f32_le(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) <= hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f32_ge" => {
            "static inline uint64_t hoz_w_f32_ge(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f32((uint32_t)a) >= hoz_w_f32((uint32_t)b)); }"
        }
        "hoz_w_f64_abs" => {
            "static inline uint64_t hoz_w_f64_abs(uint64_t a) { return hoz_w_f64_bits((double)__builtin_fabs(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_neg" => {
            "static inline uint64_t hoz_w_f64_neg(uint64_t a) { return hoz_w_f64_bits(-hoz_w_f64(a)); }"
        }
        "hoz_w_f64_ceil" => {
            "static inline uint64_t hoz_w_f64_ceil(uint64_t a) { return hoz_w_f64_bits(ceil(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_floor" => {
            "static inline uint64_t hoz_w_f64_floor(uint64_t a) { return hoz_w_f64_bits(floor(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_trunc" => {
            "static inline uint64_t hoz_w_f64_trunc(uint64_t a) { return hoz_w_f64_bits(trunc(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_nearest" => {
            "static inline uint64_t hoz_w_f64_nearest(uint64_t a) { return hoz_w_f64_bits(rint(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_sqrt" => {
            "static inline uint64_t hoz_w_f64_sqrt(uint64_t a) { return hoz_w_f64_bits(sqrt(hoz_w_f64(a))); }"
        }
        "hoz_w_f64_min" => {
            "static inline uint64_t hoz_w_f64_min(uint64_t a, uint64_t b) { return hoz_w_f64_bits(hoz_w_fmin_f64(hoz_w_f64(a), hoz_w_f64(b))); }"
        }
        "hoz_w_f64_max" => {
            "static inline uint64_t hoz_w_f64_max(uint64_t a, uint64_t b) { return hoz_w_f64_bits(hoz_w_fmax_f64(hoz_w_f64(a), hoz_w_f64(b))); }"
        }
        "hoz_w_f64_copysign" => {
            "static inline uint64_t hoz_w_f64_copysign(uint64_t a, uint64_t b) { return hoz_w_f64_bits(copysign(hoz_w_f64(a), hoz_w_f64(b))); }"
        }
        "hoz_w_f64_promote_f32" => {
            "static inline uint64_t hoz_w_f64_promote_f32(uint64_t a) { return hoz_w_f64_bits((double)hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_f64_eq" => {
            "static inline uint64_t hoz_w_f64_eq(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) == hoz_w_f64(b)); }"
        }
        "hoz_w_f64_ne" => {
            "static inline uint64_t hoz_w_f64_ne(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) != hoz_w_f64(b)); }"
        }
        "hoz_w_f64_lt" => {
            "static inline uint64_t hoz_w_f64_lt(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) < hoz_w_f64(b)); }"
        }
        "hoz_w_f64_gt" => {
            "static inline uint64_t hoz_w_f64_gt(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) > hoz_w_f64(b)); }"
        }
        "hoz_w_f64_le" => {
            "static inline uint64_t hoz_w_f64_le(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) <= hoz_w_f64(b)); }"
        }
        "hoz_w_f64_ge" => {
            "static inline uint64_t hoz_w_f64_ge(uint64_t a, uint64_t b) { return (uint64_t)(hoz_w_f64(a) >= hoz_w_f64(b)); }"
        }
        "hoz_w_i32_trunc_sat_f32_s" => {
            "static inline uint64_t hoz_w_i32_trunc_sat_f32_s(uint64_t a) { return (uint64_t)(uint32_t)hoz_w_trunc_sat_f32_s(hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_i32_trunc_sat_f32_u" => {
            "static inline uint64_t hoz_w_i32_trunc_sat_f32_u(uint64_t a) { return (uint64_t)hoz_w_trunc_sat_f32_u(hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_i32_trunc_sat_f64_s" => {
            "static inline uint64_t hoz_w_i32_trunc_sat_f64_s(uint64_t a) { return (uint64_t)(uint32_t)hoz_w_trunc_sat_f64_s(hoz_w_f64(a)); }"
        }
        "hoz_w_i32_trunc_sat_f64_u" => {
            "static inline uint64_t hoz_w_i32_trunc_sat_f64_u(uint64_t a) { return (uint64_t)hoz_w_trunc_sat_f64_u(hoz_w_f64(a)); }"
        }
        "hoz_w_i64_trunc_sat_f32_s" => {
            "static inline uint64_t hoz_w_i64_trunc_sat_f32_s(uint64_t a) { return (uint64_t)hoz_w_trunc_sat_f32_s64(hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_i64_trunc_sat_f32_u" => {
            "static inline uint64_t hoz_w_i64_trunc_sat_f32_u(uint64_t a) { return hoz_w_trunc_sat_f32_u64(hoz_w_f32((uint32_t)a)); }"
        }
        "hoz_w_i64_trunc_sat_f64_s" => {
            "static inline uint64_t hoz_w_i64_trunc_sat_f64_s(uint64_t a) { return (uint64_t)hoz_w_trunc_sat_f64_s64(hoz_w_f64(a)); }"
        }
        "hoz_w_i64_trunc_sat_f64_u" => {
            "static inline uint64_t hoz_w_i64_trunc_sat_f64_u(uint64_t a) { return hoz_w_trunc_sat_f64_u64(hoz_w_f64(a)); }"
        }
        _ => return None,
    };
    Some(s.to_owned())
}

fn mem_splat_lane_def(name: &str) -> Option<String> {
    let s = match name {
        "hoz_w_v128_load8x8_s" => {
            "static inline hoz_u128 hoz_w_v128_load8x8_s(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 8; i++) hoz_w_set_u16(out, i, (uint16_t)(int16_t)(int8_t)((raw >> (i * 8)) & 0xffu)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load8x8_u" => {
            "static inline hoz_u128 hoz_w_v128_load8x8_u(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 8; i++) hoz_w_set_u16(out, i, (uint16_t)((raw >> (i * 8)) & 0xffu)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load16x4_s" => {
            "static inline hoz_u128 hoz_w_v128_load16x4_s(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 4; i++) hoz_w_set_u32(out, i, (uint32_t)(int32_t)(int16_t)((raw >> (i * 16)) & 0xffffu)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load16x4_u" => {
            "static inline hoz_u128 hoz_w_v128_load16x4_u(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 4; i++) hoz_w_set_u32(out, i, (uint32_t)((raw >> (i * 16)) & 0xffffu)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load32x2_s" => {
            "static inline hoz_u128 hoz_w_v128_load32x2_s(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 2; i++) hoz_w_set_u64(out, i, (uint64_t)(int64_t)(int32_t)((raw >> (i * 32)) & 0xffffffffu)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load32x2_u" => {
            "static inline hoz_u128 hoz_w_v128_load32x2_u(uint32_t b, uint64_t o, uint32_t m) { uint64_t raw = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); uint8_t out[16]; for (int i = 0; i < 2; i++) hoz_w_set_u64(out, i, (raw >> (i * 32)) & 0xffffffffULL); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load8_splat" => {
            "static inline hoz_u128 hoz_w_v128_load8_splat(uint32_t b, uint64_t o, uint32_t m) { uint8_t v = (uint8_t)hoz_wasm_mem_load(b + (uint32_t)o, 1u, m); uint8_t out[16]; memset(out, v, 16); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load16_splat" => {
            "static inline hoz_u128 hoz_w_v128_load16_splat(uint32_t b, uint64_t o, uint32_t m) { uint16_t v = (uint16_t)hoz_wasm_mem_load(b + (uint32_t)o, 2u, m); uint8_t out[16]; for (int i = 0; i < 8; i++) hoz_w_set_u16(out, i, v); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load32_splat" => {
            "static inline hoz_u128 hoz_w_v128_load32_splat(uint32_t b, uint64_t o, uint32_t m) { uint32_t v = (uint32_t)hoz_wasm_mem_load(b + (uint32_t)o, 4u, m); uint8_t out[16]; for (int i = 0; i < 4; i++) hoz_w_set_u32(out, i, v); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load64_splat" => {
            "static inline hoz_u128 hoz_w_v128_load64_splat(uint32_t b, uint64_t o, uint32_t m) { uint64_t v = hoz_wasm_mem_load(b + (uint32_t)o, 8u, m); hoz_u128 r = {v, v}; return r; }"
        }
        "hoz_w_v128_load32_zero" => {
            "static inline hoz_u128 hoz_w_v128_load32_zero(uint32_t b, uint64_t o, uint32_t m) { hoz_u128 r = {hoz_wasm_mem_load(b + (uint32_t)o, 4u, m) & 0xffffffffULL, 0ULL}; return r; }"
        }
        "hoz_w_v128_load64_zero" => {
            "static inline hoz_u128 hoz_w_v128_load64_zero(uint32_t b, uint64_t o, uint32_t m) { hoz_u128 r = {hoz_wasm_mem_load(b + (uint32_t)o, 8u, m), 0ULL}; return r; }"
        }
        "hoz_w_v128_load8_lane" => {
            "static inline hoz_u128 hoz_w_v128_load8_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t out[16]; hoz_w_unpack(v, out); out[l & 15u] = (uint8_t)hoz_wasm_mem_load(b + (uint32_t)o, 1u, m); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load16_lane" => {
            "static inline hoz_u128 hoz_w_v128_load16_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t out[16]; hoz_w_unpack(v, out); hoz_w_set_u16(out, (int)(l & 7u), (uint16_t)hoz_wasm_mem_load(b + (uint32_t)o, 2u, m)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load32_lane" => {
            "static inline hoz_u128 hoz_w_v128_load32_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t out[16]; hoz_w_unpack(v, out); hoz_w_set_u32(out, (int)(l & 3u), (uint32_t)hoz_wasm_mem_load(b + (uint32_t)o, 4u, m)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_load64_lane" => {
            "static inline hoz_u128 hoz_w_v128_load64_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t out[16]; hoz_w_unpack(v, out); hoz_w_set_u64(out, (int)(l & 1u), hoz_wasm_mem_load(b + (uint32_t)o, 8u, m)); return hoz_w_pack(out); }"
        }
        "hoz_w_v128_store8_lane" => {
            "static inline void hoz_w_v128_store8_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t a[16]; hoz_w_unpack(v, a); hoz_wasm_mem_store(b + (uint32_t)o, a[l & 15u], 1u, m); }"
        }
        "hoz_w_v128_store16_lane" => {
            "static inline void hoz_w_v128_store16_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t a[16]; hoz_w_unpack(v, a); hoz_wasm_mem_store(b + (uint32_t)o, hoz_w_u16(a, (int)(l & 7u)), 2u, m); }"
        }
        "hoz_w_v128_store32_lane" => {
            "static inline void hoz_w_v128_store32_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t a[16]; hoz_w_unpack(v, a); hoz_wasm_mem_store(b + (uint32_t)o, hoz_w_u32(a, (int)(l & 3u)), 4u, m); }"
        }
        "hoz_w_v128_store64_lane" => {
            "static inline void hoz_w_v128_store64_lane(uint32_t b, hoz_u128 v, uint64_t o, uint32_t l, uint32_t m) { uint8_t a[16]; hoz_w_unpack(v, a); hoz_wasm_mem_store(b + (uint32_t)o, hoz_w_u64(a, (int)(l & 1u)), 8u, m); }"
        }
        "hoz_w_i8x16_splat" => {
            "static inline hoz_u128 hoz_w_i8x16_splat(uint64_t x) { uint8_t out[16]; memset(out, (uint8_t)x, 16); return hoz_w_pack(out); }"
        }
        "hoz_w_i16x8_splat" => {
            "static inline hoz_u128 hoz_w_i16x8_splat(uint64_t x) { uint8_t out[16]; for (int i = 0; i < 8; i++) hoz_w_set_u16(out, i, (uint16_t)x); return hoz_w_pack(out); }"
        }
        "hoz_w_i32x4_splat" | "hoz_w_f32x4_splat" => {
            return Some(format!(
                "static inline hoz_u128 {name}(uint64_t x) {{ uint8_t out[16]; for (int i = 0; i < 4; i++) hoz_w_set_u32(out, i, (uint32_t)x); return hoz_w_pack(out); }}"
            ));
        }
        "hoz_w_i64x2_splat" | "hoz_w_f64x2_splat" => {
            return Some(format!(
                "static inline hoz_u128 {name}(uint64_t x) {{ hoz_u128 r = {{x, x}}; return r; }}"
            ));
        }
        "hoz_w_i8x16_extract_lane_s" => {
            "static inline uint64_t hoz_w_i8x16_extract_lane_s(hoz_u128 v, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); return (uint64_t)(uint32_t)(int32_t)(int8_t)a[l & 15u]; }"
        }
        "hoz_w_i8x16_extract_lane_u" => {
            "static inline uint64_t hoz_w_i8x16_extract_lane_u(hoz_u128 v, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); return (uint64_t)a[l & 15u]; }"
        }
        "hoz_w_i16x8_extract_lane_s" => {
            "static inline uint64_t hoz_w_i16x8_extract_lane_s(hoz_u128 v, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); return (uint64_t)(uint32_t)(int32_t)(int16_t)hoz_w_u16(a, (int)(l & 7u)); }"
        }
        "hoz_w_i16x8_extract_lane_u" => {
            "static inline uint64_t hoz_w_i16x8_extract_lane_u(hoz_u128 v, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); return (uint64_t)hoz_w_u16(a, (int)(l & 7u)); }"
        }
        "hoz_w_i32x4_extract_lane" | "hoz_w_f32x4_extract_lane" => {
            return Some(format!(
                "static inline uint64_t {name}(hoz_u128 v, uint32_t l) {{ uint8_t a[16]; hoz_w_unpack(v, a); return (uint64_t)hoz_w_u32(a, (int)(l & 3u)); }}"
            ));
        }
        "hoz_w_i64x2_extract_lane" | "hoz_w_f64x2_extract_lane" => {
            return Some(format!(
                "static inline uint64_t {name}(hoz_u128 v, uint32_t l) {{ uint8_t a[16]; hoz_w_unpack(v, a); return hoz_w_u64(a, (int)(l & 1u)); }}"
            ));
        }
        "hoz_w_i8x16_replace_lane" => {
            "static inline hoz_u128 hoz_w_i8x16_replace_lane(hoz_u128 v, uint64_t x, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); a[l & 15u] = (uint8_t)x; return hoz_w_pack(a); }"
        }
        "hoz_w_i16x8_replace_lane" => {
            "static inline hoz_u128 hoz_w_i16x8_replace_lane(hoz_u128 v, uint64_t x, uint32_t l) { uint8_t a[16]; hoz_w_unpack(v, a); hoz_w_set_u16(a, (int)(l & 7u), (uint16_t)x); return hoz_w_pack(a); }"
        }
        "hoz_w_i32x4_replace_lane" | "hoz_w_f32x4_replace_lane" => {
            return Some(format!(
                "static inline hoz_u128 {name}(hoz_u128 v, uint64_t x, uint32_t l) {{ uint8_t a[16]; hoz_w_unpack(v, a); hoz_w_set_u32(a, (int)(l & 3u), (uint32_t)x); return hoz_w_pack(a); }}"
            ));
        }
        "hoz_w_i64x2_replace_lane" | "hoz_w_f64x2_replace_lane" => {
            return Some(format!(
                "static inline hoz_u128 {name}(hoz_u128 v, uint64_t x, uint32_t l) {{ uint8_t a[16]; hoz_w_unpack(v, a); hoz_w_set_u64(a, (int)(l & 1u), x); return hoz_w_pack(a); }}"
            ));
        }
        _ => return None,
    };
    Some(s.to_owned())
}

fn reduction_shift_def(name: &str) -> Option<String> {
    let s = match name {
        "hoz_w_i8x16_all_true" => {
            "static inline uint64_t hoz_w_i8x16_all_true(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); for (int i = 0; i < 16; i++) if (!a[i]) return 0ULL; return 1ULL; }"
        }
        "hoz_w_i16x8_all_true" => {
            "static inline uint64_t hoz_w_i16x8_all_true(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); for (int i = 0; i < 8; i++) if (!hoz_w_u16(a, i)) return 0ULL; return 1ULL; }"
        }
        "hoz_w_i32x4_all_true" => {
            "static inline uint64_t hoz_w_i32x4_all_true(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); for (int i = 0; i < 4; i++) if (!hoz_w_u32(a, i)) return 0ULL; return 1ULL; }"
        }
        "hoz_w_i64x2_all_true" => {
            "static inline uint64_t hoz_w_i64x2_all_true(hoz_u128 v) { return (v.lo && v.hi) ? 1ULL : 0ULL; }"
        }
        "hoz_w_i8x16_bitmask" => {
            "static inline uint64_t hoz_w_i8x16_bitmask(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); uint32_t m = 0u; for (int i = 0; i < 16; i++) if (a[i] & 0x80u) m |= (1u << i); return (uint64_t)m; }"
        }
        "hoz_w_i16x8_bitmask" => {
            "static inline uint64_t hoz_w_i16x8_bitmask(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); uint32_t m = 0u; for (int i = 0; i < 8; i++) if (hoz_w_u16(a, i) & 0x8000u) m |= (1u << i); return (uint64_t)m; }"
        }
        "hoz_w_i32x4_bitmask" => {
            "static inline uint64_t hoz_w_i32x4_bitmask(hoz_u128 v) { uint8_t a[16]; hoz_w_unpack(v, a); uint32_t m = 0u; for (int i = 0; i < 4; i++) if (hoz_w_u32(a, i) & 0x80000000u) m |= (1u << i); return (uint64_t)m; }"
        }
        "hoz_w_i64x2_bitmask" => {
            "static inline uint64_t hoz_w_i64x2_bitmask(hoz_u128 v) { uint32_t m = ((v.lo >> 63) & 1u) | (((v.hi >> 63) & 1u) << 1); return (uint64_t)m; }"
        }
        "hoz_w_i8x16_shl" => {
            "static inline hoz_u128 hoz_w_i8x16_shl(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 7u; for (int i = 0; i < 16; i++) o[i] = (uint8_t)(a[i] << s); return hoz_w_pack(o); }"
        }
        "hoz_w_i8x16_shr_s" => {
            "static inline hoz_u128 hoz_w_i8x16_shr_s(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 7u; for (int i = 0; i < 16; i++) o[i] = (uint8_t)((int32_t)(int8_t)a[i] >> s); return hoz_w_pack(o); }"
        }
        "hoz_w_i8x16_shr_u" => {
            "static inline hoz_u128 hoz_w_i8x16_shr_u(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 7u; for (int i = 0; i < 16; i++) o[i] = (uint8_t)(a[i] >> s); return hoz_w_pack(o); }"
        }
        "hoz_w_i16x8_shl" => {
            "static inline hoz_u128 hoz_w_i16x8_shl(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 15u; for (int i = 0; i < 8; i++) hoz_w_set_u16(o, i, (uint16_t)(hoz_w_u16(a, i) << s)); return hoz_w_pack(o); }"
        }
        "hoz_w_i16x8_shr_s" => {
            "static inline hoz_u128 hoz_w_i16x8_shr_s(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 15u; for (int i = 0; i < 8; i++) hoz_w_set_u16(o, i, (uint16_t)((int32_t)(int16_t)hoz_w_u16(a, i) >> s)); return hoz_w_pack(o); }"
        }
        "hoz_w_i16x8_shr_u" => {
            "static inline hoz_u128 hoz_w_i16x8_shr_u(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 15u; for (int i = 0; i < 8; i++) hoz_w_set_u16(o, i, (uint16_t)(hoz_w_u16(a, i) >> s)); return hoz_w_pack(o); }"
        }
        "hoz_w_i32x4_shl" => {
            "static inline hoz_u128 hoz_w_i32x4_shl(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 31u; for (int i = 0; i < 4; i++) hoz_w_set_u32(o, i, hoz_w_u32(a, i) << s); return hoz_w_pack(o); }"
        }
        "hoz_w_i32x4_shr_s" => {
            "static inline hoz_u128 hoz_w_i32x4_shr_s(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 31u; for (int i = 0; i < 4; i++) { uint32_t x = hoz_w_u32(a, i); uint32_t r = (x >> s) | ((x & 0x80000000u) && s ? (~0u << (32u - s)) : 0u); hoz_w_set_u32(o, i, r); } return hoz_w_pack(o); }"
        }
        "hoz_w_i32x4_shr_u" => {
            "static inline hoz_u128 hoz_w_i32x4_shr_u(hoz_u128 v, uint32_t s) { uint8_t a[16], o[16]; hoz_w_unpack(v, a); s &= 31u; for (int i = 0; i < 4; i++) hoz_w_set_u32(o, i, hoz_w_u32(a, i) >> s); return hoz_w_pack(o); }"
        }
        "hoz_w_i64x2_shl" => {
            "static inline hoz_u128 hoz_w_i64x2_shl(hoz_u128 v, uint32_t s) { s &= 63u; hoz_u128 r = {v.lo << s, v.hi << s}; return r; }"
        }
        "hoz_w_i64x2_shr_s" => {
            "static inline hoz_u128 hoz_w_i64x2_shr_s(hoz_u128 v, uint32_t s) { s &= 63u; hoz_u128 r = {(v.lo >> s) | ((v.lo >> 63) && s ? (~0ULL << (64u - s)) : 0ULL), (v.hi >> s) | ((v.hi >> 63) && s ? (~0ULL << (64u - s)) : 0ULL)}; return r; }"
        }
        "hoz_w_i64x2_shr_u" => {
            "static inline hoz_u128 hoz_w_i64x2_shr_u(hoz_u128 v, uint32_t s) { s &= 63u; hoz_u128 r = {v.lo >> s, v.hi >> s}; return r; }"
        }
        _ => return None,
    };
    Some(s.to_owned())
}

fn unary_i8(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 16; i++) {{ uint8_t x = av[i]; ov[i] = (uint8_t)({body}); }} return hoz_w_pack(ov); }}"
    )
}
fn bin_i8(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 16; i++) {{ uint8_t x = av[i], y = bv[i]; ov[i] = (uint8_t)({body}); }} return hoz_w_pack(ov); }}"
    )
}

fn i8x16_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_i8x16_")?;
    let def = match op {
        "abs" => unary_i8(name, "(int8_t)x < 0 ? (uint8_t)(0u - x) : x"),
        "neg" => unary_i8(name, "0u - x"),
        "popcnt" => unary_i8(name, "hoz_w_pop8(x)"),
        "add" => bin_i8(name, "x + y"),
        "add_sat_s" => bin_i8(
            name,
            "(uint8_t)hoz_w_sat_i8((int32_t)(int8_t)x + (int32_t)(int8_t)y)",
        ),
        "add_sat_u" => bin_i8(name, "hoz_w_sat_u8((int32_t)x + (int32_t)y)"),
        "sub" => bin_i8(name, "x - y"),
        "sub_sat_s" => bin_i8(
            name,
            "(uint8_t)hoz_w_sat_i8((int32_t)(int8_t)x - (int32_t)(int8_t)y)",
        ),
        "sub_sat_u" => bin_i8(name, "hoz_w_sat_u8((int32_t)x - (int32_t)y)"),
        "min_s" => bin_i8(name, "(int8_t)x < (int8_t)y ? x : y"),
        "min_u" => bin_i8(name, "x < y ? x : y"),
        "max_s" => bin_i8(name, "(int8_t)x > (int8_t)y ? x : y"),
        "max_u" => bin_i8(name, "x > y ? x : y"),
        "avgr_u" => bin_i8(name, "((uint32_t)x + (uint32_t)y + 1u) >> 1"),
        "eq" => bin_i8(name, "x == y ? 0xffu : 0u"),
        "ne" => bin_i8(name, "x != y ? 0xffu : 0u"),
        "lt_s" => bin_i8(name, "(int8_t)x < (int8_t)y ? 0xffu : 0u"),
        "lt_u" => bin_i8(name, "x < y ? 0xffu : 0u"),
        "gt_s" => bin_i8(name, "(int8_t)x > (int8_t)y ? 0xffu : 0u"),
        "gt_u" => bin_i8(name, "x > y ? 0xffu : 0u"),
        "le_s" => bin_i8(name, "(int8_t)x <= (int8_t)y ? 0xffu : 0u"),
        "le_u" => bin_i8(name, "x <= y ? 0xffu : 0u"),
        "ge_s" => bin_i8(name, "(int8_t)x >= (int8_t)y ? 0xffu : 0u"),
        "ge_u" => bin_i8(name, "x >= y ? 0xffu : 0u"),
        "narrow_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) {{ ov[i] = (uint8_t)hoz_w_sat_i8((int16_t)hoz_w_u16(av, i)); ov[8 + i] = (uint8_t)hoz_w_sat_i8((int16_t)hoz_w_u16(bv, i)); }} return hoz_w_pack(ov); }}"
        ),
        "narrow_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) {{ ov[i] = hoz_w_sat_u8((int16_t)hoz_w_u16(av, i)); ov[8 + i] = hoz_w_sat_u8((int16_t)hoz_w_u16(bv, i)); }} return hoz_w_pack(ov); }}"
        ),
        _ => return None,
    };
    Some(def)
}

fn unary_i16(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) {{ uint16_t x = hoz_w_u16(av, i); hoz_w_set_u16(ov, i, (uint16_t)({body})); }} return hoz_w_pack(ov); }}"
    )
}
fn bin_i16(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) {{ uint16_t x = hoz_w_u16(av, i), y = hoz_w_u16(bv, i); hoz_w_set_u16(ov, i, (uint16_t)({body})); }} return hoz_w_pack(ov); }}"
    )
}

fn i16x8_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_i16x8_")?;
    let def = match op {
        "abs" => unary_i16(name, "(int16_t)x < 0 ? (uint16_t)(0u - x) : x"),
        "neg" => unary_i16(name, "0u - x"),
        "add" => bin_i16(name, "x + y"),
        "add_sat_s" => bin_i16(
            name,
            "(uint16_t)hoz_w_sat_i16((int32_t)(int16_t)x + (int32_t)(int16_t)y)",
        ),
        "add_sat_u" => bin_i16(name, "hoz_w_sat_u16((int32_t)x + (int32_t)y)"),
        "sub" => bin_i16(name, "x - y"),
        "sub_sat_s" => bin_i16(
            name,
            "(uint16_t)hoz_w_sat_i16((int32_t)(int16_t)x - (int32_t)(int16_t)y)",
        ),
        "sub_sat_u" => bin_i16(name, "hoz_w_sat_u16((int32_t)x - (int32_t)y)"),
        "mul" => bin_i16(name, "x * y"),
        "q15mulr_sat_s" => bin_i16(
            name,
            "(uint16_t)hoz_w_sat_i16(((int32_t)(int16_t)x * (int32_t)(int16_t)y + 0x4000) >> 15)",
        ),
        "min_s" => bin_i16(name, "(int16_t)x < (int16_t)y ? x : y"),
        "min_u" => bin_i16(name, "x < y ? x : y"),
        "max_s" => bin_i16(name, "(int16_t)x > (int16_t)y ? x : y"),
        "max_u" => bin_i16(name, "x > y ? x : y"),
        "avgr_u" => bin_i16(name, "((uint32_t)x + (uint32_t)y + 1u) >> 1"),
        "eq" => bin_i16(name, "x == y ? 0xffffu : 0u"),
        "ne" => bin_i16(name, "x != y ? 0xffffu : 0u"),
        "lt_s" => bin_i16(name, "(int16_t)x < (int16_t)y ? 0xffffu : 0u"),
        "lt_u" => bin_i16(name, "x < y ? 0xffffu : 0u"),
        "gt_s" => bin_i16(name, "(int16_t)x > (int16_t)y ? 0xffffu : 0u"),
        "gt_u" => bin_i16(name, "x > y ? 0xffffu : 0u"),
        "le_s" => bin_i16(name, "(int16_t)x <= (int16_t)y ? 0xffffu : 0u"),
        "le_u" => bin_i16(name, "x <= y ? 0xffffu : 0u"),
        "ge_s" => bin_i16(name, "(int16_t)x >= (int16_t)y ? 0xffffu : 0u"),
        "ge_u" => bin_i16(name, "x >= y ? 0xffffu : 0u"),
        "narrow_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ hoz_w_set_u16(ov, i, (uint16_t)hoz_w_sat_i16((int32_t)hoz_w_u32(av, i))); hoz_w_set_u16(ov, 4 + i, (uint16_t)hoz_w_sat_i16((int32_t)hoz_w_u32(bv, i))); }} return hoz_w_pack(ov); }}"
        ),
        "narrow_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ hoz_w_set_u16(ov, i, hoz_w_sat_u16((int32_t)hoz_w_u32(av, i))); hoz_w_set_u16(ov, 4 + i, hoz_w_sat_u16((int32_t)hoz_w_u32(bv, i))); }} return hoz_w_pack(ov); }}"
        ),
        "extadd_pairwise_i8x16_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)((int16_t)(int8_t)av[i * 2] + (int16_t)(int8_t)av[i * 2 + 1])); return hoz_w_pack(ov); }}"
        ),
        "extadd_pairwise_i8x16_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)(av[i * 2] + av[i * 2 + 1])); return hoz_w_pack(ov); }}"
        ),
        "extend_low_i8x16_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)(int16_t)(int8_t)av[i]); return hoz_w_pack(ov); }}"
        ),
        "extend_high_i8x16_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)(int16_t)(int8_t)av[8 + i]); return hoz_w_pack(ov); }}"
        ),
        "extend_low_i8x16_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)av[i]); return hoz_w_pack(ov); }}"
        ),
        "extend_high_i8x16_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)av[8 + i]); return hoz_w_pack(ov); }}"
        ),
        "extmul_low_i8x16_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)((int16_t)(int8_t)av[i] * (int16_t)(int8_t)bv[i])); return hoz_w_pack(ov); }}"
        ),
        "extmul_high_i8x16_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)((int16_t)(int8_t)av[8 + i] * (int16_t)(int8_t)bv[8 + i])); return hoz_w_pack(ov); }}"
        ),
        "extmul_low_i8x16_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)(av[i] * bv[i])); return hoz_w_pack(ov); }}"
        ),
        "extmul_high_i8x16_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 8; i++) hoz_w_set_u16(ov, i, (uint16_t)(av[8 + i] * bv[8 + i])); return hoz_w_pack(ov); }}"
        ),
        _ => return None,
    };
    Some(def)
}

fn unary_i32(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) {{ uint32_t x = hoz_w_u32(av, i); hoz_w_set_u32(ov, i, (uint32_t)({body})); }} return hoz_w_pack(ov); }}"
    )
}
fn bin_i32(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ uint32_t x = hoz_w_u32(av, i), y = hoz_w_u32(bv, i); hoz_w_set_u32(ov, i, (uint32_t)({body})); }} return hoz_w_pack(ov); }}"
    )
}

fn i32x4_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_i32x4_")?;
    let def = match op {
        "abs" => unary_i32(name, "(int32_t)x < 0 ? (0u - x) : x"),
        "neg" => unary_i32(name, "0u - x"),
        "add" => bin_i32(name, "x + y"),
        "sub" => bin_i32(name, "x - y"),
        "mul" => bin_i32(name, "x * y"),
        "min_s" => bin_i32(name, "(int32_t)x < (int32_t)y ? x : y"),
        "min_u" => bin_i32(name, "x < y ? x : y"),
        "max_s" => bin_i32(name, "(int32_t)x > (int32_t)y ? x : y"),
        "max_u" => bin_i32(name, "x > y ? x : y"),
        "eq" => bin_i32(name, "x == y ? 0xffffffffu : 0u"),
        "ne" => bin_i32(name, "x != y ? 0xffffffffu : 0u"),
        "lt_s" => bin_i32(name, "(int32_t)x < (int32_t)y ? 0xffffffffu : 0u"),
        "lt_u" => bin_i32(name, "x < y ? 0xffffffffu : 0u"),
        "gt_s" => bin_i32(name, "(int32_t)x > (int32_t)y ? 0xffffffffu : 0u"),
        "gt_u" => bin_i32(name, "x > y ? 0xffffffffu : 0u"),
        "le_s" => bin_i32(name, "(int32_t)x <= (int32_t)y ? 0xffffffffu : 0u"),
        "le_u" => bin_i32(name, "x <= y ? 0xffffffffu : 0u"),
        "ge_s" => bin_i32(name, "(int32_t)x >= (int32_t)y ? 0xffffffffu : 0u"),
        "ge_u" => bin_i32(name, "x >= y ? 0xffffffffu : 0u"),
        "dot_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ int32_t p0 = (int32_t)(int16_t)hoz_w_u16(av, i * 2) * (int32_t)(int16_t)hoz_w_u16(bv, i * 2); int32_t p1 = (int32_t)(int16_t)hoz_w_u16(av, i * 2 + 1) * (int32_t)(int16_t)hoz_w_u16(bv, i * 2 + 1); hoz_w_set_u32(ov, i, (uint32_t)p0 + (uint32_t)p1); }} return hoz_w_pack(ov); }}"
        ),
        "extadd_pairwise_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)((int32_t)(int16_t)hoz_w_u16(av, i * 2) + (int32_t)(int16_t)hoz_w_u16(av, i * 2 + 1))); return hoz_w_pack(ov); }}"
        ),
        "extadd_pairwise_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_u16(av, i * 2) + (uint32_t)hoz_w_u16(av, i * 2 + 1)); return hoz_w_pack(ov); }}"
        ),
        "extend_low_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)(int32_t)(int16_t)hoz_w_u16(av, i)); return hoz_w_pack(ov); }}"
        ),
        "extend_high_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)(int32_t)(int16_t)hoz_w_u16(av, 4 + i)); return hoz_w_pack(ov); }}"
        ),
        "extend_low_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_u16(av, i)); return hoz_w_pack(ov); }}"
        ),
        "extend_high_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_u16(av, 4 + i)); return hoz_w_pack(ov); }}"
        ),
        "extmul_low_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)((int32_t)(int16_t)hoz_w_u16(av, i) * (int32_t)(int16_t)hoz_w_u16(bv, i))); return hoz_w_pack(ov); }}"
        ),
        "extmul_high_i16x8_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)((int32_t)(int16_t)hoz_w_u16(av, 4 + i) * (int32_t)(int16_t)hoz_w_u16(bv, 4 + i))); return hoz_w_pack(ov); }}"
        ),
        "extmul_low_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_u16(av, i) * (uint32_t)hoz_w_u16(bv, i)); return hoz_w_pack(ov); }}"
        ),
        "extmul_high_i16x8_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_u16(av, 4 + i) * (uint32_t)hoz_w_u16(bv, 4 + i)); return hoz_w_pack(ov); }}"
        ),
        "trunc_sat_f32x4_s" => unary_i32(name, "(uint32_t)hoz_w_trunc_sat_f32_s(hoz_w_f32(x))"),
        "trunc_sat_f32x4_u" => unary_i32(name, "hoz_w_trunc_sat_f32_u(hoz_w_f32(x))"),
        "trunc_sat_f64x2_s_zero" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; memset(ov, 0, 16); hoz_w_unpack(a, av); for (int i = 0; i < 2; i++) hoz_w_set_u32(ov, i, (uint32_t)hoz_w_trunc_sat_f64_s(hoz_w_f64(hoz_w_u64(av, i)))); return hoz_w_pack(ov); }}"
        ),
        "trunc_sat_f64x2_u_zero" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; memset(ov, 0, 16); hoz_w_unpack(a, av); for (int i = 0; i < 2; i++) hoz_w_set_u32(ov, i, hoz_w_trunc_sat_f64_u(hoz_w_f64(hoz_w_u64(av, i)))); return hoz_w_pack(ov); }}"
        ),
        _ => return None,
    };
    Some(def)
}

fn unary_i64(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ uint64_t x; hoz_u128 r; x = a.lo; r.lo = (uint64_t)({body}); x = a.hi; r.hi = (uint64_t)({body}); return r; }}"
    )
}
fn bin_i64(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint64_t x, y; hoz_u128 r; x = a.lo; y = b.lo; r.lo = (uint64_t)({body}); x = a.hi; y = b.hi; r.hi = (uint64_t)({body}); return r; }}"
    )
}

fn i64x2_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_i64x2_")?;
    let def = match op {
        "abs" => unary_i64(name, "(int64_t)x < 0 ? (0ULL - x) : x"),
        "neg" => unary_i64(name, "0ULL - x"),
        "add" => bin_i64(name, "x + y"),
        "sub" => bin_i64(name, "x - y"),
        "mul" => bin_i64(name, "x * y"),
        "eq" => bin_i64(name, "x == y ? ~0ULL : 0ULL"),
        "ne" => bin_i64(name, "x != y ? ~0ULL : 0ULL"),
        "lt_s" => bin_i64(name, "(int64_t)x < (int64_t)y ? ~0ULL : 0ULL"),
        "gt_s" => bin_i64(name, "(int64_t)x > (int64_t)y ? ~0ULL : 0ULL"),
        "le_s" => bin_i64(name, "(int64_t)x <= (int64_t)y ? ~0ULL : 0ULL"),
        "ge_s" => bin_i64(name, "(int64_t)x >= (int64_t)y ? ~0ULL : 0ULL"),
        "extend_low_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{(uint64_t)(int64_t)(int32_t)hoz_w_u32(av, 0), (uint64_t)(int64_t)(int32_t)hoz_w_u32(av, 1)}}; return r; }}"
        ),
        "extend_high_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{(uint64_t)(int64_t)(int32_t)hoz_w_u32(av, 2), (uint64_t)(int64_t)(int32_t)hoz_w_u32(av, 3)}}; return r; }}"
        ),
        "extend_low_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{(uint64_t)hoz_w_u32(av, 0), (uint64_t)hoz_w_u32(av, 1)}}; return r; }}"
        ),
        "extend_high_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{(uint64_t)hoz_w_u32(av, 2), (uint64_t)hoz_w_u32(av, 3)}}; return r; }}"
        ),
        "extmul_low_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); hoz_u128 r = {{(uint64_t)((int64_t)(int32_t)hoz_w_u32(av, 0) * (int64_t)(int32_t)hoz_w_u32(bv, 0)), (uint64_t)((int64_t)(int32_t)hoz_w_u32(av, 1) * (int64_t)(int32_t)hoz_w_u32(bv, 1))}}; return r; }}"
        ),
        "extmul_high_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); hoz_u128 r = {{(uint64_t)((int64_t)(int32_t)hoz_w_u32(av, 2) * (int64_t)(int32_t)hoz_w_u32(bv, 2)), (uint64_t)((int64_t)(int32_t)hoz_w_u32(av, 3) * (int64_t)(int32_t)hoz_w_u32(bv, 3))}}; return r; }}"
        ),
        "extmul_low_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); hoz_u128 r = {{(uint64_t)hoz_w_u32(av, 0) * (uint64_t)hoz_w_u32(bv, 0), (uint64_t)hoz_w_u32(av, 1) * (uint64_t)hoz_w_u32(bv, 1)}}; return r; }}"
        ),
        "extmul_high_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); hoz_u128 r = {{(uint64_t)hoz_w_u32(av, 2) * (uint64_t)hoz_w_u32(bv, 2), (uint64_t)hoz_w_u32(av, 3) * (uint64_t)hoz_w_u32(bv, 3)}}; return r; }}"
        ),
        _ => return None,
    };
    Some(def)
}

fn unary_f32(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) {{ float x = hoz_w_f32(hoz_w_u32(av, i)); hoz_w_set_u32(ov, i, hoz_w_f32_bits({body})); }} return hoz_w_pack(ov); }}"
    )
}
fn bin_f32(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ float x = hoz_w_f32(hoz_w_u32(av, i)), y = hoz_w_f32(hoz_w_u32(bv, i)); hoz_w_set_u32(ov, i, hoz_w_f32_bits({body})); }} return hoz_w_pack(ov); }}"
    )
}
fn cmp_f32(name: &str, op: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ uint8_t av[16], bv[16], ov[16]; hoz_w_unpack(a, av); hoz_w_unpack(b, bv); for (int i = 0; i < 4; i++) {{ float x = hoz_w_f32(hoz_w_u32(av, i)), y = hoz_w_f32(hoz_w_u32(bv, i)); hoz_w_set_u32(ov, i, (x {op} y) ? 0xffffffffu : 0u); }} return hoz_w_pack(ov); }}"
    )
}

fn f32x4_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_f32x4_")?;
    let def = match op {
        "abs" => unary_f32(name, "(float)__builtin_fabsf(x)"),
        "neg" => unary_f32(name, "-x"),
        "sqrt" => unary_f32(name, "sqrtf(x)"),
        "ceil" => unary_f32(name, "ceilf(x)"),
        "floor" => unary_f32(name, "floorf(x)"),
        "trunc" => unary_f32(name, "truncf(x)"),
        "nearest" => unary_f32(name, "rintf(x)"),
        "add" => bin_f32(name, "x + y"),
        "sub" => bin_f32(name, "x - y"),
        "mul" => bin_f32(name, "x * y"),
        "div" => bin_f32(name, "x / y"),
        "min" => bin_f32(name, "hoz_w_fmin_f32(x, y)"),
        "max" => bin_f32(name, "hoz_w_fmax_f32(x, y)"),
        "pmin" => bin_f32(name, "y < x ? y : x"),
        "pmax" => bin_f32(name, "x < y ? y : x"),
        "eq" => cmp_f32(name, "=="),
        "ne" => cmp_f32(name, "!="),
        "lt" => cmp_f32(name, "<"),
        "gt" => cmp_f32(name, ">"),
        "le" => cmp_f32(name, "<="),
        "ge" => cmp_f32(name, ">="),
        "convert_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, hoz_w_f32_bits((float)(int32_t)hoz_w_u32(av, i))); return hoz_w_pack(ov); }}"
        ),
        "convert_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16], ov[16]; hoz_w_unpack(a, av); for (int i = 0; i < 4; i++) hoz_w_set_u32(ov, i, hoz_w_f32_bits((float)hoz_w_u32(av, i))); return hoz_w_pack(ov); }}"
        ),
        "demote_f64x2_zero" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t ov[16]; memset(ov, 0, 16); hoz_w_set_u32(ov, 0, hoz_w_f32_bits((float)hoz_w_f64(a.lo))); hoz_w_set_u32(ov, 1, hoz_w_f32_bits((float)hoz_w_f64(a.hi))); return hoz_w_pack(ov); }}"
        ),
        _ => return None,
    };
    Some(def)
}

fn unary_f64(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a) {{ double x; hoz_u128 r; x = hoz_w_f64(a.lo); r.lo = hoz_w_f64_bits({body}); x = hoz_w_f64(a.hi); r.hi = hoz_w_f64_bits({body}); return r; }}"
    )
}
fn bin_f64(name: &str, body: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ double x, y; hoz_u128 r; x = hoz_w_f64(a.lo); y = hoz_w_f64(b.lo); r.lo = hoz_w_f64_bits({body}); x = hoz_w_f64(a.hi); y = hoz_w_f64(b.hi); r.hi = hoz_w_f64_bits({body}); return r; }}"
    )
}
fn cmp_f64(name: &str, op: &str) -> String {
    format!(
        "static inline hoz_u128 {name}(hoz_u128 a, hoz_u128 b) {{ double x, y; hoz_u128 r; x = hoz_w_f64(a.lo); y = hoz_w_f64(b.lo); r.lo = (x {op} y) ? ~0ULL : 0ULL; x = hoz_w_f64(a.hi); y = hoz_w_f64(b.hi); r.hi = (x {op} y) ? ~0ULL : 0ULL; return r; }}"
    )
}

fn f64x2_def(name: &str) -> Option<String> {
    let op = name.strip_prefix("hoz_w_f64x2_")?;
    let def = match op {
        "abs" => unary_f64(name, "(double)__builtin_fabs(x)"),
        "neg" => unary_f64(name, "-x"),
        "sqrt" => unary_f64(name, "sqrt(x)"),
        "ceil" => unary_f64(name, "ceil(x)"),
        "floor" => unary_f64(name, "floor(x)"),
        "trunc" => unary_f64(name, "trunc(x)"),
        "nearest" => unary_f64(name, "rint(x)"),
        "add" => bin_f64(name, "x + y"),
        "sub" => bin_f64(name, "x - y"),
        "mul" => bin_f64(name, "x * y"),
        "div" => bin_f64(name, "x / y"),
        "min" => bin_f64(name, "hoz_w_fmin_f64(x, y)"),
        "max" => bin_f64(name, "hoz_w_fmax_f64(x, y)"),
        "pmin" => bin_f64(name, "y < x ? y : x"),
        "pmax" => bin_f64(name, "x < y ? y : x"),
        "eq" => cmp_f64(name, "=="),
        "ne" => cmp_f64(name, "!="),
        "lt" => cmp_f64(name, "<"),
        "gt" => cmp_f64(name, ">"),
        "le" => cmp_f64(name, "<="),
        "ge" => cmp_f64(name, ">="),
        "convert_low_i32x4_s" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{hoz_w_f64_bits((double)(int32_t)hoz_w_u32(av, 0)), hoz_w_f64_bits((double)(int32_t)hoz_w_u32(av, 1))}}; return r; }}"
        ),
        "convert_low_i32x4_u" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{hoz_w_f64_bits((double)hoz_w_u32(av, 0)), hoz_w_f64_bits((double)hoz_w_u32(av, 1))}}; return r; }}"
        ),
        "promote_low_f32x4" => format!(
            "static inline hoz_u128 {name}(hoz_u128 a) {{ uint8_t av[16]; hoz_w_unpack(a, av); hoz_u128 r = {{hoz_w_f64_bits((double)hoz_w_f32(hoz_w_u32(av, 0))), hoz_w_f64_bits((double)hoz_w_f32(hoz_w_u32(av, 1)))}}; return r; }}"
        ),
        _ => return None,
    };
    Some(def)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_simd_helpers_emitted_with_header_guard() {
        let mut used = BTreeSet::new();
        used.insert("hoz_w_i32x4_mul".to_owned());
        used.insert("hoz_w_i32x4_add".to_owned());
        used.insert("hoz_w_i32x4_extract_lane".to_owned());
        used.insert("hoz_w_i8x16_bitmask".to_owned());
        let defs = defs_for_helpers(&used);
        assert!(defs.contains("#ifndef HOZ_WASM_SIMD_HELPERS_H"));
        assert!(defs.contains("hoz_w_i32x4_mul("));
        assert!(defs.contains("hoz_w_i32x4_add("));
        assert!(defs.contains("hoz_w_i32x4_extract_lane("));
        assert!(defs.contains("hoz_w_i8x16_bitmask("));
        assert!(defs.ends_with("#endif /* HOZ_WASM_SIMD_HELPERS_H */\n"));
    }
}
