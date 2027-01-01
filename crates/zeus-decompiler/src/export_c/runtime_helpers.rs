//! Data-driven runtime helper definitions for the compilable-C11 exporter.
//!
//! The generated `hoz_runtime.h` template in `export_c.rs` embeds a fixed subset
//! of the `VectorOp::name()` helper namespace (see `zeus_ir::simd`). Any helper
//! whose *name is parameterised* — shuffle selector bytes (`vector_shuffle_u32_e5`),
//! element widths the template omits (`vector_add_u8`), or whole families the
//! template lacks (`vector_pshufb`, `vector_fadd_f32`, `vector_pslldq_4`, …) —
//! would otherwise be *referenced by the emitted `funcs.c` but never defined*,
//! breaking the `cc` build of the rehosted project (issue #20; the same class of
//! breakage was observed in the `telecom_fuzz` rehost pipeline).
//!
//! The fix is structural, not per-instruction: the exporter collects the set of
//! helpers actually referenced (`runtime_helpers_used`), and for every
//! `hoz_vector_*` name missing from the template, [`defs_for_missing_helpers`]
//! appends a generated definition. Helpers are emitted *because they are used*,
//! so the emitter and the runtime cannot drift apart for this namespace again.
//!
//! Semantics follow the x86 SSE mnemonics that `zeus_ir::lift::vector` maps onto
//! each `VectorOp`. Binary helpers receive `(a, b)` in ZIR input order
//! (`a` = original destination operand, `b` = source operand), matching the
//! `Op::Vector` emission in `export_c.rs`. Selector shuffles take a single
//! vector operand because the selector is baked into the helper name.

use std::collections::BTreeSet;

const RVV_RUNTIME_STATE_HEADER: &str = r#"#ifndef HOZ_RVV_RUNTIME_HELPERS_H
#define HOZ_RVV_RUNTIME_HELPERS_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static uint64_t hoz_rvv_vl = 16;
static uint64_t hoz_rvv_sew = 1;
static uint64_t hoz_rvv_lmul_x8 = 8;
static uint8_t hoz_rvv_slots[16][64];
static uint64_t hoz_rvv_slot_lo[16];
static unsigned hoz_rvv_slot_next = 0;

static inline int64_t hoz_rvv_vsetvli_impl(uint64_t avl, uint64_t sew, uint64_t lmul_x8) {
    if (sew == 0) sew = 1;
    if (lmul_x8 == 0) lmul_x8 = 8;
    uint64_t vlmax = (16ULL * lmul_x8) / (sew * 8ULL);
    if (vlmax == 0) vlmax = 1;
    uint64_t vl = (avl == UINT64_MAX) ? vlmax : ((avl < vlmax) ? avl : vlmax);
    hoz_rvv_sew = sew;
    hoz_rvv_lmul_x8 = lmul_x8;
    hoz_rvv_vl = vl;
    return (int64_t)vl;
}

static inline int64_t hoz_rvv_vsetvl_impl(uint64_t avl, uint64_t vtype) {
    uint64_t vlmul = vtype & 7ULL;
    uint64_t lmul_x8 = (vlmul <= 3ULL) ? (8ULL << vlmul) : ((vlmul >= 5ULL) ? (8ULL >> (8ULL - vlmul)) : 8ULL);
    uint64_t sew = 1ULL << ((vtype >> 3) & 7ULL);
    return hoz_rvv_vsetvli_impl(avl, sew, lmul_x8);
}

static inline int64_t hoz_rvv_vle_impl(uintptr_t ptr, size_t eb) {
    size_t n = (size_t)(hoz_rvv_vl * (uint64_t)eb);
    if (n > 64) n = 64;
    unsigned s = hoz_rvv_slot_next & 15u;
    hoz_rvv_slot_next++;
    memset(hoz_rvv_slots[s], 0, sizeof(hoz_rvv_slots[s]));
    if (n > 0 && ptr != 0) memcpy(hoz_rvv_slots[s], (const void *)ptr, n);
    uint64_t lo = 0;
    memcpy(&lo, hoz_rvv_slots[s], 8);
    hoz_rvv_slot_lo[s] = lo;
    return (int64_t)lo;
}

static inline void hoz_rvv_vse_impl(uint64_t v, uintptr_t ptr, size_t eb) {
    size_t n = (size_t)(hoz_rvv_vl * (uint64_t)eb);
    if (n > 64) n = 64;
    if (n == 0 || ptr == 0) return;
    for (unsigned k = 1; k <= 16; k++) {
        unsigned s = (hoz_rvv_slot_next - k) & 15u;
        if (hoz_rvv_slot_lo[s] == v) {
            memcpy((void *)ptr, hoz_rvv_slots[s], n);
            return;
        }
    }
    uint8_t tmp[64];
    memset(tmp, 0, sizeof(tmp));
    memcpy(tmp, &v, sizeof(v));
    memcpy((void *)ptr, tmp, n);
}

static inline int64_t hoz_rvv_vlre_impl(uintptr_t ptr, size_t nregs) {
    size_t n = nregs * 16;
    if (n > 64) n = 64;
    unsigned s = hoz_rvv_slot_next & 15u;
    hoz_rvv_slot_next++;
    memset(hoz_rvv_slots[s], 0, sizeof(hoz_rvv_slots[s]));
    if (ptr != 0) memcpy(hoz_rvv_slots[s], (const void *)ptr, n);
    uint64_t lo = 0;
    memcpy(&lo, hoz_rvv_slots[s], 8);
    hoz_rvv_slot_lo[s] = lo;
    return (int64_t)lo;
}

static inline void hoz_rvv_vsr_impl(uint64_t v, uintptr_t ptr, size_t nregs) {
    size_t n = nregs * 16;
    if (n > 64) n = 64;
    if (ptr == 0) return;
    for (unsigned k = 1; k <= 16; k++) {
        unsigned s = (hoz_rvv_slot_next - k) & 15u;
        if (hoz_rvv_slot_lo[s] == v) {
            memcpy((void *)ptr, hoz_rvv_slots[s], n);
            return;
        }
    }
    uint8_t tmp[64];
    memset(tmp, 0, sizeof(tmp));
    memcpy(tmp, &v, sizeof(v));
    memcpy((void *)ptr, tmp, n);
}
#endif /* HOZ_RVV_RUNTIME_HELPERS_H */
"#;

/// Return the macro wrapper definition for a supported `rvv_*` helper name.
pub fn rvv_helper_macro(name: &str) -> Option<String> {
    match name {
        "rvv_vsetvli" | "rvv_vsetivli" => Some(format!(
            "#define {name}(a, s, l) hoz_rvv_vsetvli_impl((uint64_t)(a), (uint64_t)(s), (uint64_t)(l))"
        )),
        "rvv_vsetvl" => Some(format!(
            "#define {name}(a, vt) hoz_rvv_vsetvl_impl((uint64_t)(a), (uint64_t)(vt))"
        )),
        "rvv_vle8" => Some(format!(
            "#define {name}(p) hoz_rvv_vle_impl((uintptr_t)(p), 1)"
        )),
        "rvv_vle16" => Some(format!(
            "#define {name}(p) hoz_rvv_vle_impl((uintptr_t)(p), 2)"
        )),
        "rvv_vle32" => Some(format!(
            "#define {name}(p) hoz_rvv_vle_impl((uintptr_t)(p), 4)"
        )),
        "rvv_vle64" => Some(format!(
            "#define {name}(p) hoz_rvv_vle_impl((uintptr_t)(p), 8)"
        )),
        "rvv_vse8" => Some(format!(
            "#define {name}(v, p) hoz_rvv_vse_impl((uint64_t)(v), (uintptr_t)(p), 1)"
        )),
        "rvv_vse16" => Some(format!(
            "#define {name}(v, p) hoz_rvv_vse_impl((uint64_t)(v), (uintptr_t)(p), 2)"
        )),
        "rvv_vse32" => Some(format!(
            "#define {name}(v, p) hoz_rvv_vse_impl((uint64_t)(v), (uintptr_t)(p), 4)"
        )),
        "rvv_vse64" => Some(format!(
            "#define {name}(v, p) hoz_rvv_vse_impl((uint64_t)(v), (uintptr_t)(p), 8)"
        )),
        _ => {
            if let Some(rest) = name.strip_prefix("rvv_vl")
                && let Some((nr_s, bits_s)) = rest.split_once("re")
                && matches!(nr_s, "1" | "2" | "4" | "8")
                && matches!(bits_s, "8" | "16" | "32" | "64")
            {
                return Some(format!(
                    "#define {name}(p) hoz_rvv_vlre_impl((uintptr_t)(p), {nr_s})"
                ));
            }
            if let Some(rest) = name.strip_prefix("rvv_vs")
                && let Some(nr_s) = rest.strip_suffix('r')
                && matches!(nr_s, "1" | "2" | "4" | "8")
            {
                return Some(format!(
                    "#define {name}(v, p) hoz_rvv_vsr_impl((uint64_t)(v), (uintptr_t)(p), {nr_s})"
                ));
            }
            None
        }
    }
}

/// Whether `name` is a supported `rvv_*` runtime helper.
pub fn is_supported_rvv_helper(name: &str) -> bool {
    rvv_helper_macro(name).is_some()
}

/// Scan C source text (outside string literals) for `rvv_*(` calls, returning
/// `(c_defs, unsupported_rvv_names)`.
pub fn rvv_helpers_for_c_source(source: &str) -> (String, Vec<String>) {
    let bytes = source.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut found = BTreeSet::new();
    let mut i = 0usize;
    let mut in_q: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
            i += 1;
            continue;
        }
        if i + 4 <= bytes.len()
            && &bytes[i..i + 4] == b"rvv_"
            && (i == 0 || !is_ident(bytes[i - 1]))
        {
            let mut end = i + 4;
            while end < bytes.len() && is_ident(bytes[end]) {
                end += 1;
            }
            let mut ws = end;
            while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if ws < bytes.len() && bytes[ws] == b'(' {
                found.insert(source[i..end].to_owned());
            }
            i = end;
            continue;
        }
        i += 1;
    }
    let mut defs = String::new();
    let mut unsupported = Vec::new();
    let mut emitted_state = false;
    for name in found {
        if let Some(mac) = rvv_helper_macro(&name) {
            if !emitted_state {
                defs.push_str(RVV_RUNTIME_STATE_HEADER);
                emitted_state = true;
            }
            defs.push_str(&mac);
            defs.push('\n');
        } else {
            unsupported.push(name);
        }
    }
    (defs, unsupported)
}

/// Append generated definitions for every `hoz_vector_*`, `hoz_mask_*`, or `rvv_*`
/// helper in `helpers_used` that is not already defined in `runtime_h`. Returns
/// the text to append (empty when nothing is missing, or when every missing name
/// is outside the known namespace — unknown names keep their previous compile-error
/// behaviour rather than being silently stubbed).
pub fn defs_for_missing_helpers(runtime_h: &str, helpers_used: &BTreeSet<String>) -> String {
    let mut missing: Vec<&String> = helpers_used
        .iter()
        .filter(|h| {
            h.starts_with("hoz_vector_") || h.starts_with("hoz_mask_") || h.starts_with("rvv_")
        })
        .filter(|h| !is_defined_in_template(runtime_h, h))
        .collect();
    missing.sort();
    let mut out = String::new();
    let mut emitted_header = false;
    let mut emitted_rvv = false;
    for name in missing {
        if let Some(mac) = rvv_helper_macro(name) {
            if !emitted_rvv {
                out.push('\n');
                out.push_str(RVV_RUNTIME_STATE_HEADER);
                emitted_rvv = true;
            }
            out.push_str(&mac);
            out.push('\n');
            continue;
        }
        if let Some(def) = vector_helper_definition(name) {
            if !emitted_header {
                out.push_str(
                    "\n#ifndef HOZ_RUNTIME_GENERATED_HELPERS_H\n\
                     #define HOZ_RUNTIME_GENERATED_HELPERS_H\n\
                     /* Generated helper definitions for parameterised VectorOp names */\n",
                );
                emitted_header = true;
            }
            out.push_str(&def);
            out.push('\n');
        }
    }
    if emitted_header {
        out.push_str("\n#endif /* HOZ_RUNTIME_GENERATED_HELPERS_H */\n");
    }
    out
}

/// Whether `runtime_h` already defines `name`, including definitions produced by
/// macro token-pasting (the template defines e.g. `hoz_vector_pslldq_##n`, which
/// defines `hoz_vector_pslldq_4` after expansion).
fn is_defined_in_template(runtime_h: &str, name: &str) -> bool {
    if runtime_h.contains(&format!("{name}(")) {
        return true;
    }
    let stem_len = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    stem_len < name.len() && runtime_h.contains(&format!("{}##", &name[..stem_len]))
}

/// Produce the C definition for one `hoz_vector_*` helper, or `None` when the
/// name is outside the known namespace.
pub fn vector_helper_definition(name: &str) -> Option<String> {
    let n = name.strip_prefix("hoz_")?;
    if let Some(op) = n.strip_prefix("vector_") {
        return vector_op_definition(op);
    }
    // Mask-namespace helpers (VectorOp::MaskAnd => "mask_and") have no
    // `vector_` infix; the shared table matches them by their `mask_`-prefixed
    // op names, so pass the remainder through unchanged.
    if n.starts_with("mask_") {
        return vector_op_definition(n);
    }
    None
}

/// Emit a per-lane binary helper body:
/// `static inline hoz_u128 hoz_vector_{op}{width}(hoz_u128 a, hoz_u128 b) { ... }`
/// where each element of `a`/`b` is combined by the C expression template
/// `{expr}` over `uint{bits}_t x = xa[i], y = ya[i];`.
fn lane_binary_helper(op: &str, width: &str, ty: &str, count: usize, expr: &str) -> String {
    format!(
        "static inline hoz_u128 hoz_vector_{op}{width}(hoz_u128 a, hoz_u128 b) {{\n\
         \x20   {ty} xa[{count}], ya[{count}], r[{count}];\n\
         \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16);\n\
         \x20   for (int i = 0; i < {count}; i++) {{ {ty} x = xa[i], y = ya[i]; r[i] = {expr}; }}\n\
         \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
         }}\n"
    )
}

/// Emit a per-lane ternary helper `hoz_vector_{op}(a, b, c)` combining three
/// vectors element-wise with the C expression over `xa/ya/za` lanes.
fn lane_ternary_helper(op: &str, ty: &str, count: usize, expr: &str) -> String {
    format!(
        "static inline hoz_u128 hoz_vector_{op}(hoz_u128 a, hoz_u128 b, hoz_u128 c) {{\n\
         \x20   {ty} xa[{count}], ya[{count}], za[{count}], r[{count}];\n\
         \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16); memcpy(za, &c, 16);\n\
         \x20   for (int i = 0; i < {count}; i++) {{ {ty} x = xa[i], y = ya[i], z = za[i]; r[i] = {expr}; }}\n\
         \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
         }}\n"
    )
}

fn vector_op_definition(op: &str) -> Option<String> {
    // ---- pshufd: selector-driven dword permute (selector baked into the name) ----
    if let Some(hex) = op.strip_prefix("shuffle_u32_") {
        let sel = u32::from_str_radix(hex, 16).ok()?;
        let mut body = format!(
            "static inline hoz_u128 hoz_vector_shuffle_u32_{hex}(hoz_u128 v) {{\n\
             \x20   uint32_t w[4]; memcpy(w, &v, 16);\n\
             \x20   uint32_t o[4];\n"
        );
        for i in 0..4 {
            body.push_str(&format!(
                "    o[{i}] = w[(0x{sel:02X} >> {}) & 3];\n",
                i * 2
            ));
        }
        body.push_str("   memcpy(&v, o, 16); return v; }\n");
        return Some(body);
    }
    // ---- pshuflw / pshufhw: word permute within the low / high qword ----
    for (prefix, base) in [("shuffle_low_u16_", 0usize), ("shuffle_high_u16_", 4)] {
        if let Some(hex) = op.strip_prefix(prefix) {
            let sel = u32::from_str_radix(hex, 16).ok()?;
            let mut body = format!(
                "static inline hoz_u128 hoz_vector_{prefix}{hex}(hoz_u128 v) {{\n\
                 \x20   uint16_t w[8]; memcpy(w, &v, 16);\n"
            );
            for i in 0..4 {
                body.push_str(&format!(
                    "    w[{d}] = w[{s} + ((0x{sel:02X} >> {shift}) & 3)];\n",
                    d = base + i,
                    s = base,
                    shift = i * 2
                ));
            }
            body.push_str("   memcpy(&v, w, 16); return v; }\n");
            return Some(body);
        }
    }
    // ---- padd / psub / pmullw / pmulld width families (per-lane wrap-around) ----
    for (prefix, c_op) in [("add_u", "+"), ("sub_u", "-"), ("mul_u", "*")] {
        if let Some(width) = op.strip_prefix(prefix) {
            let (ty, count) = match width {
                "8" => ("uint8_t", 16),
                "16" => ("uint16_t", 8),
                "32" => ("uint32_t", 4),
                "64" => ("uint64_t", 2),
                _ => return None,
            };
            return Some(lane_binary_helper(
                prefix,
                width,
                ty,
                count,
                &format!("({ty})(x {c_op} y)"),
            ));
        }
    }
    // ---- lane-wise signed / unsigned min & max ----
    for kind in ["min", "max"] {
        for (suffix, ty32, ty64) in [("i", "int32_t", "int64_t"), ("u", "uint32_t", "uint64_t")] {
            for (width, ty, count) in [("32", ty32, 4usize), ("64", ty64, 2)] {
                if op != format!("{kind}_{suffix}{width}").as_str() {
                    continue;
                }
                let select = if kind == "min" {
                    "(x < y ? x : y)"
                } else {
                    "(x > y ? x : y)"
                };
                return Some(lane_binary_helper(
                    &format!("{kind}_{suffix}"),
                    width,
                    ty,
                    count,
                    select,
                ));
            }
        }
    }
    // ---- per-lane float arithmetic (bit-punned through float/double). The
    // width is part of the op name itself: vector_fadd_f32 / vector_fadd_f64. ----
    for fop in ["fadd", "fsub", "fmul", "fdiv", "fmin", "fmax"] {
        for (suffix, ty, count) in [("f32", "float", 4usize), ("f64", "double", 2)] {
            let name = format!("{fop}_{suffix}");
            if op != name {
                continue;
            }
            let body = match fop {
                "fadd" => "(x + y)",
                "fsub" => "(x - y)",
                "fmul" => "(x * y)",
                "fdiv" => "(x / y)",
                "fmin" => "(x < y ? x : y)",
                _ => "(x > y ? x : y)",
            };
            return Some(lane_binary_helper(&name, "", ty, count, body));
        }
    }
    // ---- VEX fused multiply-add families (ternary: a*b (+/-) c) ----
    for (fop, expr) in [
        ("fmadd", "(x * y + z)"),
        ("fmsub", "(x * y - z)"),
        ("fnmadd", "(z - x * y)"),
        ("fnmsub", "(-x * y - z)"),
    ] {
        for (suffix, ty, count) in [("f32", "float", 4usize), ("f64", "double", 2)] {
            let name = format!("{fop}_{suffix}");
            if op == name {
                return Some(lane_ternary_helper(&name, ty, count, expr));
            }
        }
    }
    // ---- per-lane integer negate / absolute value (unary over both halves) ----
    for (prefix, expr) in [("neg_i", "(-v)"), ("abs_i", "(v < 0 ? -v : v)")] {
        if let Some(width) = op.strip_prefix(prefix) {
            let (ty, count) = match width {
                "8" => ("int8_t", 16),
                "16" => ("int16_t", 8),
                "32" => ("int32_t", 4),
                "64" => ("int64_t", 2),
                _ => return None,
            };
            return Some(format!(
                "static inline hoz_u128 hoz_vector_{prefix}{width}(hoz_u128 a) {{\n\
                 \x20   {ty} x[{count}]; {ty} r[{count}];\n\
                 \x20   memcpy(x, &a, 16);\n\
                 \x20   for (int i = 0; i < {count}; i++) {{ {ty} v = x[i]; r[i] = {expr}; }}\n\
                 \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
                 }}\n"
            ));
        }
    }
    // ---- EVEX k-mask integer compares: vector lanes -> bitmask (1 bit/lane) ----
    // `mask_cmp_{pred}_u{width}`; lane count is 128/width, result bit i is the
    // lane-i predicate. Consumers truncate the return to a 64-bit k register.
    if let Some(rest) = op.strip_prefix("mask_cmp_") {
        let (pred, width) = rest.split_once("_u")?;
        let (signed, c_expr) = match pred {
            "eq" => (true, "(x == y)"),
            "ne" => (true, "(x != y)"),
            "lt" => (true, "(x < y)"),
            "le" => (true, "(x <= y)"),
            "gt" => (true, "(x > y)"),
            "ge" => (true, "(x >= y)"),
            "ult" => (false, "(x < y)"),
            "ule" => (false, "(x <= y)"),
            "ugt" => (false, "(x > y)"),
            "uge" => (false, "(x >= y)"),
            _ => return None,
        };
        let _ = signed;
        let (ty, count) = match width {
            "8" => ("uint8_t", 16usize),
            "16" => ("uint16_t", 8),
            "32" => ("uint32_t", 4),
            "64" => ("uint64_t", 2),
            _ => return None,
        };
        return Some(format!(
            "static inline hoz_u128 hoz_vector_mask_cmp_{pred}_u{width}(hoz_u128 a, hoz_u128 b) {{\n\
             \x20   {ty} xa[{count}], ya[{count}];\n\
             \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16);\n\
             \x20   uint64_t bits = 0;\n\
             \x20   for (int i = 0; i < {count}; i++) {{ {ty} x = xa[i], y = ya[i]; bits |= (uint64_t){c_expr} ? (1ULL << i) : 0; }}\n\
             \x20   hoz_u128 out = {{ bits, 0 }}; return out;\n\
             }}\n"
        ));
    }
    // ---- EVEX k-mask float compares: `mask_fcmp_{pred}_f{32,64}` ----
    if let Some(rest) = op.strip_prefix("mask_fcmp_") {
        let (pred, suffix) = rest.split_once("_f")?;
        let c_expr = match pred {
            "eq" => "(x == y)",
            "ne" => "(x != y)",
            "lt" => "(x < y)",
            "le" => "(x <= y)",
            "gt" => "(x > y)",
            "ge" => "(x >= y)",
            "ord" => "(!(x != x) && !(y != y))",
            "unord" => "((x != x) || (y != y))",
            _ => return None,
        };
        let (ty, count) = match suffix {
            "32" => ("float", 4usize),
            "64" => ("double", 2),
            _ => return None,
        };
        return Some(format!(
            "static inline hoz_u128 hoz_vector_mask_fcmp_{pred}_f{suffix}(hoz_u128 a, hoz_u128 b) {{\n\
             \x20   {ty} xa[{count}], ya[{count}];\n\
             \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16);\n\
             \x20   uint64_t bits = 0;\n\
             \x20   for (int i = 0; i < {count}; i++) {{ {ty} x = xa[i], y = ya[i]; bits |= (uint64_t){c_expr} ? (1ULL << i) : 0; }}\n\
             \x20   hoz_u128 out = {{ bits, 0 }}; return out;\n\
             }}\n"
        ));
    }
    // ---- masked blend/select: `vector_select_{m,z}_u{width}` ----
    // Ternary (kmask, a, b): lane i takes `a` when its mask bit is set, else `b`
    // (merge, `_m`) or zero (zeroing, `_z`) — matches VectorOp::SelectMask.
    if let Some(rest) = op.strip_prefix("select_") {
        let (mode, width) = rest.split_once('_')?;
        if mode != "m" && mode != "z" {
            return None;
        }
        let (ty, count) = match width {
            "u8" => ("uint8_t", 16usize),
            "u16" => ("uint16_t", 8),
            "u32" => ("uint32_t", 4),
            "u64" => ("uint64_t", 2),
            _ => return None,
        };
        if mode == "z" {
            // Zeroing lifts carry only (mask, val): set lanes take `a`, clear
            // lanes are zero — no merge operand exists.
            return Some(format!(
                "static inline hoz_u128 hoz_vector_select_z_{width}(hoz_u128 kmask, hoz_u128 a) {{\n\
                 \x20   {ty} xa[{count}], r[{count}];\n\
                 \x20   memcpy(xa, &a, 16);\n\
                 \x20   for (int i = 0; i < {count}; i++) {{ r[i] = ((kmask.lo >> i) & 1) ? xa[i] : 0; }}\n\
                 \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
                 }}\n"
            ));
        }
        return Some(format!(
            "static inline hoz_u128 hoz_vector_select_m_{width}(hoz_u128 kmask, hoz_u128 a, hoz_u128 b) {{\n\
             \x20   {ty} xa[{count}], ya[{count}], r[{count}];\n\
             \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16);\n\
             \x20   for (int i = 0; i < {count}; i++) {{ r[i] = ((kmask.lo >> i) & 1) ? xa[i] : ya[i]; }}\n\
             \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
             }}\n"
        ));
    }
    // ---- masked loads: `vector_masked_load_{z,m}_{i,u}{width}` ----
    // Ternary (mask, pointer, dst) per the lifters: lane i keeps its value from
    // `dst` when the mask bit is clear (merge, `_m`) or zeroes (`_z`), otherwise
    // loads `width/8` bytes from pointer + i*(width/8). The i/u distinction only
    // matters when destination lanes are wider than the load (SVE extend loads);
    // the op does not encode that width, so the loaded value is sign-extended
    // from its own width for `_i` and kept as-is for `_u`.
    if let Some(rest) = op.strip_prefix("masked_load_") {
        let (mode, ext) = rest.split_once('_')?;
        if mode != "z" && mode != "m" {
            return None;
        }
        let (ty, count) = match ext {
            "u8" => ("uint8_t", 16usize),
            "u16" => ("uint16_t", 8),
            "u32" => ("uint32_t", 4),
            "u64" => ("uint64_t", 2),
            "i8" => ("int8_t", 16),
            "i16" => ("int16_t", 8),
            "i32" => ("int32_t", 4),
            "i64" => ("int64_t", 2),
            _ => return None,
        };
        let bytes = 16 / count;
        // Sign-extend inline (no helper to collide across widths): shift the raw
        // load up and back down within int64_t, then narrow to the lane type.
        let load_expr = if ext.starts_with('i') && bytes < 8 {
            format!(
                "({ty})((int64_t)raw << {shift} >> {shift})",
                shift = 64 - bytes * 8
            )
        } else {
            format!("({ty})raw")
        };
        let zero_branch = if mode == "z" {
            "      } else {\n                 d[i] = 0;\n".to_owned()
        } else {
            String::new()
        };
        return Some(format!(
            "static inline hoz_u128 hoz_vector_masked_load_{mode}_{ext}(hoz_u128 kmask, hoz_u128 ptr, hoz_u128 dst) {{\n\
             \x20   {ty} d[{count}];\n\
             \x20   memcpy(d, &dst, 16);\n\
             \x20   uint64_t base = ptr.lo;\n\
             \x20   for (int i = 0; i < {count}; i++) {{\n\
             \x20       if ((kmask.lo >> i) & 1) {{\n\
             \x20           uint64_t raw = 0; memcpy(&raw, (const void *)(base + (uint64_t)i * {bytes}), {bytes});\n\
             \x20           d[i] = {load_expr};\n\
             \x20       {zero_branch}\
             \x20   }}\n\
             \x20   }}\n\
             \x20   hoz_u128 out; memcpy(&out, d, 16); return out;\n\
             }}\n"
        ));
    }
    // ---- k-mask logical ops (bitwise over the 64-bit k registers). These are
    // emitted as `hoz_mask_*` (no `vector_` infix); vector_op_definition also
    // receives them as `vector_mask_*` after prefix normalisation. ----
    for (name, c_expr) in [
        ("mask_and", "a.lo & b.lo"),
        ("mask_or", "a.lo | b.lo"),
        ("mask_xor", "a.lo ^ b.lo"),
        ("mask_andnot", "a.lo & ~b.lo"),
    ] {
        if op == name {
            return Some(format!(
                "static inline hoz_u128 hoz_{name}(hoz_u128 a, hoz_u128 b) {{ return (hoz_u128){{ {c_expr}, 0 }}; }}\n"
            ));
        }
    }
    if op == "mask_not" {
        return Some(
            "static inline hoz_u128 hoz_mask_not(hoz_u128 a) { return (hoz_u128){ ~a.lo, 0 }; }\n"
                .to_owned(),
        );
    }
    // ---- k-mask shifts (immediate baked into the name, single operand) ----
    if let Some(rest) = op.strip_prefix("mask_shl_") {
        let n: u32 = rest.parse().ok()?;
        return Some(format!(
            "static inline hoz_u128 hoz_mask_shl_{n}(hoz_u128 a) {{ return (hoz_u128){{ a.lo << {n}, 0 }}; }}\n"
        ));
    }
    if let Some(rest) = op.strip_prefix("mask_shr_") {
        let n: u32 = rest.parse().ok()?;
        return Some(format!(
            "static inline hoz_u128 hoz_mask_shr_{n}(hoz_u128 a) {{ return (hoz_u128){{ a.lo >> {n}, 0 }}; }}\n"
        ));
    }
    // ---- pshufb: a = table (destination), b = indices (source) ----
    if op == "pshufb" {
        return Some(
            "static inline hoz_u128 hoz_vector_pshufb(hoz_u128 a, hoz_u128 b) {\n\
             \x20   uint8_t t[16], s[16], r[16];\n\
             \x20   memcpy(t, &a, 16); memcpy(s, &b, 16);\n\
             \x20   for (int i = 0; i < 16; i++) r[i] = (t[i] & 0x80) ? 0 : s[t[i] & 0x0F];\n\
             \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
             }\n"
            .to_owned(),
        );
    }
    // ---- pmuludq: 32x32 -> 64 per dword lane (low dwords of each pair) ----
    if op == "pmuludq" {
        return Some(
            "static inline hoz_u128 hoz_vector_pmuludq(hoz_u128 a, hoz_u128 b) {\n\
             \x20   uint32_t x[4], y[4]; uint64_t r[2];\n\
             \x20   memcpy(x, &a, 16); memcpy(y, &b, 16);\n\
             \x20   r[0] = (uint64_t)x[0] * y[0]; r[1] = (uint64_t)x[2] * y[2];\n\
             \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
             }\n"
            .to_owned(),
        );
    }
    // ---- ARM64 NEON unsigned >= compare ----
    if let Some(width) = op.strip_prefix("cmphs_u") {
        let (ty, count, mask) = match width {
            "8" => ("uint8_t", 16usize, "UINT8_MAX"),
            "16" => ("uint16_t", 8, "UINT16_MAX"),
            "32" => ("uint32_t", 4, "UINT32_MAX"),
            "64" => ("uint64_t", 2, "UINT64_MAX"),
            _ => return None,
        };
        return Some(lane_binary_helper(
            "cmphs_u",
            width,
            ty,
            count,
            &format!("(x >= y ? ({ty}){mask} : 0)"),
        ));
    }
    // ---- ARM64 NEON unzip (uzp1 / uzp2) ----
    for (prefix, odd) in [("uzp1_u", 0usize), ("uzp2_u", 1usize)] {
        if let Some(width) = op.strip_prefix(prefix) {
            let (ty, count) = match width {
                "8" => ("uint8_t", 16usize),
                "16" => ("uint16_t", 8),
                "32" => ("uint32_t", 4),
                "64" => ("uint64_t", 2),
                _ => return None,
            };
            let half = count / 2;
            return Some(format!(
                "static inline hoz_u128 hoz_vector_{prefix}{width}(hoz_u128 a, hoz_u128 b) {{\n\
                 \x20   {ty} xa[{count}], ya[{count}], r[{count}];\n\
                 \x20   memcpy(xa, &a, 16); memcpy(ya, &b, 16);\n\
                 \x20   for (int i = 0; i < {half}; i++) {{ r[i] = xa[2 * i + {odd}]; r[{half} + i] = ya[2 * i + {odd}]; }}\n\
                 \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
                 }}\n"
            ));
        }
    }
    // ---- ARM64 NEON zero-extending widen low/high (uxtl / uxtl2) ----
    for (prefix, high) in [("uxtl_u", false), ("uxtl2_u", true)] {
        if let Some(width) = op.strip_prefix(prefix) {
            let (in_ty, out_ty, out_count) = match width {
                "8" => ("uint8_t", "uint16_t", 8usize),
                "16" => ("uint16_t", "uint32_t", 4),
                "32" => ("uint32_t", "uint64_t", 2),
                _ => return None,
            };
            let offset = if high { out_count } else { 0 };
            let in_count = out_count * 2;
            return Some(format!(
                "static inline hoz_u128 hoz_vector_{prefix}{width}(hoz_u128 a) {{\n\
                 \x20   {in_ty} x[{in_count}]; {out_ty} r[{out_count}];\n\
                 \x20   memcpy(x, &a, 16);\n\
                 \x20   for (int i = 0; i < {out_count}; i++) {{ r[i] = ({out_ty})x[{offset} + i]; }}\n\
                 \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
                 }}\n"
            ));
        }
    }
    // ---- ARM64 NEON single-register tbl ----
    if op == "tbl" {
        return Some(
            "static inline hoz_u128 hoz_vector_tbl(hoz_u128 a, hoz_u128 b) {\n\
             \x20   uint8_t t[16], idx[16], r[16];\n\
             \x20   memcpy(t, &a, 16); memcpy(idx, &b, 16);\n\
             \x20   for (int i = 0; i < 16; i++) r[i] = (idx[i] < 16) ? t[idx[i]] : 0;\n\
             \x20   hoz_u128 out; memcpy(&out, r, 16); return out;\n\
             }\n"
            .to_owned(),
        );
    }
    if op == "movemask_u8" {
        return Some(
            "static inline uint64_t hoz_vector_movemask_u8(hoz_u128 a) {\n\
             \x20   uint8_t b[16];\n\
             \x20   memcpy(b, &a, 16);\n\
             \x20   uint64_t m = 0;\n\
             \x20   for (int i = 0; i < 16; i++) { m |= ((uint64_t)(b[i] >> 7) << i); }\n\
             \x20   return m;\n\
             }\n"
            .to_owned(),
        );
    }
    // ---- pslldq / psrldq immediate wrappers over the template helpers.
    // The lift gives these ops a single vector input (lhs = None), matching the
    // one-argument template helpers; these are only reached for `n` values the
    // template macro does not cover. ----
    if let Some(rest) = op.strip_prefix("pslldq_") {
        let n: u32 = rest.parse().ok()?;
        return Some(format!(
            "static inline hoz_u128 hoz_vector_pslldq_{n}(hoz_u128 a) {{ return hoz_vector_pslldq_helper(a, {n}); }}\n"
        ));
    }
    if let Some(rest) = op.strip_prefix("psrldq_") {
        let n: u32 = rest.parse().ok()?;
        return Some(format!(
            "static inline hoz_u128 hoz_vector_psrldq_{n}(hoz_u128 a) {{ return hoz_vector_psrldq_helper(a, {n}); }}\n"
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_selector_helpers_are_generated_for_arbitrary_selectors() {
        let used: BTreeSet<String> = ["hoz_vector_shuffle_u32_e0".to_string()]
            .into_iter()
            .collect();
        let defs = defs_for_missing_helpers("", &used);
        assert!(defs.contains("hoz_vector_shuffle_u32_e0(hoz_u128 v)"));
        // 0xE5 = 11 10 01 01 -> dst lanes 1,1,2,3
        let used: BTreeSet<String> = ["hoz_vector_shuffle_u32_e5".to_string()]
            .into_iter()
            .collect();
        let defs = defs_for_missing_helpers("", &used);
        assert!(defs.contains("0xE5 >> 0") && defs.contains("0xE5 >> 6"));
    }

    #[test]
    fn helpers_already_in_the_template_are_not_duplicated() {
        let template =
            "static inline hoz_u128 hoz_vector_and(hoz_u128 a, hoz_u128 b) { return a; }\n";
        let used: BTreeSet<String> = [
            "hoz_vector_and".to_string(),
            "hoz_vector_pshufb".to_string(),
        ]
        .into_iter()
        .collect();
        let defs = defs_for_missing_helpers(template, &used);
        assert!(!defs.contains("hoz_vector_and("), "{defs}");
        assert!(defs.contains("hoz_vector_pshufb(hoz_u128 a, hoz_u128 b)"));
    }

    #[test]
    fn macro_generated_template_definitions_are_recognised() {
        let template = "#define HOZ_DEF_BYTESHIFT(n) \\\\
    static inline hoz_u128 hoz_vector_pslldq_##n(hoz_u128 a) { return a; }\\\\n\
HOZ_DEF_BYTESHIFT(4)\n";
        let used: BTreeSet<String> = ["hoz_vector_pslldq_4".to_string()].into_iter().collect();
        let defs = defs_for_missing_helpers(template, &used);
        assert!(defs.is_empty(), "{defs}");
    }

    #[test]
    fn generated_section_carries_its_own_include_guard() {
        // The template's `#endif` closes HOZ_RUNTIME_H; the appended section is
        // outside that guard, so re-including the header would re-emit it.
        let used: BTreeSet<String> = ["hoz_vector_pshufb".to_string()].into_iter().collect();
        let defs = defs_for_missing_helpers("#endif\n", &used);
        assert!(defs.contains("#ifndef HOZ_RUNTIME_GENERATED_HELPERS_H"));
        assert!(
            defs.trim_end()
                .ends_with("#endif /* HOZ_RUNTIME_GENERATED_HELPERS_H */")
        );
    }

    #[test]
    fn unknown_names_stay_unstubbed() {
        let used: BTreeSet<String> = ["hoz_vector_sve_cnt".to_string()].into_iter().collect();
        let defs = defs_for_missing_helpers("", &used);
        assert!(defs.is_empty(), "{defs}");
    }

    #[test]
    fn width_families_and_float_ops_are_covered() {
        for name in [
            "hoz_vector_add_u8",
            "hoz_vector_mul_u16",
            "hoz_vector_min_i32",
            "hoz_vector_max_u64",
            "hoz_vector_fadd_f32",
            "hoz_vector_fdiv_f64",
            "hoz_vector_fmadd_f32",
            "hoz_vector_fnmsub_f64",
            "hoz_vector_mask_cmp_eq_u8",
            "hoz_vector_mask_fcmp_unord_f32",
            "hoz_mask_and",
            "hoz_mask_not",
            "hoz_mask_shl_3",
            "hoz_vector_masked_load_z_u32",
            "hoz_vector_masked_load_m_i8",
            "hoz_vector_select_m_u8",
            "hoz_vector_select_z_u32",
            "hoz_vector_neg_i32",
            "hoz_vector_pmuludq",
            "hoz_vector_pshufb",
            "hoz_vector_pslldq_4",
            "hoz_vector_psrldq_8",
            "hoz_vector_shuffle_low_u16_9b",
            "hoz_vector_shuffle_high_u16_4e",
        ] {
            assert!(
                vector_helper_definition(name).is_some(),
                "missing definition for {name}"
            );
        }
    }

    #[test]
    fn generated_helpers_compile_as_c11() {
        // Render a representative set and syntax-check them with the system C
        // compiler when available (skipped silently when cc is absent).
        let names = [
            "hoz_vector_shuffle_u32_e5",
            "hoz_vector_shuffle_low_u16_9b",
            "hoz_vector_add_u8",
            "hoz_vector_mul_u16",
            "hoz_vector_min_i32",
            "hoz_vector_fadd_f32",
            "hoz_vector_neg_i64",
            "hoz_vector_pshufb",
            "hoz_vector_pmuludq",
        ];
        let mut src = String::from(
            "#include <stdint.h>\n#include <string.h>\ntypedef struct { uint64_t lo, hi; } hoz_u128;\n\
             static inline hoz_u128 hoz_vector_pslldq_helper(hoz_u128 a, int shift) { (void)a; (void)shift; return a; }\n",
        );
        for n in names {
            src.push_str(&vector_helper_definition(n).expect(n));
        }
        src.push_str("int main(void){ hoz_u128 v = {1,2}; (void)hoz_vector_shuffle_u32_e5(v); (void)hoz_vector_add_u8(v,v); return 0; }\n");
        let path =
            std::env::temp_dir().join(format!("hoz_runtime_helpers_test_{}.c", std::process::id()));
        std::fs::write(&path, &src).unwrap();
        let out = std::process::Command::new("cc")
            .args(["-std=c11", "-fsyntax-only", "-Wall", "-Werror"])
            .arg(&path)
            .output();
        let _ = std::fs::remove_file(&path);
        if let Ok(o) = out {
            assert!(
                o.status.success(),
                "cc failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }

    #[test]
    fn rvv_helpers_compile_and_flag_unsupported() {
        let sample = r#"
void f(uint8_t *dst, const uint8_t *src, uintptr_t p) {
    int64_t v = 0;
    rvv_vsetivli(8, 1, 4);
    rvv_vsetvli(16, 1, 8);
    rvv_vsetvl(4, 0);
    v = rvv_vle8(src);
    rvv_vse8(v, dst);
    v = rvv_vle8(p);
    rvv_vse8(v, p);
    (void)rvv_exotic_unknown(p);
    /* rvv_in_comment(p) should be ignored */
    (void)"rvv_in_string(p)";
}
"#;
        let (defs, unsupported) = rvv_helpers_for_c_source(sample);
        assert_eq!(unsupported, vec!["rvv_exotic_unknown".to_string()]);
        assert!(defs.contains("#define rvv_vsetivli("));
        assert!(defs.contains("#define rvv_vle8("));
        assert!(defs.contains("#define rvv_vse8("));
        let full = format!("{defs}\n#define rvv_exotic_unknown(...) ((int64_t)0)\n{sample}\n");
        let path =
            std::env::temp_dir().join(format!("hoz_rvv_helpers_test_{}.c", std::process::id()));
        std::fs::write(&path, &full).unwrap();
        let out = std::process::Command::new("cc")
            .args(["-std=c11", "-fsyntax-only", "-Wall", "-Werror"])
            .arg(&path)
            .output();
        let _ = std::fs::remove_file(&path);
        if let Ok(o) = out {
            assert!(
                o.status.success(),
                "cc failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}
