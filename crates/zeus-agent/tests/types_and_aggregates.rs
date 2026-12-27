#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_decompiler::{DecompileOptions, decompile_ssa_with_options};
use zeus_types::{TypeConstraints, TypeFact, TypeKind, TypeLibrary, compute_layout};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x4_{prefix}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const FIXTURE_C: &str = r#"
#include <stdint.h>
#include <stddef.h>

struct Point {
    int32_t x;
    int32_t y;
};

struct Shape {
    uint8_t tag;
    struct Point origin;
    int64_t weight;
};

struct ListNode {
    int32_t value;
    uint32_t flags;
    struct ListNode *next;
};

struct TaggedValue {
    uint32_t kind;
    union {
        int32_t i_val;
        uint16_t u16_val;
        uint64_t u64_val;
    } payload;
};

struct Item {
    int32_t id;
    uint16_t count;
    uint16_t flags;
    int64_t total;
    int32_t delta;
};

struct Ops {
    int32_t (*step)(void *ctx, int32_t v);
    int32_t (*finish)(void *ctx);
    int32_t bias;
};

struct Telemetry {
    uint32_t seq;
    uint32_t flags;
    int32_t temp;
    int64_t total;
};

struct Telemetry g_telemetry = { 1u, 0u, -4, 100 };
int32_t g_threshold = 42;

__attribute__((noinline))
int64_t eval_shape(const struct Shape *s) {
    int64_t res = s->weight;
    if (s->tag > 1u) {
        if (s->origin.x < 0) {
            res -= s->origin.y;
        } else {
            res += (int64_t)s->origin.x + s->origin.y;
        }
    }
    return res + (int64_t)s->tag;
}

__attribute__((noinline))
int64_t sum_list(const struct ListNode *head) {
    int64_t total = 0;
    const struct ListNode *cur = head;
    while (cur != NULL) {
        if ((cur->flags & 0x80000001u) != 0u) {
            if (cur->value < 0) {
                total -= cur->value;
            } else {
                total += cur->value;
            }
        }
        cur = cur->next;
    }
    return total;
}

__attribute__((noinline))
uint64_t eval_tagged(struct TaggedValue *tv, uint16_t mask) {
    if (tv->kind == 1u) {
        tv->payload.i_val += (int32_t)mask;
        return (uint64_t)(int64_t)tv->payload.i_val;
    } else if (tv->kind == 2u) {
        tv->payload.u16_val ^= mask;
        return tv->payload.u16_val;
    }
    tv->payload.u64_val += mask;
    return tv->payload.u64_val;
}

__attribute__((noinline))
int64_t sum_items(const struct Item *items, size_t n) {
    int64_t sum = 0;
    for (size_t i = 0; i < n; i++) {
        if (items[i].id < 0) {
            continue;
        }
        if ((items[i].flags & 2u) != 0u) {
            sum += items[i].total + (int64_t)items[i].count + (int64_t)items[i].delta;
        }
    }
    return sum;
}

__attribute__((noinline))
int64_t item_score_at(const struct Item *items, size_t idx) {
    return items[idx].total + (int64_t)items[idx].id + (int64_t)items[idx].delta;
}

__attribute__((noinline))
int32_t run_vtable(const struct Ops *ops, void *ctx, int32_t x) {
    int32_t a = ops->step(ctx, x);
    int32_t b = ops->finish(ctx);
    return a + b + ops->bias;
}

__attribute__((noinline))
int64_t update_global_state(int32_t sample) {
    g_telemetry.seq += 1u;
    if (sample > g_threshold) {
        g_telemetry.temp = sample;
        g_telemetry.total += (int64_t)sample;
    }
    return g_telemetry.total + g_telemetry.temp;
}

int main(void) {
    struct Shape sh = { 3u, { -5, 11 }, 200 };
    struct ListNode n2 = { 7, 1u, NULL };
    struct ListNode n1 = { -3, 1u, &n2 };
    struct TaggedValue tv = { 2u, { .u64_val = 0x1234ULL } };
    struct Item arr[2] = { { 1, 4u, 2u, 100, -5 }, { -1, 2u, 2u, 50, 3 } };
    return (int)(eval_shape(&sh) + sum_list(&n1) + (int64_t)eval_tagged(&tv, 5u) + sum_items(arr, 2) + item_score_at(arr, 1) + update_global_state(55));
}
"#;

fn compile_and_strip(dir: &Path, compiler: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let src = dir.join("fixture.c");
    let obj = dir.join(format!("fixture_{compiler}.o"));
    let unstripped = dir.join(format!("fixture_{compiler}_dbg"));
    let stripped = dir.join(format!("fixture_{compiler}_strip"));
    std::fs::write(&src, FIXTURE_C).expect("write fixture.c");

    #[cfg(target_os = "macos")]
    {
        let c_status = Command::new(compiler)
            .args([
                "-O2",
                "-gdwarf-4",
                "-fno-inline",
                "-fno-unroll-loops",
                "-c",
                "-o",
            ])
            .arg(&obj)
            .arg(&src)
            .status()
            .ok()?;
        if !c_status.success() {
            return None;
        }
        let l_status = Command::new(compiler)
            .args(["-O2", "-gdwarf-4", "-o"])
            .arg(&unstripped)
            .arg(&obj)
            .status()
            .ok()?;
        if !l_status.success() {
            return None;
        }
        let dsym_status = Command::new("dsymutil")
            .arg(&unstripped)
            .status()
            .expect("run dsymutil");
        assert!(dsym_status.success(), "dsymutil failed");
        let dwarf_path = dir
            .join(format!("fixture_{compiler}_dbg.dSYM"))
            .join("Contents/Resources/DWARF")
            .join(format!("fixture_{compiler}_dbg"));
        let strip_status = Command::new("strip")
            .arg("-o")
            .arg(&stripped)
            .arg(&unstripped)
            .status()
            .expect("run strip");
        assert!(strip_status.success(), "strip failed");
        Some((unstripped, dwarf_path, stripped))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = obj;
        let status = Command::new(compiler)
            .args(["-O2", "-g", "-fno-inline", "-no-pie", "-o"])
            .arg(&unstripped)
            .arg(&src)
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        std::fs::copy(&unstripped, &stripped).expect("copy to strip target");
        let strip_status = Command::new("strip")
            .args(["--strip-all"])
            .arg(&stripped)
            .status()
            .expect("run strip");
        assert!(strip_status.success(), "strip --strip-all failed");
        Some((unstripped.clone(), unstripped, stripped))
    }
}

fn read_elf_symbols(elf_path: &Path) -> BTreeMap<String, u64> {
    let out = Command::new("nm")
        .args(["-n", "--defined-only"])
        .arg(elf_path)
        .output()
        .expect("run nm");
    assert!(out.status.success(), "nm failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(addr_s), Some(_kind), Some(name)) = (parts.next(), parts.next(), parts.next())
            && let Ok(addr) = u64::from_str_radix(addr_s, 16)
        {
            map.insert(name.to_owned(), addr);
            #[cfg(target_os = "macos")]
            if let Some(trimmed) = name.strip_prefix('_') {
                map.entry(trimmed.to_owned()).or_insert(addr);
            }
        }
    }
    map
}

fn dwarf_struct_leaves(
    ty: &TypeKind,
    lib: &TypeLibrary,
    ptr_bytes: u64,
    base: u64,
    out: &mut BTreeMap<u64, (u64, Option<bool>)>,
) {
    let Some(resolved) = lib.resolve_alias(ty) else {
        return;
    };
    let TypeKind::Struct { fields, .. } = resolved else {
        return;
    };
    let Ok(layout) = compute_layout(resolved, lib, ptr_bytes) else {
        return;
    };
    for (field, fl) in fields.iter().zip(layout.fields) {
        let abs_off = base + fl.offset;
        if let Some(child) = lib.resolve_alias(&field.ty) {
            match child {
                TypeKind::Struct { fields, .. } if !fields.is_empty() => {
                    dwarf_struct_leaves(&field.ty, lib, ptr_bytes, abs_off, out);
                }
                TypeKind::Int { signed, .. } => {
                    out.insert(abs_off, (fl.size, Some(*signed)));
                }
                _ => {
                    out.insert(abs_off, (fl.size, None));
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn real_compiled_binaries_recover_aggregates_match_dwarf_and_propagate_overrides() {
    let tmp = TempDir::new("main");
    let mut ran_any = 0usize;
    #[cfg(target_os = "macos")]
    let compilers = ["clang"];
    #[cfg(not(target_os = "macos"))]
    let compilers = ["gcc", "clang"];
    for compiler in compilers {
        let Some((dbg_path, dwarf_path, strip_path)) = compile_and_strip(tmp.path(), compiler)
        else {
            assert_ne!(compiler, "gcc", "gcc compilation must succeed");
            continue;
        };
        ran_any += 1;
        verify_compiler_binary(compiler, &dbg_path, &dwarf_path, &strip_path);
    }
    assert!(ran_any >= 1, "at least one compiler must run");
}

#[cfg(unix)]
fn verify_compiler_binary(compiler: &str, dbg_path: &Path, dwarf_path: &Path, strip_path: &Path) {
    let syms = read_elf_symbols(dbg_path);

    let dbg_bytes: Arc<[u8]> = std::fs::read(dwarf_path).expect("read dbg binary").into();
    let dbg_analysis = Analysis::analyze(dbg_bytes, None, None).expect("analyze dbg binary");
    let dwarf = dbg_analysis
        .embedded_debug()
        .expect("DWARF debug info must be present in unstripped binary");

    let strip_bytes: Arc<[u8]> = std::fs::read(strip_path).expect("read stripped elf").into();
    let mut strip_analysis = Analysis::analyze(strip_bytes, None, None).expect("analyze stripped");
    let opts = DecompileOptions {
        fold_arc: false,
        enable_sailr: true,
        ..DecompileOptions::default()
    };

    // 1. Nested struct recovery on stripped binary vs DWARF ground truth (`eval_shape`)
    let eval_shape_addr = syms["eval_shape"];
    strip_analysis.ensure_function_decoded(eval_shape_addr);
    let shape_sig = dwarf
        .prototypes
        .get(&eval_shape_addr)
        .expect("DWARF prototype for eval_shape");
    let (_, shape_ptr_ty) = &shape_sig.params[0];
    let TypeKind::Pointer(shape_pointee) = shape_ptr_ty else {
        panic!("expected pointer param in DWARF eval_shape: {shape_ptr_ty:?}");
    };
    let mut dwarf_shape_leaves = BTreeMap::new();
    dwarf_struct_leaves(shape_pointee, &dwarf.types, 8, 0, &mut dwarf_shape_leaves);
    assert_eq!(dwarf_shape_leaves.get(&0).map(|v| v.0), Some(1));
    assert_eq!(dwarf_shape_leaves.get(&4).map(|v| v.0), Some(4));
    assert_eq!(dwarf_shape_leaves.get(&8).map(|v| v.0), Some(4));
    assert_eq!(dwarf_shape_leaves.get(&16).map(|v| v.0), Some(8));

    let shape_res = decompile_ssa_with_options(
        &strip_analysis,
        eval_shape_addr,
        None,
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile stripped eval_shape");
    let shape_text = shape_res.pseudocode.text(&shape_res.hir.name);
    assert!(
        shape_res.signature.contains("struct auto_s_"),
        "expected synthesized auto_s_ struct in stripped eval_shape:\n{shape_text}"
    );
    assert!(
        shape_res.signature.contains("pad_1[3]"),
        "expected explicit padding pad_1[3] in eval_shape:\n{}",
        shape_res.signature
    );
    let shape_agg = shape_res
        .hir
        .aggregate_layouts
        .first()
        .expect("aggregate layout for stripped eval_shape");
    for (&off, &(expected_bytes, expected_sign)) in &dwarf_shape_leaves {
        let recovered = shape_agg
            .fields
            .iter()
            .find(|f| f.offset == off)
            .unwrap_or_else(|| {
                panic!(
                    "missing DWARF field offset +{off} in stripped aggregate: {:#?}",
                    shape_agg.fields
                )
            });
        assert_eq!(
            u64::from(recovered.bytes),
            expected_bytes,
            "byte width mismatch at +{off}"
        );
        if let Some(sign) = expected_sign
            && let TypeFact::Concrete(TypeKind::Int { signed, .. }) = recovered.ty
        {
            assert_eq!(signed, sign, "signedness mismatch at +{off}");
        }
    }

    // 2. Linked list recovery (`sum_list`: self-referential +8 pointer + value + flags)
    let sum_list_addr = syms["sum_list"];
    strip_analysis.ensure_function_decoded(sum_list_addr);
    let list_res = decompile_ssa_with_options(
        &strip_analysis,
        sum_list_addr,
        None,
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile stripped sum_list");
    let list_text = list_res.pseudocode.text(&list_res.hir.name);
    assert!(
        list_res.signature.contains("struct auto_s_"),
        "expected synthesized struct for linked list:\n{list_text}"
    );
    let list_agg = list_res
        .hir
        .aggregate_layouts
        .first()
        .expect("linked list aggregate layout");
    let f0 = list_agg
        .fields
        .iter()
        .find(|f| f.offset == 0)
        .expect("+0 value");
    let f4 = list_agg
        .fields
        .iter()
        .find(|f| f.offset == 4)
        .expect("+4 flags");
    let f8 = list_agg
        .fields
        .iter()
        .find(|f| f.offset == 8)
        .expect("+8 next");
    assert_eq!(f0.bytes, 4);
    assert_eq!(f4.bytes, 4);
    assert_eq!(f8.bytes, 8);
    assert!(
        f8.self_referential,
        "expected +8 ListNode->next to be flagged self_referential: {list_agg:#?}\n{list_text}"
    );
    assert!(
        list_res.signature.contains("*field_8;"),
        "expected self-referential pointer declaration in:\n{}",
        list_res.signature
    );

    // 3. Tagged union recovery (`eval_tagged`)
    let eval_tagged_addr = syms["eval_tagged"];
    strip_analysis.ensure_function_decoded(eval_tagged_addr);
    let tagged_res = decompile_ssa_with_options(
        &strip_analysis,
        eval_tagged_addr,
        None,
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile stripped eval_tagged");
    let tagged_agg = tagged_res
        .hir
        .aggregate_layouts
        .first()
        .expect("tagged union aggregate layout");
    assert!(
        !tagged_agg.union_groups.is_empty(),
        "expected union_groups in eval_tagged: {tagged_agg:#?}"
    );
    assert!(
        tagged_res.signature.contains("union ")
            && tagged_res.signature.contains("u_8")
            && tagged_res.signature.contains("as_u16")
            && tagged_res.signature.contains("as_u32")
            && tagged_res.signature.contains("as_u64"),
        "expected union block in synthesized struct:\n{}",
        tagged_res.signature
    );

    // 4. Array-of-structs (`sum_items`, stride 24) + user overrides + arity mismatch reconciliation
    let sum_items_addr = syms["sum_items"];
    strip_analysis.ensure_function_decoded(sum_items_addr);
    let items_stripped = decompile_ssa_with_options(
        &strip_analysis,
        sum_items_addr,
        None,
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile stripped sum_items");
    let items_agg = items_stripped
        .hir
        .aggregate_layouts
        .first()
        .expect("sum_items aggregate layout");
    assert_eq!(
        items_agg.array_struct.as_ref().map(|a| a.stride),
        Some(24),
        "expected 24-byte array_struct stride on stripped sum_items: {items_agg:#?}"
    );
    assert!(
        items_stripped.signature.contains("struct auto_s_")
            && items_stripped.signature.contains("pad_14[4]"),
        "expected auto_s_ with tail pad_14[4] for 24-byte Item:\n{}",
        items_stripped.signature
    );

    let items_fn_name = strip_analysis
        .function(sum_items_addr)
        .unwrap()
        .name
        .clone();
    let mut user_lib = TypeLibrary::default();
    user_lib
        .load_c_header(&format!(
            "struct Item {{ int32_t id; uint16_t count; uint16_t flags; int64_t total; int32_t delta; }}; \
             int64_t {items_fn_name}(const struct Item *items, uint64_t n);"
        ))
        .expect("parse exact Item header");
    let items_typed = decompile_ssa_with_options(
        &strip_analysis,
        sum_items_addr,
        Some(&user_lib),
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile typed sum_items");
    let items_typed_text = items_typed.pseudocode.text(&items_fn_name);
    assert!(
        items_typed_text.contains("total")
            && items_typed_text.contains("id")
            && items_typed_text.contains("delta"),
        "expected declared Item field names in typed C output:\n{items_typed_text}"
    );

    // Deliberate arity mismatch (declared 1 param vs actual 2 params): must NOT drop `items` struct!
    let mut mismatch_lib = TypeLibrary::default();
    mismatch_lib
        .load_c_header(&format!(
            "struct Item {{ int32_t id; uint16_t count; uint16_t flags; int64_t total; int32_t delta; }}; \
             int64_t {items_fn_name}(struct Item *items);"
        ))
        .expect("parse mismatched Item header");
    let items_mismatch = decompile_ssa_with_options(
        &strip_analysis,
        sum_items_addr,
        Some(&mismatch_lib),
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile arity-mismatched sum_items");
    let items_mismatch_text = items_mismatch.pseudocode.text(&items_fn_name);
    assert!(
        items_mismatch.hir.parameters.len() >= 2,
        "[{compiler}] expected arity mismatch reconciliation to preserve declared + extra arg: {:?}",
        items_mismatch.hir.parameters
    );
    assert!(
        items_mismatch_text.contains("items") && items_mismatch_text.contains("total"),
        "[{compiler}] expected arity-mismatched prototype to STILL propagate declared struct fields:\n{items_mismatch_text}"
    );

    // 4b. Direct scaled array-of-structs indexing (`items[idx].total/id/delta`)
    let score_at_addr = syms["item_score_at"];
    strip_analysis.ensure_function_decoded(score_at_addr);
    let score_fn_name = strip_analysis.function(score_at_addr).unwrap().name.clone();
    let mut score_lib = TypeLibrary::default();
    score_lib
        .load_c_header(&format!(
            "struct Item {{ int32_t id; uint16_t count; uint16_t flags; int64_t total; int32_t delta; }}; \
             int64_t {score_fn_name}(const struct Item *items, uint64_t idx);"
        ))
        .expect("parse Item header for item_score_at");
    let score_typed = decompile_ssa_with_options(
        &strip_analysis,
        score_at_addr,
        Some(&score_lib),
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile typed item_score_at");
    let score_text = score_typed.pseudocode.text(&score_fn_name);
    assert!(
        score_text.contains("items[")
            && score_text.contains(".total")
            && score_text.contains(".delta"),
        "[{compiler}] expected scaled array-of-struct indexing `items[...].total/delta` in:\n{score_text}"
    );

    // 5. Vtable struct recovery (`run_vtable`)
    let vtable_addr = syms["run_vtable"];
    strip_analysis.ensure_function_decoded(vtable_addr);
    let vtable_res = decompile_ssa_with_options(
        &strip_analysis,
        vtable_addr,
        None,
        None,
        None,
        None,
        opts.clone(),
    )
    .expect("decompile stripped run_vtable");
    let vtable_agg = vtable_res
        .hir
        .aggregate_layouts
        .first()
        .expect("vtable aggregate layout");
    assert!(
        vtable_agg
            .fields
            .iter()
            .any(|f| f.offset == 0 && f.callable)
            && vtable_agg
                .fields
                .iter()
                .any(|f| f.offset == 8 && f.callable),
        "expected +0 and +8 indirect-called slots flagged callable: {vtable_agg:#?}"
    );
    assert!(
        vtable_res.signature.contains("(*field_0)("),
        "expected function pointer member in vtable struct:\n{}",
        vtable_res.signature
    );

    // 6. Global struct & global scalar name propagation on stripped binary
    let global_fn_addr = syms["update_global_state"];
    let g_telemetry_addr = syms["g_telemetry"];
    let g_threshold_addr = syms["g_threshold"];
    strip_analysis.ensure_function_decoded(global_fn_addr);
    strip_analysis.rename_symbol(g_telemetry_addr, "g_telemetry".into());
    strip_analysis.rename_symbol(g_threshold_addr, "g_threshold".into());

    let mut global_lib = TypeLibrary::default();
    global_lib
        .load_c_header(
            "struct Telemetry { uint32_t seq; uint32_t flags; int32_t temp; int64_t total; };",
        )
        .expect("parse Telemetry struct");
    let telemetry_ty = global_lib.get("Telemetry").unwrap().clone();
    global_lib
        .data_object_types
        .insert(g_telemetry_addr, telemetry_ty);
    global_lib.data_object_types.insert(
        g_threshold_addr,
        TypeKind::Int {
            bits: 32,
            signed: true,
        },
    );

    let global_fn_name = strip_analysis
        .function(global_fn_addr)
        .unwrap()
        .name
        .clone();
    let global_res = decompile_ssa_with_options(
        &strip_analysis,
        global_fn_addr,
        Some(&global_lib),
        None,
        None,
        None,
        opts,
    )
    .expect("decompile update_global_state with global names & struct");
    let global_text = global_res.pseudocode.text(&global_fn_name);
    assert!(
        global_text.contains("g_threshold"),
        "expected user global scalar name `g_threshold` in:\n{global_text}"
    );
    assert!(
        global_text.contains("g_telemetry.seq")
            && global_text.contains("g_telemetry.temp")
            && global_text.contains("g_telemetry.total"),
        "expected global struct member accesses (`g_telemetry.seq/temp/total`) in:\n{global_text}"
    );
}

#[test]
fn subtyping_lattice_handles_signedness_ambiguity_and_byte_aliasing() {
    let mut constraints = TypeConstraints::default();
    let i32_t = TypeKind::Int {
        bits: 32,
        signed: true,
    };
    let u32_t = TypeKind::Int {
        bits: 32,
        signed: false,
    };
    let u8_t = TypeKind::Int {
        bits: 8,
        signed: false,
    };

    let v_int = constraints.variable(TypeFact::Concrete(i32_t.clone()));
    assert!(constraints.constrain(v_int, TypeFact::Concrete(u32_t)));
    assert_eq!(
        constraints.fact(v_int),
        &TypeFact::IntAmbiguous { bits: 32 }
    );
    assert!(constraints.evidence(v_int).is_ambiguous_sign());

    let v_ptr = constraints.variable(TypeFact::Concrete(TypeKind::Pointer(Box::new(
        i32_t.clone(),
    ))));
    assert!(constraints.constrain(v_ptr, TypeFact::Concrete(TypeKind::Pointer(Box::new(u8_t)))));
    assert_eq!(
        constraints.fact(v_ptr),
        &TypeFact::Concrete(TypeKind::Pointer(Box::new(i32_t)))
    );
    assert!(constraints.is_byte_aliased(v_ptr));
}
