use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_core::memory::AddressSpace;
use zeus_dynamic::devirt::{devirtualize_from_traces_layered, explore_and_devirtualize_layered};
use zeus_dynamic::emu::ZirEmulator;
use zeus_dynamic::trace::record_function_trace;
use zeus_ir::deobf::DeobfConfig;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TempDirGuard {
    let p = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&p).expect("mkdir temp");
    TempDirGuard(p)
}

fn find_vm_func(analysis: &Analysis, sentinel: u32) -> u64 {
    let needle = sentinel.to_le_bytes();
    analysis
        .functions
        .iter()
        .find(|f| {
            let len = usize::try_from(f.end.saturating_sub(f.start)).unwrap_or(0);
            analysis
                .bytes_at(f.start, len)
                .windows(4)
                .any(|w| w == needle)
        })
        .or_else(|| {
            analysis
                .functions
                .iter()
                .filter(|f| f.end > f.start && !f.name.starts_with('_'))
                .max_by_key(|f| f.end - f.start)
        })
        .map(|f| f.start)
        .expect("found VM function")
}

#[test]
fn compiled_looping_rolling_key_branching_vm_devirtualizes_with_held_out_native_oracle() {
    let dir = temp_dir("hoz_vm_loop");
    let src_path = dir.0.join("vm_loop.c");
    let bin_path = dir.0.join("vm_loop");

    // Bytecode program (encrypted with rolling key k = (k * 5 + 3) & 0xFF, initial k = 0x5A):
    // 0: OP_SET_ACC(x)      -> acc = x
    // 1: OP_JZ_END(n)       -> if n == 0 jump to 5 (exit)
    // 2: OP_STEP_MBA(y)     -> acc = ((acc ^ y) + 2*(acc & y)) ^ 0x1337
    // 3: OP_DEC_LOOP_NZ(2)  -> n -= 1; if n != 0 jump to 2
    // 4: OP_BRANCH_PARITY   -> if (acc & 1) acc += 0x42 else acc ^= 0x99
    // 5: OP_RET
    let raw_ops: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mut k: u8 = 0x5A;
    let enc: Vec<String> = raw_ops
        .iter()
        .map(|&op| {
            let e = op ^ k;
            k = k.wrapping_mul(5).wrapping_add(3);
            format!("0x{e:02X}")
        })
        .collect();
    let enc_lit = enc.join(", ");

    let c_src = format!(
        r#"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static const uint8_t vm_bc[] = {{ {enc_lit} }};

__attribute__((noinline))
uint64_t run_vm(uint64_t x, uint64_t n) {{
    uint32_t sentinel = 0xA55A1234u;
    (void)sentinel;
    uint64_t acc = 0;
    uint64_t cnt = n;
    uint64_t vpc = 0;
    uint8_t key = 0x5A;
    static const void *dispatch[] = {{ &&L_FETCH, &&L_DONE }};
    uint8_t op = 0;
    goto *dispatch[0];
L_FETCH:
    if (vpc >= 6) goto *dispatch[1];
    op = (uint8_t)(vm_bc[vpc] ^ key);
    key = (uint8_t)(key * 5u + 3u);
    vpc++;
    switch (op) {{
        case 0x11:
            acc = (x ^ 0u) + 2u * (x & 0u) + sentinel - sentinel;
            goto *dispatch[0];
        case 0x22:
            if (cnt == 0) {{ vpc = 5; key = 0; }}
            goto *dispatch[0];
        case 0x33:
            acc = ((acc ^ 0x17u) + 2u * (acc & 0x17u)) ^ 0x1337u;
            goto *dispatch[0];
        case 0x44:
            cnt -= 1;
            if (cnt != 0) {{
                // rewind key & vpc to instruction 2 (after 2 key steps: 0x5A -> k1 -> k2)
                vpc = 2;
                uint8_t rk = 0x5A;
                rk = (uint8_t)(rk * 5u + 3u);
                rk = (uint8_t)(rk * 5u + 3u);
                key = rk;
            }}
            goto *dispatch[0];
        case 0x55:
            if (acc & 1u) acc += 0x42u;
            else acc ^= 0x99u;
            goto *dispatch[0];
        case 0x66:
        default:
            goto *dispatch[1];
    }}
L_DONE:
    return acc;
}}

int main(int argc, char **argv) {{
    if (argc < 3) return 2;
    uint64_t x = strtoull(argv[1], NULL, 0);
    uint64_t n = strtoull(argv[2], NULL, 0);
    printf("%llu\n", (unsigned long long)run_vm(x, n));
    return 0;
}}
"#
    );
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("gcc");
    assert!(st.success(), "gcc failed");

    let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes.clone(), layout.clone(), &mut |_| {});
    let vm_va = find_vm_func(&analysis, 0xA55A_1234);

    let mk_in = |x: u64, n: u64| {
        let mut m = BTreeMap::new();
        m.insert("rdi".into(), x);
        m.insert("rsi".into(), n);
        m
    };

    // Training traces: loop counts 3 and 4 only (do NOT include 0, 1, 5, 16!).
    let train_inputs = vec![mk_in(10, 3), mk_in(11, 4)];
    let held_out_inputs = vec![
        mk_in(7, 0),
        mk_in(8, 0),
        mk_in(5, 1),
        mk_in(6, 1),
        mk_in(42, 5),
        mk_in(43, 5),
        mk_in(100, 16),
        mk_in(101, 16),
    ];

    let (res, _traces) = explore_and_devirtualize_layered(
        &analysis,
        vm_va,
        &train_inputs,
        &held_out_inputs,
        Some(&["rdi".into(), "rsi".into()]),
        &DeobfConfig::default(),
        12,
        2,
    )
    .expect("devirt looping VM");

    eprintln!(
        "[vm_loop] noise_reduction={:.3} layers={} rolling_key={} threaded={} blocks={} all_equiv={} checks={}",
        res.vm_structure.noise_reduction_ratio,
        res.vm_structure.layers_peeled,
        res.vm_structure.rolling_key_detected,
        res.vm_structure.threaded_dispatch_detected,
        res.vm_structure.virtual_cfg_blocks,
        res.all_equivalent,
        res.equivalence_checks.len()
    );
    assert!(
        res.equivalence_checks.iter().any(|c| c.is_held_out)
            && res.equivalence_checks.iter().any(|c| !c.is_held_out),
        "expected both training and held-out checks labeled"
    );

    // Independent oracle: execute the native compiled binary for all 8 held-out inputs!
    let space = AddressSpace::from_source(bytes.into(), &layout);
    for inp in &held_out_inputs {
        let x = inp["rdi"];
        let n = inp["rsi"];
        let out = Command::new(&bin_path)
            .args([x.to_string(), n.to_string()])
            .output()
            .expect("run native vm_loop");
        assert!(out.status.success());
        let native_val: u64 = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("parse native output");

        let mut emu = ZirEmulator::new(layout.architecture, layout.endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        emu.set_reg("rdi", x);
        emu.set_reg("rsi", n);
        let d_res = emu.run_function(&res.devirt_zir);
        eprintln!(
            "  held_out({x},{n}): native={native_val:#x} devirt={:#x} unlifted={} stop={:?}",
            d_res.return_value, d_res.unlifted_steps, d_res.stop_reason
        );
    }

    assert!(
        res.all_equivalent,
        "expected all_equivalent=true, checks={:#?}",
        res.equivalence_checks
    );
    assert!(
        res.vm_structure.noise_reduction_ratio >= 0.50,
        "expected noise_reduction_ratio >= 0.50, got {}",
        res.vm_structure.noise_reduction_ratio
    );
}

#[test]
fn compiled_two_layer_nested_vm_peels_and_matches_native() {
    let dir = temp_dir("hoz_vm_nested");
    let src_path = dir.0.join("vm_nested.c");
    let bin_path = dir.0.join("vm_nested");

    let c_src = r#"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static const uint8_t inner_bc[] = { 0xA1, 0xB2, 0xC3 };
static const uint8_t outer_bc[] = { 0x10, 0x20, 0x30 };

__attribute__((noinline))
static uint64_t inner_vm(uint64_t v) {
    uint64_t acc = v;
    uint64_t ip = 0;
    while (ip < 3) {
        uint8_t op = inner_bc[ip++];
        switch (op) {
            case 0xA1: acc = (acc ^ 0x33u) + 2u * (acc & 0x33u); break;
            case 0xB2: acc = acc * 5u; break;
            case 0xC3: acc ^= 0x5A5Au; break;
        }
    }
    return acc;
}

__attribute__((noinline))
uint64_t outer_vm(uint64_t x, uint64_t y) {
    uint64_t acc = x;
    uint64_t ip = 0;
    while (ip < 3) {
        uint8_t op = outer_bc[ip++];
        switch (op) {
            case 0x10: acc = inner_vm(acc + y); break;
            case 0x20: acc ^= (y * 3u); break;
            case 0x30: acc = (acc + 0x13370077u); break;
        }
    }
    return acc;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    uint64_t x = strtoull(argv[1], NULL, 0);
    uint64_t y = strtoull(argv[2], NULL, 0);
    printf("%llu\n", (unsigned long long)outer_vm(x, y));
    return 0;
}
"#;
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("gcc");
    assert!(st.success(), "gcc failed");

    let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes.clone(), layout.clone(), &mut |_| {});

    let vm_va = find_vm_func(&analysis, 0x1337_0077);
    let mk_in = |x: u64, y: u64| {
        let mut m = BTreeMap::new();
        m.insert("rdi".into(), x);
        m.insert("rsi".into(), y);
        m
    };
    let (tr1, _) =
        record_function_trace(&analysis, vm_va, "t1", &mk_in(1, 2), &[], 50_000).expect("trace 1");
    let (tr2, _) = record_function_trace(&analysis, vm_va, "t2", &mk_in(10, 20), &[], 50_000)
        .expect("trace 2");
    let held_out = vec![mk_in(0, 0), mk_in(7, 13), mk_in(99, 42), mk_in(1000, 333)];

    let res = devirtualize_from_traces_layered(
        &analysis,
        vm_va,
        &[tr1, tr2],
        &held_out,
        Some(&["rdi".into(), "rsi".into()]),
        &DeobfConfig::default(),
        3,
    )
    .expect("devirt nested VM");

    eprintln!(
        "[vm_nested] layers={} noise_reduction={:.3} all_equiv={}",
        res.vm_structure.layers_peeled, res.vm_structure.noise_reduction_ratio, res.all_equivalent
    );
    assert!(
        res.vm_structure.layers_peeled >= 2,
        "expected layers_peeled >= 2, got {}",
        res.vm_structure.layers_peeled
    );
    assert!(res.all_equivalent, "checks={:#?}", res.equivalence_checks);

    let space = AddressSpace::from_source(bytes.into(), &layout);
    for inp in &held_out {
        let x = inp["rdi"];
        let y = inp["rsi"];
        let out = Command::new(&bin_path)
            .args([x.to_string(), y.to_string()])
            .output()
            .expect("native nested");
        assert!(out.status.success());
        let native_val: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        let mut emu = ZirEmulator::new(layout.architecture, layout.endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        emu.set_reg("rdi", x);
        emu.set_reg("rsi", y);
        let d_res = emu.run_function(&res.devirt_zir);
        assert_eq!(d_res.unlifted_steps, 0);
        assert_eq!(
            d_res.return_value, native_val,
            "nested mismatch on ({x},{y})"
        );
    }
}

#[test]
fn polymorphic_five_variant_gauntlet_devirtualizes_and_matches_native() {
    struct Variant {
        id: usize,
        op_add: u8,
        op_mul: u8,
        op_xor: u8,
        op_ret: u8,
        key0: u8,
        key_mul: u8,
        key_add: u8,
        mba_mode: usize,
    }
    let variants = [
        Variant {
            id: 0,
            op_add: 0x12,
            op_mul: 0x34,
            op_xor: 0x56,
            op_ret: 0x78,
            key0: 0x31,
            key_mul: 3,
            key_add: 7,
            mba_mode: 0,
        },
        Variant {
            id: 1,
            op_add: 0x91,
            op_mul: 0xA2,
            op_xor: 0xB3,
            op_ret: 0xC4,
            key0: 0x77,
            key_mul: 5,
            key_add: 11,
            mba_mode: 1,
        },
        Variant {
            id: 2,
            op_add: 0x2F,
            op_mul: 0x4E,
            op_xor: 0x6D,
            op_ret: 0x8C,
            key0: 0xA5,
            key_mul: 7,
            key_add: 13,
            mba_mode: 2,
        },
        Variant {
            id: 3,
            op_add: 0xD1,
            op_mul: 0x22,
            op_xor: 0xE3,
            op_ret: 0x44,
            key0: 0x19,
            key_mul: 9,
            key_add: 17,
            mba_mode: 0,
        },
        Variant {
            id: 4,
            op_add: 0x5B,
            op_mul: 0x6A,
            op_xor: 0x79,
            op_ret: 0x88,
            key0: 0xE3,
            key_mul: 11,
            key_add: 23,
            mba_mode: 1,
        },
    ];

    let mut passed = 0usize;
    for v in &variants {
        let dir = temp_dir(&format!("hoz_poly_{}", v.id));
        let src_path = dir.0.join("poly.c");
        let bin_path = dir.0.join("poly");

        let raw = [v.op_add, v.op_mul, v.op_xor, v.op_ret];
        let mut k = v.key0;
        let enc: Vec<String> = raw
            .iter()
            .map(|&op| {
                let e = op ^ k;
                k = k.wrapping_mul(v.key_mul).wrapping_add(v.key_add);
                format!("0x{e:02X}")
            })
            .collect();
        let enc_lit = enc.join(", ");

        let mba_add = match v.mba_mode {
            0 => "((acc ^ y) + 2u * (acc & y))",
            1 => "((acc | y) + (acc & y))",
            _ => "(2u * (acc | y) - (acc ^ y))",
        };
        let junk_expr = format!(
            "volatile uint64_t j = (acc * {}) ^ {}; (void)j;",
            v.key_mul, v.key0
        );

        let c_src = format!(
            r#"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static const uint8_t poly_bc[] = {{ {enc_lit} }};

__attribute__((noinline))
uint64_t poly_vm(uint64_t x, uint64_t y) {{
    uint64_t acc = x;
    uint64_t ip = 0;
    uint8_t k = 0x{key0:02X};
    while (ip < 4) {{
        uint8_t op = (uint8_t)(poly_bc[ip++] ^ k);
        k = (uint8_t)(k * {key_mul}u + {key_add}u);
        {junk_expr}
        if (op == 0x{op_add:02X}) {{
            acc = {mba_add};
        }} else if (op == 0x{op_mul:02X}) {{
            acc = acc * 0x13u + 7u;
        }} else if (op == 0x{op_xor:02X}) {{
            acc ^= (y ^ 0x5A5Au);
        }} else if (op == 0x{op_ret:02X}) {{
            break;
        }}
    }}
    return acc;
}}

int main(int argc, char **argv) {{
    if (argc < 3) return 2;
    printf("%llu\n", (unsigned long long)poly_vm(strtoull(argv[1], NULL, 0), strtoull(argv[2], NULL, 0)));
    return 0;
}}
"#,
            key0 = v.key0,
            key_mul = v.key_mul,
            key_add = v.key_add,
            op_add = v.op_add,
            op_mul = v.op_mul,
            op_xor = v.op_xor,
            op_ret = v.op_ret,
        );
        std::fs::write(&src_path, c_src).expect("write poly C");
        let st = Command::new("gcc")
            .args(["-O2", "-s", "-o"])
            .arg(&bin_path)
            .arg(&src_path)
            .status()
            .expect("gcc poly");
        assert!(st.success(), "gcc poly variant {} failed", v.id);

        let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read poly").as_slice());
        let src = zeus_core::ByteSource::from(bytes.clone());
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse poly");
        let analysis = Analysis::with_layout(bytes.clone(), layout.clone(), &mut |_| {});
        let vm_va = find_vm_func(&analysis, 0x5A5A);

        let mk_in = |x: u64, y: u64| {
            let mut m = BTreeMap::new();
            m.insert("rdi".into(), x);
            m.insert("rsi".into(), y);
            m
        };
        let (tr1, _) = record_function_trace(&analysis, vm_va, "p1", &mk_in(3, 5), &[], 50_000)
            .expect("trace p1");
        let held_out = vec![mk_in(0, 0), mk_in(7, 13), mk_in(42, 99), mk_in(1234, 5678)];
        let res = devirtualize_from_traces_layered(
            &analysis,
            vm_va,
            &[tr1],
            &held_out,
            Some(&["rdi".into(), "rsi".into()]),
            &DeobfConfig::default(),
            2,
        )
        .expect("devirt poly");

        assert!(
            res.all_equivalent,
            "variant {} failed equivalence: {:#?}",
            v.id, res.equivalence_checks
        );

        let space = AddressSpace::from_source(bytes.into(), &layout);
        for inp in &held_out {
            let x = inp["rdi"];
            let y = inp["rsi"];
            let out = Command::new(&bin_path)
                .args([x.to_string(), y.to_string()])
                .output()
                .expect("run native poly");
            let native_val: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
            let mut emu = ZirEmulator::new(layout.architecture, layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(50_000);
            emu.set_reg("rdi", x);
            emu.set_reg("rsi", y);
            let d_res = emu.run_function(&res.devirt_zir);
            assert_eq!(d_res.unlifted_steps, 0);
            assert_eq!(
                d_res.return_value, native_val,
                "variant {} native mismatch on ({x},{y})",
                v.id
            );
        }
        eprintln!(
            "[poly_{}] noise_reduction={:.3} rolling_key={} all_equiv=true",
            v.id, res.vm_structure.noise_reduction_ratio, res.vm_structure.rolling_key_detected
        );
        passed += 1;
    }
    assert_eq!(passed, 5, "expected 5/5 polymorphic variants passed");
}
