#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_dynamic::{EmuStopReason, ZirEmulator};
use zeus_ir::middle::{MemoryEffect, MemoryPartition};
use zeus_ir::{MemorySsa, Op, lift_blocks, optimize, to_ssa, to_ssa_with_mode};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x2_{prefix}_{}_{}",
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

fn find_symbol_addr(analysis: &Analysis, name: &str) -> u64 {
    analysis
        .functions
        .iter()
        .find(|f| f.name == name || f.name.trim_start_matches('_') == name)
        .map(|f| f.start)
        .unwrap_or_else(|| panic!("symbol {name} not found in binary"))
}

fn count_phis(zir: &zeus_ir::ZirFunction) -> usize {
    zir.blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter(|i| i.op == Op::Phi)
        .count()
}

fn find_libz() -> PathBuf {
    for cand in [
        "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/lib/x86_64-linux-gnu/libz.so.1",
        "/usr/lib/x86_64-linux-gnu/libz.so",
    ] {
        let p = Path::new(cand);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    #[cfg(target_os = "macos")]
    for cand in ["/usr/bin/gzip", "/bin/ls"] {
        let p = Path::new(cand);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    panic!("could not locate libz.so (or macOS system binary fallback)");
}

#[cfg(unix)]
#[test]
fn real_ubuntu_tar_and_libz_pruned_ssa_sccp_and_memssa() {
    let libz_path = find_libz();
    let targets: [(PathBuf, usize); 2] = [
        (PathBuf::from("/usr/bin/tar"), 200),
        (libz_path, usize::MAX),
    ];

    for (path, limit) in targets {
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let analysis = Analysis::analyze(Arc::from(raw), None, None)
            .unwrap_or_else(|e| panic!("analyze {}: {e}", path.display()));

        let mut min_phis = 0usize;
        let mut pruned_phis = 0usize;
        let mut sccp_branches = 0usize;
        let mut sccp_blocks = 0usize;
        let mut forwarded_loads = 0usize;
        let mut dead_stores = 0usize;
        let mut analyzed_funcs = 0usize;

        for func in analysis
            .functions
            .iter()
            .filter(|f| f.end.saturating_sub(f.start) >= 0x20)
            .take(limit)
        {
            let Ok(body) = analysis.function_body(func, 24_000) else {
                continue;
            };
            let blocks = body.graph.native_blocks(&body.instructions);
            let lifted = lift_blocks(&func.name, analysis.layout.architecture, &blocks);

            let mut f_min = lifted.clone();
            to_ssa_with_mode(&mut f_min, false);
            min_phis += count_phis(&f_min);

            let mut f_pruned = lifted;
            to_ssa_with_mode(&mut f_pruned, true);
            pruned_phis += count_phis(&f_pruned);

            let stats = optimize(&mut f_pruned);
            sccp_branches += stats.sccp_folded_branches;
            sccp_blocks += stats.sccp_pruned_blocks;
            forwarded_loads += stats.forwarded_loads;
            dead_stores += stats.dead_stores_removed;
            analyzed_funcs += 1;
        }

        let reduction_pct = if min_phis > 0 {
            ((min_phis - pruned_phis) as f64 * 100.0) / min_phis as f64
        } else {
            0.0
        };
        eprintln!(
            "[X2] {}: funcs={analyzed_funcs}, min_phis={min_phis} -> pruned_phis={pruned_phis} \
             (-{reduction_pct:.1}%), sccp_branches={sccp_branches}, sccp_blocks={sccp_blocks}, \
             forwarded_loads={forwarded_loads}, dead_stores={dead_stores}",
            path.display()
        );

        assert!(
            pruned_phis < min_phis,
            "{}: expected pruned SSA ({pruned_phis}) < minimal SSA ({min_phis})",
            path.display()
        );
        assert!(
            forwarded_loads > 0,
            "{}: expected Partitioned Memory SSA to forward stack loads",
            path.display()
        );
    }
}

const ALGOS_C: &str = r#"
#include <stdint.h>
#include <stdio.h>

static inline uint32_t rotr32(uint32_t v, unsigned n) {
    return (v >> n) | (v << (32u - n));
}

__attribute__((noinline))
uint32_t sha256_block_sum(uint32_t seed) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = seed * (uint32_t)(i + 1) ^ 0x9e3779b9u;
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = 0x6a09e667u, b = 0xbb67ae85u, c = 0x3c6ef372u, d = 0xa54ff53au;
    uint32_t e = 0x510e527fu, f = 0x9b05688cu, g = 0x1f83d9abu, h = 0x5be0cd19u;
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    return (0x6a09e667u + a) ^ (0xbb67ae85u + b) ^ (0x3c6ef372u + c) ^ (0xa54ff53au + d) ^
           (0x510e527fu + e) ^ (0x9b05688cu + f) ^ (0x1f83d9abu + g) ^ (0x5be0cd19u + h);
}

__attribute__((noinline))
uint32_t crc32_ieee(uint32_t seed, uint32_t len) {
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0; i < len; ++i) {
        uint8_t byte = (uint8_t)((seed + i * 29u) ^ (i >> 1));
        crc ^= byte;
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

__attribute__((noinline))
int32_t binary_search_sum(int32_t target) {
    int32_t arr[16] = { 3, 8, 14, 21, 29, 34, 42, 55, 61, 77, 84, 93, 105, 118, 127, 140 };
    int lo = 0, hi = 15, steps = 0;
    while (lo <= hi) {
        steps++;
        int mid = lo + (hi - lo) / 2;
        if (arr[mid] == target) {
            return mid * 100 + steps;
        }
        if (arr[mid] < target) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -steps;
}

struct Node {
    int32_t key;
    int32_t val;
    int8_t left;
    int8_t right;
};

__attribute__((noinline))
int32_t bst_walk_sum(int32_t key) {
    struct Node nodes[7] = {
        { 50, 500, 1, 2 },
        { 25, 250, 3, 4 },
        { 75, 750, 5, 6 },
        { 10, 100, -1, -1 },
        { 35, 350, -1, -1 },
        { 60, 600, -1, -1 },
        { 90, 900, -1, -1 }
    };
    int8_t cur = 0;
    int32_t path_sum = 0;
    while (cur >= 0) {
        path_sum += nodes[cur].val;
        if (key == nodes[cur].key) {
            return path_sum + nodes[cur].key;
        }
        cur = (key < nodes[cur].key) ? nodes[cur].left : nodes[cur].right;
    }
    return path_sum;
}

__attribute__((noinline))
uint32_t csv_kv_parse_sum(uint32_t variant) {
    char buf[24];
    for (int i = 0; i < 24; ++i) buf[i] = 0;
    buf[0] = 'a'; buf[1] = '='; buf[2] = '1'; buf[3] = '7'; buf[4] = ',';
    buf[5] = 'b'; buf[6] = '='; buf[7] = '2'; buf[8] = '3'; buf[9] = ',';
    buf[10] = 'c'; buf[11] = '='; buf[12] = (variant & 1u) ? '9' : '4';
    uint32_t sum = 0, cur = 0;
    int in_val = 0;
    for (int i = 0; i < 13; ++i) {
        char ch = buf[i];
        if (ch == '=') {
            in_val = 1;
            cur = 0;
        } else if (ch == ',') {
            if (in_val) sum += cur;
            in_val = 0;
            cur = 0;
        } else if (in_val && ch >= '0' && ch <= '9') {
            cur = cur * 10u + (uint32_t)(ch - '0');
        }
    }
    if (in_val) sum += cur;
    return sum + (variant * 10u);
}

int main(void) {
    uint32_t s = sha256_block_sum(0x13572468u);
    uint32_t c = crc32_ieee(0x42u, 48u);
    int32_t b1 = binary_search_sum(93);
    int32_t b2 = binary_search_sum(60);
    int32_t t = bst_walk_sum(60);
    uint32_t p = csv_kv_parse_sum(1u);
    printf("%u %u %d %d %d %u\n", s, c, b1, b2, t, p);
    return 0;
}
"#;

fn set_arch_c_args(emu: &mut ZirEmulator, arch: Architecture, args: &[u64]) {
    match arch {
        Architecture::Arm64 => {
            emu.set_reg("sp", 0x7fff_0000);
            for (reg, &val) in ["x0", "x1", "x2", "x3"].iter().zip(args) {
                emu.set_reg(reg, val);
            }
        }
        _ => {
            emu.set_reg("rsp", 0x7fff_0000);
            for (reg, &val) in ["rdi", "rsi", "rdx", "rcx"].iter().zip(args) {
                emu.set_reg(reg, val);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn real_compiled_c_algorithms_gcc_and_clang_ssa_pipeline_matches_native() {
    let dir = TempDir::new("algos");
    let src_path = dir.path().join("algos.c");
    std::fs::write(&src_path, ALGOS_C).expect("write algos.c");

    #[cfg(target_os = "macos")]
    let compilers: &[&str] = &["clang"];
    #[cfg(not(target_os = "macos"))]
    let compilers: &[&str] = &["gcc", "clang"];

    for &compiler in compilers {
        let bin_path = dir.path().join(format!("algos_{compiler}"));
        let mut cmd = Command::new(compiler);
        cmd.args(["-O2", "-fno-stack-protector"]);
        #[cfg(target_os = "macos")]
        cmd.args(["-fno-vectorize", "-fno-slp-vectorize"]);
        #[cfg(not(target_os = "macos"))]
        cmd.arg("-no-pie");
        let compile = cmd
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap_or_else(|e| panic!("run {compiler}: {e}"));
        assert!(
            compile.status.success(),
            "{compiler} failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let native = Command::new(&bin_path).output().expect("run native binary");
        assert!(native.status.success());
        let stdout = String::from_utf8_lossy(&native.stdout);
        let parts: Vec<&str> = stdout.split_whitespace().collect();
        assert_eq!(parts.len(), 6, "{compiler}: unexpected output {stdout}");

        let exp_sha: u64 = parts[0].parse::<u32>().unwrap().into();
        let exp_crc: u64 = parts[1].parse::<u32>().unwrap().into();
        let exp_bs1: u64 = (parts[2].parse::<i32>().unwrap() as u32).into();
        let exp_bs2: u64 = (parts[3].parse::<i32>().unwrap() as u32).into();
        let exp_bst: u64 = (parts[4].parse::<i32>().unwrap() as u32).into();
        let exp_csv: u64 = parts[5].parse::<u32>().unwrap().into();

        let raw = std::fs::read(&bin_path).expect("read compiled ELF");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze ELF");
        let mut total_min_phis = 0usize;
        let mut total_pruned_phis = 0usize;

        let run_opt_ssa =
            |fn_name: &str, args: &[u64], min_p: &mut usize, pru_p: &mut usize| -> u64 {
                let addr = find_symbol_addr(&analysis, fn_name);
                let func = analysis.function(addr).unwrap();
                let body = analysis.function_body(func, 24_000).unwrap();
                let blocks = body.graph.native_blocks(&body.instructions);
                let lifted = lift_blocks(&func.name, analysis.layout.architecture, &blocks);

                let mut f_min = lifted.clone();
                to_ssa_with_mode(&mut f_min, false);
                *min_p += count_phis(&f_min);

                let mut opt_zir = lifted;
                to_ssa(&mut opt_zir);
                *pru_p += count_phis(&opt_zir);
                let _stats = optimize(&mut opt_zir);

                let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
                let mut emu =
                    ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
                        .with_code_endian(analysis.layout.code_endian())
                        .with_address_space(space)
                        .with_max_steps(200_000);
                set_arch_c_args(&mut emu, analysis.layout.architecture, args);
                let res = emu.run_function(&opt_zir);
                let opaques: Vec<_> = opt_zir
                    .blocks
                    .iter()
                    .flat_map(|b| &b.insns)
                    .filter(|i| matches!(i.op, Op::Opaque | Op::Unimplemented))
                    .map(|i| format!("0x{:x}:{:?}", i.address, i.note))
                    .collect();
                assert_eq!(
                    res.unlifted_steps, 0,
                    "{compiler} {fn_name}: unlifted != 0; opaques={opaques:?}, stop={:?}",
                    res.stop_reason
                );
                match res.stop_reason {
                    EmuStopReason::Returned(v) => v & 0xffff_ffff,
                    other => panic!("{compiler} {fn_name}: unexpected stop {other:?}"),
                }
            };

        assert_eq!(
            run_opt_ssa(
                "sha256_block_sum",
                &[0x1357_2468],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_sha,
            "{compiler} sha256 mismatch"
        );
        assert_eq!(
            run_opt_ssa(
                "crc32_ieee",
                &[0x42, 48],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_crc,
            "{compiler} crc32 mismatch"
        );
        assert_eq!(
            run_opt_ssa(
                "binary_search_sum",
                &[93],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_bs1,
            "{compiler} binary_search hit mismatch"
        );
        assert_eq!(
            run_opt_ssa(
                "binary_search_sum",
                &[60],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_bs2,
            "{compiler} binary_search miss mismatch"
        );
        assert_eq!(
            run_opt_ssa(
                "bst_walk_sum",
                &[60],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_bst,
            "{compiler} bst_walk_sum mismatch"
        );
        assert_eq!(
            run_opt_ssa(
                "csv_kv_parse_sum",
                &[1],
                &mut total_min_phis,
                &mut total_pruned_phis
            ),
            exp_csv,
            "{compiler} csv_kv_parse_sum mismatch"
        );

        assert!(
            total_pruned_phis < total_min_phis,
            "{compiler}: pruned phis ({total_pruned_phis}) not < minimal ({total_min_phis})"
        );
        eprintln!(
            "[X2] {compiler} -O2 5 algorithms verified identical to native: min_phis={total_min_phis} -> pruned_phis={total_pruned_phis}"
        );
    }
}

const CROSS_CALL_C: &str = r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile uint64_t g_sink = 0;

__attribute__((noinline))
uint64_t helper_touch_heap(uint64_t x) {
    uint64_t *p = (uint64_t *)malloc(16);
    if (!p) return x + 1ULL;
    p[0] = x ^ 0x55aaULL;
    g_sink = p[0];
    uint64_t r = p[0];
    free(p);
    return r;
}

__attribute__((noinline))
uint64_t cross_call_non_escaped(uint64_t a, uint64_t b) {
    volatile uint64_t kept = a * 7ULL + b;
    uint64_t res = helper_touch_heap(b + 3ULL);
    return kept + res;
}

__attribute__((noinline))
void helper_mutate_buf(uint64_t *p, size_t n) {
    if (n > 0) {
        p[0] = 999ULL;
    }
    if (n > 1) {
        p[1] = 888ULL;
    }
}

__attribute__((noinline))
uint64_t cross_call_escaped(uint64_t a) {
    uint64_t arr[4];
    arr[0] = a + 11ULL;
    arr[1] = a + 22ULL;
    helper_mutate_buf(arr, 4);
    return arr[0];
}

int main(void) {
    return (int)(cross_call_non_escaped(5, 9) + cross_call_escaped(3));
}
"#;

#[cfg(unix)]
#[test]
fn real_compiled_c_cross_call_non_escaped_vs_escaped_stack_locals() {
    let dir = TempDir::new("cross_call");
    let src_path = dir.path().join("cross_call.c");
    let bin_path = dir.path().join("cross_call");
    std::fs::write(&src_path, CROSS_CALL_C).expect("write cross_call.c");

    // Compile at -O0 so the stack local in `cross_call_non_escaped` is actually spilled before `call`
    // and reloaded after `call`, proving Partitioned Memory SSA forwards across the call!
    let mut cmd = Command::new("gcc");
    cmd.args(["-O0", "-fno-stack-protector"]);
    #[cfg(not(target_os = "macos"))]
    cmd.arg("-no-pie");
    let compile = cmd
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("run gcc -O0");
    assert!(
        compile.status.success(),
        "gcc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let raw = std::fs::read(&bin_path).expect("read cross_call ELF");
    let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze cross_call ELF");

    // 1. Non-escaped local survives across `call helper_touch_heap`
    let non_esc_addr = find_symbol_addr(&analysis, "cross_call_non_escaped");
    let non_esc_fn = analysis.function(non_esc_addr).unwrap();
    let non_esc_body = analysis.function_body(non_esc_fn, 24_000).unwrap();
    let non_esc_blocks = non_esc_body.graph.native_blocks(&non_esc_body.instructions);
    let non_esc_lifted = lift_blocks(
        &non_esc_fn.name,
        analysis.layout.architecture,
        &non_esc_blocks,
    );

    let mem_non = MemorySsa::build(&non_esc_lifted);
    assert!(!mem_non.frame_fully_escaped);
    assert_eq!(mem_non.escaped_frame_min, None);

    let defs_non = mem_non.definitions();
    let mut proved_across_call = false;
    for mblock in &mem_non.blocks {
        let mut saw_call = false;
        for access in &mblock.accesses {
            if matches!(access.effect, MemoryEffect::Call { .. }) {
                saw_call = true;
            }
            if saw_call
                && matches!(access.effect, MemoryEffect::Load { .. })
                && matches!(access.partition, MemoryPartition::FrameSlot { offset, .. } if offset < 0)
                && let Some(store) = defs_non.reaching_store(access)
                && store.address < access.address
            {
                proved_across_call = true;
            }
        }
    }
    assert!(
        proved_across_call,
        "expected MemoryDefinitions::reaching_store to prove a negative FrameSlot across a Call in -O0 cross_call_non_escaped"
    );

    let mut non_esc_ssa = non_esc_lifted;
    to_ssa(&mut non_esc_ssa);
    let stats = optimize(&mut non_esc_ssa);
    assert!(
        stats.forwarded_loads > 0,
        "expected optimize() to forward non-escaping stack loads across call: {stats:?}"
    );
    assert!(
        stats.dead_stores_removed > 0,
        "expected dead non-escaping stack stores to be removed: {stats:?}"
    );

    // 2. Escaped local (`memcpy(arr, src, sizeof(src))`) is NOT unsoundly folded across call!
    let esc_addr = find_symbol_addr(&analysis, "cross_call_escaped");
    let esc_fn = analysis.function(esc_addr).unwrap();
    let esc_body = analysis.function_body(esc_fn, 24_000).unwrap();
    let esc_blocks = esc_body.graph.native_blocks(&esc_body.instructions);
    let esc_lifted = lift_blocks(&esc_fn.name, analysis.layout.architecture, &esc_blocks);
    let mem_esc = MemorySsa::build(&esc_lifted);
    assert!(
        mem_esc.escaped_frame_min.is_some() || mem_esc.frame_fully_escaped,
        "expected cross_call_escaped stack buffer to be marked escaped"
    );
    let defs_esc = mem_esc.definitions();
    let mut post_call_escaped_folded = false;
    let mut saw_call = false;
    for mblock in &mem_esc.blocks {
        for access in &mblock.accesses {
            if matches!(access.effect, MemoryEffect::Call { .. }) {
                saw_call = true;
            }
            if saw_call
                && matches!(access.effect, MemoryEffect::Load { .. })
                && let MemoryPartition::FrameSlot { offset, size } = access.partition
                && offset < 0
                && mem_esc.is_frame_slot_escaped(offset, size)
                && defs_esc.reaching_store(access).is_some()
            {
                post_call_escaped_folded = true;
            }
        }
    }
    assert!(
        !post_call_escaped_folded,
        "escaped FrameSlot must NEVER prove reaching_store across a Call!"
    );
}
