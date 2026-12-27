#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_dynamic::devirt::devirtualize_from_traces_verified;
use zeus_dynamic::emu::{EmuStopReason, ZirEmulator};
use zeus_dynamic::handler_synth::{SynthConfig, synthesize_function_from_emulator};
use zeus_dynamic::paged_mem::PagedMemory;
use zeus_dynamic::trace::record_function_trace;
use zeus_ir::deobf::{DeobfConfig, deobfuscate_function};
use zeus_ir::mba::{MbaConfig, MbaExpr, eval_mba, simplify_mba_expr};
use zeus_ir::smt::{BvExpr, BvPred, ProofEngine, ProofResult, SolverConfig, prove_predicate};
use zeus_ir::{lift_blocks, optimize, to_ssa};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x5_{prefix}_{}_{}",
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

fn arch_c_abi(arch: Architecture) -> (&'static str, [&'static str; 4]) {
    match arch {
        Architecture::Arm64 => ("sp", ["x0", "x1", "x2", "x3"]),
        _ => ("rsp", ["rdi", "rsi", "rdx", "rcx"]),
    }
}

fn set_arch_c_args(emu: &mut ZirEmulator, arch: Architecture, args: &[u64]) {
    let (sp_reg, regs) = arch_c_abi(arch);
    emu.set_reg(sp_reg, 0x7fff_0000);
    for (reg, &val) in regs.iter().zip(args) {
        emu.set_reg(reg, val);
    }
}

fn compile_c_elf(dir: &TempDir, name: &str, c_src: &str, opt: &str) -> PathBuf {
    let src_path = dir.path().join(format!("{name}.c"));
    let bin_path = dir.path().join(name);
    std::fs::write(&src_path, c_src).expect("write C source");
    let mut cmd = Command::new("gcc");
    cmd.args([opt, "-fno-inline", "-fno-stack-protector"]);
    #[cfg(target_os = "macos")]
    cmd.args(["-fno-vectorize", "-fno-slp-vectorize"]);
    #[cfg(not(target_os = "macos"))]
    cmd.arg("-no-pie");
    let out = cmd
        .args(["-o", bin_path.to_str().unwrap(), src_path.to_str().unwrap()])
        .output()
        .expect("invoke gcc");
    assert!(
        out.status.success(),
        "gcc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn run_native(bin: &Path, args: &[String]) -> String {
    let out = Command::new(bin).args(args).output().expect("run native");
    assert!(
        out.status.success(),
        "native execution failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn find_symbol_addr(analysis: &Analysis, name: &str) -> u64 {
    analysis
        .functions
        .iter()
        .find(|f| f.name == name || f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("symbol `{name}` not found"))
        .start
}

fn parse_kv_hex(stdout: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let trimmed = v.trim().trim_start_matches("0x");
            if let Ok(parsed) = u64::from_str_radix(trimmed, 16) {
                map.insert(k.trim().to_string(), parsed);
            }
        }
    }
    map
}

#[test]
fn real_crypto_emulation_paged_memory_throughput_and_cow_snapshots() {
    let dir = TempDir::new("crypto");
    let c_src = r#"
#include <stdint.h>
#include <stdio.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

__attribute__((noinline))
uint32_t crc32_ieee(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

__attribute__((noinline))
uint32_t sha256_block_sum(const uint8_t *block) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        int j = i * 4;
        w[i] = ((uint32_t)block[j] << 24) | ((uint32_t)block[j + 1] << 16) |
               ((uint32_t)block[j + 2] << 8) | (uint32_t)block[j + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        hh = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    return (h[0] + a) ^ (h[1] + b) ^ (h[2] + c) ^ (h[3] + d) ^
           (h[4] + e) ^ (h[5] + f) ^ (h[6] + g) ^ (h[7] + hh);
}

__attribute__((noinline))
uint32_t rc4_xor_sum(const uint8_t *key, uint32_t klen, const uint8_t *data, uint32_t dlen) {
    uint8_t s[256];
    for (uint32_t i = 0; i < 256; ++i) s[i] = (uint8_t)i;
    uint32_t j = 0;
    for (uint32_t i = 0; i < 256; ++i) {
        j = (j + s[i] + key[i % klen]) & 0xffu;
        uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    }
    uint32_t a = 0, b = 0, acc = 0x811c9dc5u;
    for (uint32_t n = 0; n < dlen; ++n) {
        a = (a + 1u) & 0xffu;
        b = (b + s[a]) & 0xffu;
        uint8_t tmp = s[a]; s[a] = s[b]; s[b] = tmp;
        uint8_t ks = s[(s[a] + s[b]) & 0xffu];
        acc = (acc * 16777619u) ^ (uint32_t)(data[n] ^ ks);
    }
    return acc;
}

__attribute__((noinline))
uint32_t rle_decompress_sum(const uint8_t *src, uint32_t slen, uint8_t *dst) {
    uint32_t out = 0;
    for (uint32_t i = 0; i + 1 < slen; i += 2) {
        uint8_t cnt = src[i];
        uint8_t val = src[i + 1];
        for (uint8_t k = 0; k < cnt; ++k) {
            dst[out++] = val;
        }
    }
    uint32_t sum = 0;
    for (uint32_t i = 0; i < out; ++i) {
        sum = (sum * 31u) + dst[i];
    }
    return (out << 24) ^ (sum & 0x00ffffffu);
}

int main(void) {
    const uint8_t msg[9] = "123456789";
    uint8_t block[64];
    for (int i = 0; i < 64; ++i) block[i] = (uint8_t)((i * 17 + 5) & 0xff);
    const uint8_t key[5] = { 0x48, 0x6f, 0x5a, 0x21, 0x35 };
    const uint8_t data[16] = "HandOfZeus!2026!";
    const uint8_t rle_in[10] = { 4, 'A', 3, 'Z', 5, '7', 2, '!', 6, '#' };
    uint8_t rle_out[64];
    printf("crc32=0x%x\n", crc32_ieee(msg, 9));
    printf("sha256=0x%x\n", sha256_block_sum(block));
    printf("rc4=0x%x\n", rc4_xor_sum(key, 5, data, 16));
    printf("rle=0x%x\n", rle_decompress_sum(rle_in, 10, rle_out));
    return 0;
}
"#;
    let bin = compile_c_elf(&dir, "crypto_ref", c_src, "-O2");
    let native_out = run_native(&bin, &[]);
    let expected = parse_kv_hex(&native_out);
    assert_eq!(
        expected["crc32"], 0xcbf4_3926,
        "known IEEE CRC32 check vector"
    );

    let bytes = std::fs::read(&bin).expect("read compiled ELF");
    let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze ELF");
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);

    let msg_va = 0x5000_0100u64;
    let block_va = 0x5000_0200u64;
    let key_va = 0x5000_0300u64;
    let data_va = 0x5000_0400u64;
    let rle_in_va = 0x5000_0500u64;
    let rle_out_va = 0x5000_0600u64;

    let mut block = [0u8; 64];
    for (i, b) in block.iter_mut().enumerate() {
        *b = ((i * 17 + 5) & 0xff) as u8;
    }
    let rle_in: [u8; 10] = [4, b'A', 3, b'Z', 5, b'7', 2, b'!', 6, b'#'];

    let make_emu = || {
        let mut e = ZirEmulator::new(arch, endian)
            .with_code_endian(analysis.layout.code_endian())
            .with_address_space(space.clone())
            .with_max_steps(500_000);
        set_arch_c_args(&mut e, arch, &[]);
        e.write_memory(msg_va, b"123456789");
        e.write_memory(block_va, &block);
        e.write_memory(key_va, &[0x48, 0x6f, 0x5a, 0x21, 0x35]);
        e.write_memory(data_va, b"HandOfZeus!2026!");
        e.write_memory(rle_in_va, &rle_in);
        e.write_memory(rle_out_va, &[0u8; 64]);
        e
    };

    // 1. CRC32
    let mut e1 = make_emu();
    set_arch_c_args(&mut e1, arch, &[msg_va, 9]);
    let r1 = e1
        .run_with_analysis(&analysis, find_symbol_addr(&analysis, "crc32_ieee"), 8)
        .expect("run crc32_ieee");
    assert_eq!(r1.unlifted_steps, 0);
    assert_eq!(r1.return_value, expected["crc32"]);

    // 2. SHA-256 block compression
    let mut e2 = make_emu();
    set_arch_c_args(&mut e2, arch, &[block_va]);
    let r2 = e2
        .run_with_analysis(
            &analysis,
            find_symbol_addr(&analysis, "sha256_block_sum"),
            8,
        )
        .expect("run sha256_block_sum");
    assert_eq!(r2.unlifted_steps, 0);
    assert_eq!(r2.return_value, expected["sha256"]);

    // 3. RC4 KSA + PRGA
    let mut e3 = make_emu();
    set_arch_c_args(&mut e3, arch, &[key_va, 5, data_va, 16]);
    let r3 = e3
        .run_with_analysis(&analysis, find_symbol_addr(&analysis, "rc4_xor_sum"), 8)
        .expect("run rc4_xor_sum");
    assert_eq!(r3.unlifted_steps, 0);
    assert_eq!(r3.return_value, expected["rc4"]);

    // 4. RLE decompress + RAM buffer write verification + Fast & CoW Snapshot multi-page rollback
    let mut e4 = make_emu();
    e4.write_memory(0x6000_0000, &vec![0xabu8; 20_000]); // 5 pages baseline
    let fast_snap = e4.snapshot_fast(0, 0);
    let cow_snap = e4.freeze_cow_snapshot();

    set_arch_c_args(&mut e4, arch, &[rle_in_va, 10, rle_out_va]);
    let r4 = e4
        .run_with_analysis(
            &analysis,
            find_symbol_addr(&analysis, "rle_decompress_sum"),
            8,
        )
        .expect("run rle_decompress_sum");
    assert_eq!(r4.unlifted_steps, 0);
    assert_eq!(
        r4.return_value, expected["rle"],
        "rle stop={:?}",
        r4.stop_reason
    );
    let decomp = e4.read_memory(rle_out_va, 20);
    assert_eq!(&decomp, b"AAAAZZZ77777!!######");

    // Mutate multiple 4 KiB pages on top of baseline and roll back with both snapshot APIs
    e4.write_memory(0x6000_0000, &vec![0x55u8; 20_000]);
    e4.restore_fast(&fast_snap);
    assert_eq!(e4.read_memory(0x6000_0000, 16), vec![0xabu8; 16]);
    assert_eq!(e4.read_memory(0x6000_4010, 16), vec![0xabu8; 16]);
    assert_eq!(e4.read_memory(rle_out_va, 20), vec![0u8; 20]);

    e4.write_memory(0x6000_1200, &vec![0x33u8; 8192]);
    e4.restore_cow_snapshot(&cow_snap, &[]);
    assert_eq!(e4.read_memory(0x6000_1200, 16), vec![0xabu8; 16]);

    // 5. Micro-benchmark: PagedMemory vs legacy BTreeMap<u64, u8> on realistic 200k-op workload
    let ops = 200_000u64;
    let mut paged = PagedMemory::default();
    let mut base_buf = [0u8; 64];
    for p in 0..8u64 {
        paged.write_slice(0x7000_0000 + p * 4096, &[0x11u8; 256], true);
    }
    let t_paged = Instant::now();
    let mut acc_paged = 0u64;
    for iter in 0..50u64 {
        let snap = paged.snapshot_dirty();
        for step in 0..(ops / 50) {
            let addr = 0x7fff_0000 + ((step & 0x3f) * 8);
            base_buf[0..8].copy_from_slice(&(iter ^ step).to_le_bytes());
            paged.write_slice(addr, &base_buf[0..8], true);
            let mut got = [0u8; 8];
            if paged.try_read_slice(addr, &mut got) {
                acc_paged ^= u64::from_le_bytes(got);
            }
        }
        paged.restore_dirty(&snap);
    }
    let dur_paged = t_paged.elapsed();

    let mut btree: BTreeMap<u64, u8> = BTreeMap::new();
    for p in 0..8u64 {
        for off in 0..256u64 {
            btree.insert(0x7000_0000 + p * 4096 + off, 0x11);
        }
    }
    let t_btree = Instant::now();
    let mut acc_btree = 0u64;
    for iter in 0..50u64 {
        let snap = btree.clone();
        for step in 0..(ops / 50) {
            let addr = 0x7fff_0000 + ((step & 0x3f) * 8);
            let bytes = (iter ^ step).to_le_bytes();
            for (k, &b) in bytes.iter().enumerate() {
                btree.insert(addr + k as u64, b);
            }
            let mut read_back = [0u8; 8];
            for (k, slot) in read_back.iter_mut().enumerate() {
                *slot = btree[&(addr + k as u64)];
            }
            acc_btree ^= u64::from_le_bytes(read_back);
        }
        btree = snap;
    }
    let dur_btree = t_btree.elapsed();
    assert_eq!(acc_paged, acc_btree);
    let speedup = dur_btree.as_secs_f64() / dur_paged.as_secs_f64().max(1e-9);
    eprintln!(
        "[X5 PagedMemory vs BTreeMap] paged={:.3}ms btree={:.3}ms speedup={:.2}x",
        dur_paged.as_secs_f64() * 1000.0,
        dur_btree.as_secs_f64() * 1000.0,
        speedup
    );
    assert!(
        speedup >= 5.0,
        "expected PagedMemory to be >= 5.0x faster than BTreeMap, got {speedup:.2}x"
    );
}

#[cfg(unix)]
#[test]
fn real_32bit_opaque_predicates_proved_by_internal_cdcl() {
    // Pure internal CDCL (smtlib2_binary: None) proving real 32-bit opaque predicates.
    let cfg = SolverConfig {
        smtlib2_binary: None,
        ..SolverConfig::default()
    };
    let x = BvExpr::Var { id: 0, width: 32 };
    let y = BvExpr::Var { id: 1, width: 32 };

    // 1. Carry-save addition identity: (x ^ y) + 2*(x & y) == x + y  (non-algebraic bitvector)
    let lhs_carry = BvExpr::Add(
        Box::new(BvExpr::Xor(Box::new(x.clone()), Box::new(y.clone()))),
        Box::new(BvExpr::Mul(
            Box::new(BvExpr::c(2, 32)),
            Box::new(BvExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
        )),
    );
    let rhs_add = BvExpr::Add(Box::new(x.clone()), Box::new(y.clone()));
    let out1 = prove_predicate(&BvPred::Eq(lhs_carry, rhs_add.clone()), &[], &cfg);
    assert_eq!(out1.result, ProofResult::ProvenTrue);
    assert_eq!(out1.engine, ProofEngine::BitBlastCdcl);

    // 2. Modular sum identity: (x | y) + (x & y) == x + y
    let lhs_or_and = BvExpr::Add(
        Box::new(BvExpr::Or(Box::new(x.clone()), Box::new(y.clone()))),
        Box::new(BvExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
    );
    let out2 = prove_predicate(&BvPred::Eq(lhs_or_and, rhs_add), &[], &cfg);
    assert_eq!(out2.result, ProofResult::ProvenTrue);

    // 3. Disjoint bit identity: (x & ~x) == 0
    let lhs_disj = BvExpr::And(Box::new(x.clone()), Box::new(BvExpr::Not(Box::new(x))));
    let out3 = prove_predicate(&BvPred::Eq(lhs_disj, BvExpr::c(0, 32)), &[], &cfg);
    assert_eq!(out3.result, ProofResult::ProvenTrue);

    // Now compile a real C binary containing a dead branch guarded by an opaque-false predicate
    // (`(x & ~x) != 0`, hidden from gcc via volatile barrier so the conditional stays in machine code).
    let dir = TempDir::new("opaque");
    let c_src = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline))
uint32_t opaque_guarded(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    uint32_t dead_cond = (vx & ~vx);
    if (dead_cond != 0u) {
        return (x ^ y) * 0xdeadbeefu + 0xbadf00du;
    }
    return ((x ^ y) + 2u * (x & y)) * 0x45d9f3bu + 0x1337u;
}

int main(int argc, char **argv) {
    uint32_t x = (uint32_t)strtoul(argv[1], NULL, 0);
    uint32_t y = (uint32_t)strtoul(argv[2], NULL, 0);
    printf("out=0x%x\n", opaque_guarded(x, y));
    return 0;
}
"#;
    let bin = compile_c_elf(&dir, "opaque_ref", c_src, "-O1");
    let bytes = std::fs::read(&bin).expect("read ELF");
    let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze ELF");
    let addr = find_symbol_addr(&analysis, "opaque_guarded");
    let func = analysis.function(addr).unwrap();
    let body = analysis.function_body(func, 24_000).unwrap();
    let blocks = body.graph.native_blocks(&body.instructions);
    let mut zir = lift_blocks(&func.name, analysis.layout.architecture, &blocks);
    let orig_zir = zir.clone();
    to_ssa(&mut zir);
    let _ = optimize(&mut zir);
    let deobf_cfg = DeobfConfig {
        solver: cfg,
        ..DeobfConfig::default()
    };
    let _report = deobfuscate_function(&mut zir, &deobf_cfg, None);

    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    for (x_v, y_v) in [
        (0u64, 0u64),
        (17, 42),
        (0x1234_5678, 0x9abc_def0),
        (0xffff_fffe, 7),
    ] {
        let native = parse_kv_hex(&run_native(&bin, &[x_v.to_string(), y_v.to_string()]))["out"];

        let mut emu_orig = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        set_arch_c_args(&mut emu_orig, analysis.layout.architecture, &[x_v, y_v]);
        let ro = emu_orig.run_function(&orig_zir);
        assert_eq!(ro.unlifted_steps, 0);
        assert_eq!(ro.return_value, native);

        let mut emu_deobf = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        set_arch_c_args(&mut emu_deobf, analysis.layout.architecture, &[x_v, y_v]);
        let rd = emu_deobf.run_function(&zir);
        assert_eq!(rd.unlifted_steps, 0);
        assert_eq!(rd.return_value, native);
    }
}

#[cfg(unix)]
#[test]
fn real_nonlinear_mba_and_cff_deobfuscation() {
    // 1. E-graph + SMT-verified simplification of nested MBA expression.
    let mba = MbaExpr::Add(
        Box::new(MbaExpr::Xor(
            Box::new(MbaExpr::Var(0)),
            Box::new(MbaExpr::Var(1)),
        )),
        Box::new(MbaExpr::Mul(
            Box::new(MbaExpr::Const(2)),
            Box::new(MbaExpr::And(
                Box::new(MbaExpr::Var(0)),
                Box::new(MbaExpr::Var(1)),
            )),
        )),
    );
    let mba_cfg = MbaConfig {
        solver: SolverConfig {
            smtlib2_binary: None,
            ..SolverConfig::default()
        },
        ..MbaConfig::default()
    };
    let rewritten = simplify_mba_expr(&mba, 32, &mba_cfg);
    assert!(
        rewritten.changed && !rewritten.verified_by.is_empty(),
        "MBA rewrite must succeed and be verified: {}",
        rewritten.verified_by
    );
    assert!(
        rewritten.simplified_cost < rewritten.original_cost,
        "expected cost reduction: {} -> {}",
        rewritten.original_cost,
        rewritten.simplified_cost
    );
    for (a, b) in [(0u64, 0u64), (0x1234, 0xabcd), (0xffff_ffff, 1)] {
        assert_eq!(
            eval_mba(&mba, &[a, b], 32),
            eval_mba(&rewritten.simplified, &[a, b], 32)
        );
    }

    // 2. Real compiled MBA + CFF dispatcher C functions -> lift -> deobfuscate -> ZirEmulator == native
    let dir = TempDir::new("mba_cff");
    let c_src = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline))
uint32_t mba_mix(uint32_t x, uint32_t y) {
    uint32_t add_xy = (x ^ y) + 2u * (x & y);
    uint32_t sum_xy = (x | y) + (x & y);
    return (add_xy * 3u) + sum_xy - (x ^ y);
}

__attribute__((noinline))
uint32_t cff_dispatch(uint32_t x, uint32_t n) {
    uint32_t state = 0x101u;
    uint32_t acc = x ^ 0x5a5au;
    uint32_t i = 0;
    while (state != 0x999u) {
        switch (state) {
            case 0x101u:
                state = (i < n) ? 0x202u : 0x999u;
                break;
            case 0x202u:
                acc = (acc * 131u) ^ (i + 7u);
                state = 0x303u;
                break;
            case 0x303u:
                i += 1u;
                state = 0x101u;
                break;
            default:
                state = 0x999u;
                break;
        }
    }
    return acc;
}

int main(int argc, char **argv) {
    uint32_t a = (uint32_t)strtoul(argv[1], NULL, 0);
    uint32_t b = (uint32_t)strtoul(argv[2], NULL, 0);
    printf("mba=0x%x\n", mba_mix(a, b));
    printf("cff=0x%x\n", cff_dispatch(a, (b & 7u) + 1u));
    return 0;
}
"#;
    let bin = compile_c_elf(&dir, "mba_cff_ref", c_src, "-O2");
    let bytes = std::fs::read(&bin).expect("read ELF");
    let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze ELF");
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let deobf_cfg = DeobfConfig {
        solver: SolverConfig {
            smtlib2_binary: None,
            ..SolverConfig::default()
        },
        ..DeobfConfig::default()
    };

    for fn_name in ["mba_mix", "cff_dispatch"] {
        let addr = find_symbol_addr(&analysis, fn_name);
        let func = analysis.function(addr).unwrap();
        let body = analysis.function_body(func, 24_000).unwrap();
        let blocks = body.graph.native_blocks(&body.instructions);
        let mut zir = lift_blocks(&func.name, analysis.layout.architecture, &blocks);
        to_ssa(&mut zir);
        let _ = optimize(&mut zir);
        let _report = deobfuscate_function(&mut zir, &deobf_cfg, None);

        for (a, b) in [(11u64, 3u64), (0x1234_5678, 5), (0xdead_beef, 7)] {
            let native_vals = parse_kv_hex(&run_native(&bin, &[a.to_string(), b.to_string()]));
            let (arg2, expected) = if fn_name == "mba_mix" {
                (b, native_vals["mba"])
            } else {
                ((b & 7) + 1, native_vals["cff"])
            };

            let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(100_000);
            set_arch_c_args(&mut emu, analysis.layout.architecture, &[a, arg2]);
            let res = emu.run_function(&zir);
            assert_eq!(res.unlifted_steps, 0, "{fn_name}: unlifted steps != 0");
            assert_eq!(res.return_value, expected, "{fn_name}: ZIR == native");
        }
    }
}

#[cfg(unix)]
#[test]
fn real_compiled_bytecode_vm_devirtualization_and_handler_synthesis() {
    let dir = TempDir::new("vm_devirt");
    let c_src = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

// Bytecode VM computing ((a ^ b) + c) * 0x045d9f3b + 0x1337cafe via stack opcodes
__attribute__((noinline))
uint32_t vm_exec(uint32_t a, uint32_t b, uint32_t c) {
    // Opcodes: 1=push_a, 2=push_b, 3=push_c, 4=xor2, 5=add2, 6=mix, 0=halt
    static const uint8_t bc[] = { 1, 2, 4, 3, 5, 6, 0 };
    uint32_t stack[8];
    uint32_t sp = 0;
    uint32_t pc = 0;
    uint32_t running = 1;
    while (running) {
        uint8_t op = bc[pc++];
        if (op == 0) {
            running = 0;
        } else if (op == 1) {
            stack[sp++] = a;
        } else if (op == 2) {
            stack[sp++] = b;
        } else if (op == 3) {
            stack[sp++] = c;
        } else if (op == 4) {
            uint32_t y = stack[--sp];
            uint32_t x = stack[--sp];
            stack[sp++] = (x | y) - (x & y); // obfuscated XOR handler
        } else if (op == 5) {
            uint32_t y = stack[--sp];
            uint32_t x = stack[--sp];
            stack[sp++] = (x ^ y) + 2u * (x & y); // obfuscated ADD handler
        } else if (op == 6) {
            uint32_t x = stack[--sp];
            stack[sp++] = x * 0x045d9f3bu + 0x1337cafeu;
        }
    }
    return stack[0];
}

int main(int argc, char **argv) {
    uint32_t a = (uint32_t)strtoul(argv[1], NULL, 0);
    uint32_t b = (uint32_t)strtoul(argv[2], NULL, 0);
    uint32_t c = (uint32_t)strtoul(argv[3], NULL, 0);
    printf("vm=0x%x\n", vm_exec(a, b, c));
    return 0;
}
"#;
    let bin = compile_c_elf(&dir, "vm_devirt_ref", c_src, "-O2");
    let bytes = std::fs::read(&bin).expect("read ELF");
    let analysis = Analysis::analyze(Arc::from(bytes), None, None).expect("analyze ELF");
    let vm_addr = find_symbol_addr(&analysis, "vm_exec");

    let (sp_reg, arg_names) = arch_c_abi(analysis.layout.architecture);
    let trace_inputs = [
        (0x1111_2222u64, 0x3333_4444u64, 0x5555_6666u64),
        (7, 13, 29),
        (0xabcd_ef01, 0x1020_3040, 0x0506_0708),
    ];
    let mut traces = Vec::new();
    for (idx, &(a, b, c)) in trace_inputs.iter().enumerate() {
        let mut init_regs = BTreeMap::new();
        init_regs.insert(sp_reg.to_string(), 0x7fff_0000);
        init_regs.insert(arg_names[0].to_string(), a);
        init_regs.insert(arg_names[1].to_string(), b);
        init_regs.insert(arg_names[2].to_string(), c);
        let (trace, emu_res) = record_function_trace(
            &analysis,
            vm_addr,
            &format!("vm_t{idx}"),
            &init_regs,
            &[],
            100_000,
        )
        .expect("record VM trace");
        assert_eq!(emu_res.unlifted_steps, 0);
        let native = parse_kv_hex(&run_native(
            &bin,
            &[a.to_string(), b.to_string(), c.to_string()],
        ))["vm"];
        assert_eq!(emu_res.return_value, native);
        traces.push(trace);
    }

    let held_out_tuples = [
        (0u64, 1u64, 2u64),
        (0xdead_beef, 0xcafe_babe, 0x1357_2468),
        (0xffff_ffff, 0x8000_0001, 42),
        (99, 101, 255),
    ];
    let extra_verify_inputs: Vec<BTreeMap<String, u64>> = held_out_tuples
        .iter()
        .map(|&(a, b, c)| {
            let mut m = BTreeMap::new();
            m.insert(arg_names[0].to_string(), a);
            m.insert(arg_names[1].to_string(), b);
            m.insert(arg_names[2].to_string(), c);
            m
        })
        .collect();

    let deobf_cfg = DeobfConfig {
        solver: SolverConfig {
            smtlib2_binary: None,
            ..SolverConfig::default()
        },
        ..DeobfConfig::default()
    };
    let devirt = devirtualize_from_traces_verified(
        &analysis,
        vm_addr,
        &traces,
        &extra_verify_inputs,
        None,
        &deobf_cfg,
    )
    .expect("devirtualize VM");

    assert!(devirt.all_equivalent, "devirtualized IR must match 100%");
    assert!(
        devirt.vm_structure.surviving_slice_insns < devirt.vm_structure.total_trace_steps,
        "expected instruction reduction: {} < {}",
        devirt.vm_structure.surviving_slice_insns,
        devirt.vm_structure.total_trace_steps
    );
    for (chk, &(a, b, c)) in devirt
        .equivalence_checks
        .iter()
        .skip(traces.len())
        .zip(&held_out_tuples)
    {
        let native = parse_kv_hex(&run_native(
            &bin,
            &[a.to_string(), b.to_string(), c.to_string()],
        ))["vm"];
        assert!(chk.matched);
        assert_eq!(chk.unlifted_steps, 0);
        assert_eq!(chk.devirt_return, native);
    }

    // Also verify standalone black-box I/O handler synthesis directly on compiled `vm_exec`.
    let regs = vec![
        arg_names[0].to_string(),
        arg_names[1].to_string(),
        arg_names[2].to_string(),
    ];
    let seeds: Vec<Vec<u64>> = trace_inputs
        .iter()
        .map(|&(a, b, c)| vec![a, b, c])
        .collect();
    let synth = synthesize_function_from_emulator(
        &analysis,
        vm_addr,
        &regs,
        &seeds,
        4,
        &SynthConfig::default(),
    )
    .expect("synthesize compact ZIR directly from vm_exec black-box probes");
    assert!(synth.verification_passed);
    assert!(synth.samples_matched >= 20);
    for &(a, b, c) in &held_out_tuples {
        let native = parse_kv_hex(&run_native(
            &bin,
            &[a.to_string(), b.to_string(), c.to_string()],
        ))["vm"];
        let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
            .with_max_steps(10_000);
        set_arch_c_args(&mut emu, analysis.layout.architecture, &[a, b, c]);
        let res = emu.run_function(&synth.function);
        assert!(matches!(res.stop_reason, EmuStopReason::Returned(_)));
        assert_eq!(res.unlifted_steps, 0);
        assert_eq!(res.return_value, native);
    }
}
