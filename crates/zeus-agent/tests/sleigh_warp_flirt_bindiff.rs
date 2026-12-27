#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_analysis::bindiff::{MatchStatus, diff_analyses};
use zeus_analysis::flirt::{
    FlirtTrie, encode_sig_file, extract_flirt_patterns_from_analysis, parse_pat_file,
    parse_sig_file,
};
use zeus_analysis::warp::{build_warp_pack, match_warp_pack};
use zeus_analysis::warp_format::decode_warp_file;
use zeus_arch::decode::{Flow, Instruction, SleighPayload};
use zeus_core::arch::{Architecture, Endian};
use zeus_dynamic::emu::{EmuStopReason, ZirEmulator};
use zeus_ir::sleigh::lift_sleigh_instruction;
use zeus_ir::{ZirBlock, ZirFunction};
use zeus_sleigh::{SleighEngine, SleighPcodeOp};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x6_{prefix}_{}_{}",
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

fn compile_c_object(dir: &TempDir, name: &str, c_src: &str) -> PathBuf {
    let src = dir.path().join(format!("{name}.c"));
    let obj = dir.path().join(format!("{name}.o"));
    std::fs::write(&src, c_src).expect("write C source");
    let mut cmd = Command::new("gcc");
    cmd.args([
        "-O2",
        "-fno-inline",
        "-fno-asynchronous-unwind-tables",
        "-fno-stack-protector",
    ]);
    #[cfg(target_os = "macos")]
    cmd.args(["-fno-vectorize", "-fno-slp-vectorize"]);
    #[cfg(not(target_os = "macos"))]
    cmd.arg("-no-pie");
    let out = cmd
        .args(["-c", "-o", obj.to_str().unwrap(), src.to_str().unwrap()])
        .output()
        .expect("invoke gcc -c");
    assert!(
        out.status.success(),
        "gcc -c failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    obj
}

fn make_ar_archive(dir: &TempDir, name: &str, objs: &[PathBuf]) -> PathBuf {
    let archive = dir.path().join(format!("lib{name}.a"));
    let mut cmd = Command::new("ar");
    cmd.arg("rcs").arg(&archive);
    for o in objs {
        cmd.arg(o);
    }
    let out = cmd.output().expect("invoke ar");
    assert!(
        out.status.success(),
        "ar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    archive
}

fn link_elf(dir: &TempDir, name: &str, c_src: &str, libs: &[PathBuf]) -> PathBuf {
    let src = dir.path().join(format!("{name}.c"));
    let bin = dir.path().join(name);
    std::fs::write(&src, c_src).expect("write consumer C source");
    let mut cmd = Command::new("gcc");
    cmd.args([
        "-O2",
        "-fno-inline",
        "-fno-asynchronous-unwind-tables",
        "-fno-stack-protector",
    ]);
    #[cfg(target_os = "macos")]
    cmd.args(["-fno-vectorize", "-fno-slp-vectorize"]);
    #[cfg(not(target_os = "macos"))]
    cmd.arg("-no-pie");
    cmd.args(["-o", bin.to_str().unwrap(), src.to_str().unwrap()]);
    for lib in libs {
        cmd.arg(lib);
    }
    let out = cmd.output().expect("invoke gcc link");
    assert!(
        out.status.success(),
        "gcc link failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin
}

fn strip_elf(src: &Path, dst: &Path) {
    let mut cmd = Command::new("strip");
    #[cfg(not(target_os = "macos"))]
    cmd.arg("--strip-all");
    let out = cmd
        .args(["-o", dst.to_str().unwrap(), src.to_str().unwrap()])
        .output()
        .expect("invoke strip");
    assert!(
        out.status.success(),
        "strip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sleigh_sla_xml_semantics_lift_and_execute() {
    // SLEIGH `.sla` XML with <spaces>, <varnode_sym>, <token_field>,
    // <context_field>, <context_op>, <construct_tpl>, <build>, <handle_tpl>, and <op_tpl>s.
    let sla_xml = r#"
<sleigh bigendian="false" align="2">
  <spaces defaultspace="ram">
    <space_const name="const" size="4" wordsize="1" index="0"/>
    <space name="ram" size="4" wordsize="1" index="1"/>
    <space name="register" size="4" wordsize="1" index="2"/>
    <space_unique name="unique" size="4" wordsize="1" index="3"/>
  </spaces>
  <symbol_table>
    <varnode_sym id="0x1" name="r0" space="register" offset="0x0" size="4"/>
    <varnode_sym id="0x2" name="r1" space="register" offset="0x4" size="4"/>
    <varnode_sym id="0x3" name="r2" space="register" offset="0x8" size="4"/>
    <varnode_sym id="0x4" name="r3" space="register" offset="0xc" size="4"/>
    <token_field id="0x20" name="op" bitstart="12" bitend="15" bigendian="false" signbit="false" hex="true"/>
    <token_field id="0x21" name="rd" bitstart="8" bitend="11" bigendian="false" signbit="false" hex="false"/>
    <token_field id="0x22" name="imm8" bitstart="0" bitend="7" bigendian="false" signbit="false" hex="true"/>
    <context_field id="0x23" name="mode" bitstart="0" bitend="0" signbit="false" hex="false" flow="true"/>
    <subtable_sym id="0x30" name="regop"/>
    <subtable_sym id="0x31" name="instruction"/>
    <operand_sym id="0x40" name="rd" subsym="0x30"/>
    <operand_sym id="0x41" name="imm8" subsym="0x22"/>

    <subtable_sym id="0x30" name="regop">
      <constructor>
        <print piece="r0"/>
        <pat_block><mask_value sym="0x21" val="0"/></pat_block>
        <construct_tpl>
          <handle_tpl>
            <const_tpl type="spaceid" name="register"/>
            <const_tpl type="real" val="0x0"/>
            <const_tpl type="real" val="4"/>
          </handle_tpl>
        </construct_tpl>
      </constructor>
      <constructor>
        <print piece="r1"/>
        <pat_block><mask_value sym="0x21" val="1"/></pat_block>
        <construct_tpl>
          <handle_tpl>
            <const_tpl type="spaceid" name="register"/>
            <const_tpl type="real" val="0x4"/>
            <const_tpl type="real" val="4"/>
          </handle_tpl>
        </construct_tpl>
      </constructor>
    </subtable_sym>

    <subtable_sym id="0x31" name="instruction">
      <!-- op=0x1: r0 = r0 + r1 (INT_ADD) -->
      <constructor>
        <oper id="0x40"/>
        <print piece="add_r0_r1"/>
        <pat_block>
          <and_pat>
            <mask_value sym="0x20" val="0x1"/>
            <sub_pat sym="0x40"/>
          </and_pat>
        </pat_block>
        <context_op field="mode"><constant_value val="1"/></context_op>
        <construct_tpl>
          <build index="0"/>
          <op_tpl code="INT_ADD">
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x0"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x0"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x4"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
        </construct_tpl>
      </constructor>
      <!-- op=0x2: r0 = r0 ^ 0x55 (INT_XOR via unique temp) -->
      <constructor>
        <print piece="xor_const"/>
        <pat_block><mask_value sym="0x20" val="0x2"/></pat_block>
        <construct_tpl>
          <op_tpl code="INT_XOR">
            <varnode_tpl>
              <const_tpl type="spaceid" name="unique"/>
              <const_tpl type="real" val="0x200"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x0"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="const"/>
              <const_tpl type="real" val="0x55"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
          <op_tpl code="COPY">
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x0"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="unique"/>
              <const_tpl type="real" val="0x200"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
        </construct_tpl>
      </constructor>
      <!-- op=0x3: store r0 at [r2], then load into r3 (STORE + LOAD) and RETURN -->
      <constructor>
        <print piece="store_load_ret"/>
        <pat_block><mask_value sym="0x20" val="0x3"/></pat_block>
        <construct_tpl>
          <op_tpl code="STORE">
            <null/>
            <varnode_tpl>
              <const_tpl type="spaceid" name="const"/>
              <const_tpl type="spaceid" name="ram"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x8"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x0"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
          <op_tpl code="LOAD">
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0xc"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="const"/>
              <const_tpl type="spaceid" name="ram"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0x8"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
          <op_tpl code="RETURN">
            <null/>
            <varnode_tpl>
              <const_tpl type="spaceid" name="register"/>
              <const_tpl type="real" val="0xc"/>
              <const_tpl type="real" val="4"/>
            </varnode_tpl>
          </op_tpl>
        </construct_tpl>
      </constructor>
    </subtable_sym>
  </symbol_table>
</sleigh>
"#;

    let engine = SleighEngine::from_sla_xml(sla_xml).expect("compile SLEIGH .sla XML");

    // Verify 16-byte SleighPayload support (beyond old 8-byte cap)
    let wide_payload = SleighPayload::from_slice(
        Endian::Little,
        0,
        0,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    );
    assert_eq!(wide_payload.as_bytes().len(), 16);

    // Encode 3 instructions:
    // 1) 0x1000 (op=1, rd=0 -> 0x1000 LE = [0x00, 0x10])
    // 2) 0x1002 (op=2       -> 0x2000 LE = [0x00, 0x20])
    // 3) 0x1004 (op=3       -> 0x3000 LE = [0x00, 0x30])
    let prog = [
        (0x1000u64, &[0x00u8, 0x10][..], Flow::Linear),
        (0x1002u64, &[0x00u8, 0x20][..], Flow::Linear),
        (0x1004u64, &[0x00u8, 0x30][..], Flow::Return),
    ];

    let l0 = engine.lift_result(prog[0].1, prog[0].0, None, 0).unwrap();
    assert_eq!(l0.decoded.context_out, 1);
    assert!(
        l0.ops
            .iter()
            .any(|op| matches!(op, SleighPcodeOp::Add { .. }))
    );

    let mut zir_insns = Vec::new();
    for (addr, raw, flow) in prog {
        let dec = engine.decode(raw, addr, None, 0).unwrap();
        let insn = Instruction {
            address: addr,
            size: dec.size,
            mnemonic: dec.mnemonic,
            operands: dec.operands,
            flow,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: Some(SleighPayload::from_slice(Endian::Little, 0, 0, raw)),
            structured: None,
        };
        assert!(
            lift_sleigh_instruction(Architecture::RiscV32, &insn, Some(&engine), &mut zir_insns),
            "lift_sleigh_instruction failed at 0x{addr:X}"
        );
    }

    let zir_fn = ZirFunction {
        name: "sla_xml_prog".into(),
        architecture: Architecture::RiscV32,
        entry: 0,
        blocks: vec![ZirBlock {
            id: 0,
            start_address: 0x1000,
            insns: zir_insns,
            predecessors: Vec::new(),
            successors: Vec::new(),
        }],
        is_ssa: false,
    };

    let mut emu = ZirEmulator::new(Architecture::RiscV32, Endian::Little).with_max_steps(10_000);
    emu.set_reg("r0", 0x100);
    emu.set_reg("r1", 0x023);
    emu.set_reg("r2", 0x2000_0000);
    emu.write_memory(0x2000_0000, &[0u8; 16]);
    let res = emu.run_function(&zir_fn);
    assert!(matches!(res.stop_reason, EmuStopReason::Returned(_)));
    assert_eq!(res.unlifted_steps, 0);
    let expected = (0x100u64 + 0x023) ^ 0x55;
    assert_eq!(emu.get_reg("r0"), expected);
    assert_eq!(emu.get_reg("r3"), expected);
    assert_eq!(
        emu.read_memory(0x2000_0000, 4),
        (expected as u32).to_le_bytes()
    );
}

const LIB_HELPERS_C: &str = r#"
#include <stdint.h>

uint32_t crc32_x6(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t m = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & m);
        }
    }
    return ~crc;
}

uint32_t adler32_x6(const uint8_t *buf, uint32_t len) {
    uint32_t a = 1, b = 0;
    for (uint32_t i = 0; i < len; ++i) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

uint32_t fnv1a_x6(const uint8_t *buf, uint32_t len) {
    uint32_t h = 0x811c9dc5u;
    for (uint32_t i = 0; i < len; ++i) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

int32_t bsearch_u32_x6(const uint32_t *arr, uint32_t n, uint32_t key) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (arr[mid] == key) return (int32_t)mid;
        if (arr[mid] < key) lo = mid + 1u;
        else hi = mid;
    }
    return -1;
}

uint32_t xor_fold_x6(uint32_t x, uint32_t k) {
    uint32_t acc = x ^ 0xa5a55a5au;
    for (uint32_t i = 0; i < (k & 15u) + 1u; ++i) {
        acc = ((acc << 5) | (acc >> 27)) ^ (x + i * 0x9e3779b9u);
    }
    return acc;
}
"#;

const CONSUMER_APP_C: &str = r#"
#include <stdint.h>
#include <stdio.h>

extern uint32_t crc32_x6(const uint8_t *buf, uint32_t len);
extern uint32_t adler32_x6(const uint8_t *buf, uint32_t len);
extern uint32_t fnv1a_x6(const uint8_t *buf, uint32_t len);
extern int32_t bsearch_u32_x6(const uint32_t *arr, uint32_t n, uint32_t key);
extern uint32_t xor_fold_x6(uint32_t x, uint32_t k);

__attribute__((noinline))
uint32_t unrelated_gcd_x6(uint32_t a, uint32_t b) {
    while (b != 0) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline))
uint32_t unrelated_fib_x6(uint32_t n) {
    uint32_t x = 0, y = 1;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t nxt = x + y;
        x = y;
        y = nxt;
    }
    return x;
}

int main(void) {
    uint8_t msg[8] = "zeuswarp";
    uint32_t arr[5] = { 10, 20, 30, 40, 50 };
    printf("%u %u %u %d %u %u %u\n",
        crc32_x6(msg, 8), adler32_x6(msg, 8), fnv1a_x6(msg, 8),
        bsearch_u32_x6(arr, 5, 30), xor_fold_x6(77, 4),
        unrelated_gcd_x6(144, 60), unrelated_fib_x6(9));
    return 0;
}
"#;

#[cfg(unix)]
#[test]
fn native_zsigpack_flatbuf_uuidv5_recovers_stripped_static_lib() {
    let dir = TempDir::new("warp_flatbuf");
    let lib_o = compile_c_object(&dir, "helpers", LIB_HELPERS_C);
    let lib_a = make_ar_archive(&dir, "helpers", &[lib_o]);

    let warp_path = dir.path().join("helpers.warp");
    let build_rep = build_warp_pack(std::slice::from_ref(&lib_a), &warp_path, None)
        .expect("build signature pack");
    assert_eq!(build_rep.version, 1);
    assert!(build_rep.entry_count >= 5);

    let warp_bytes = std::fs::read(&warp_path).expect("read signature pack");
    assert_eq!(&warp_bytes[0..4], b"WARP");
    let decoded = decode_warp_file(&warp_bytes).expect("decode HoZ binary signature pack");
    assert!(!decoded.chunks.is_empty());
    assert!(decoded.chunks[0].functions.len() >= 5);

    let elf_unstripped = link_elf(&dir, "app_unstripped", CONSUMER_APP_C, &[lib_a]);
    let elf_stripped = dir.path().join("app_stripped");
    strip_elf(&elf_unstripped, &elf_stripped);

    let unstripped = Analysis::analyze(
        Arc::from(std::fs::read(&elf_unstripped).unwrap()),
        None,
        None,
    )
    .unwrap();
    let stripped =
        Analysis::analyze(Arc::from(std::fs::read(&elf_stripped).unwrap()), None, None).unwrap();

    let report =
        match_warp_pack(&stripped, &warp_path, 0.70).expect("match signature pack on stripped ELF");
    assert_eq!(report.version, 1);

    let mut ground_truth: BTreeMap<u64, String> = BTreeMap::new();
    for f in &unstripped.functions {
        ground_truth.insert(f.start, f.name.clone());
    }

    let targets = [
        "crc32_x6",
        "adler32_x6",
        "fnv1a_x6",
        "bsearch_u32_x6",
        "xor_fold_x6",
    ];
    let mut recovered = Vec::new();
    for m in &report.matches {
        if let Some(gt) = ground_truth.get(&m.address) {
            assert_eq!(
                gt.trim_start_matches('_'),
                m.matched_symbol.trim_start_matches('_'),
                "UUIDv5 signature mismatched at 0x{:X}: expected {gt}, got {}",
                m.address,
                m.matched_symbol
            );
            recovered.push(m.matched_symbol.clone());
        }
    }
    eprintln!("[X6 Native Signature Pack] recovered stripped helpers: {recovered:?}");
    for expected_name in targets {
        assert!(
            recovered
                .iter()
                .any(|s| s.trim_start_matches('_') == expected_name),
            "expected WARP UUIDv5 to recover `{expected_name}`, got {recovered:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn real_binary_flirt_sig_zlib_and_trie_matches_stripped_elf_zero_fp() {
    let dir = TempDir::new("flirt_sig");
    let lib_o = compile_c_object(&dir, "helpers", LIB_HELPERS_C);
    let lib_a = make_ar_archive(&dir, "helpers", std::slice::from_ref(&lib_o));
    let elf_unstripped = link_elf(&dir, "app_unstripped", CONSUMER_APP_C, &[lib_a]);
    let elf_stripped = dir.path().join("app_stripped");
    strip_elf(&elf_unstripped, &elf_stripped);

    let unstripped = Analysis::analyze(
        Arc::from(std::fs::read(&elf_unstripped).unwrap()),
        None,
        None,
    )
    .unwrap();
    let mut stripped =
        Analysis::analyze(Arc::from(std::fs::read(&elf_stripped).unwrap()), None, None).unwrap();

    let targets = [
        "crc32_x6",
        "adler32_x6",
        "fnv1a_x6",
        "bsearch_u32_x6",
        "xor_fold_x6",
    ];
    let all_pats = extract_flirt_patterns_from_analysis(&unstripped);
    let lib_pats: Vec<_> = all_pats
        .into_iter()
        .filter(|p| targets.contains(&p.primary_name.trim_start_matches('_')))
        .collect();
    assert_eq!(lib_pats.len(), targets.len());

    // Encode into zlib-compressed v10 binary `.sig` AND parse back
    let sig_bytes = encode_sig_file("libhelpers", 10, true, &lib_pats).expect("encode v10 .sig");
    assert_eq!(&sig_bytes[0..6], b"IDASGN");
    let decoded_sig = parse_sig_file(&sig_bytes).expect("parse v10 zlib .sig");
    assert_eq!(decoded_sig.header.version, 10);
    assert!(decoded_sig.header.compressed);
    assert_eq!(decoded_sig.patterns.len(), targets.len());

    let (_, trie) = FlirtTrie::from_sig_bytes(&sig_bytes).expect("build FlirtTrie from .sig");
    assert_eq!(trie.patterns().len(), targets.len());

    let mut ground_truth: BTreeMap<u64, String> = BTreeMap::new();
    for f in &unstripped.functions {
        ground_truth.insert(f.start, f.name.clone());
    }

    let sig_hits = stripped
        .match_flirt_sig(&sig_bytes, true, 64)
        .expect("match_flirt_sig on stripped ELF");
    eprintln!(
        "[X6 FLIRT v10 .sig] matched {} functions: {:?}",
        sig_hits.len(),
        sig_hits
            .iter()
            .map(|h| (&h.matched_symbol, h.crc_verified))
            .collect::<Vec<_>>()
    );
    assert!(
        sig_hits.len() >= 4,
        "expected FLIRT .sig trie to recover >= 4 stripped library routines, got {}",
        sig_hits.len()
    );
    for h in &sig_hits {
        let gt = ground_truth
            .get(&h.address)
            .expect("matched address exists");
        assert_eq!(
            gt, &h.matched_symbol,
            "FLIRT false positive at 0x{:X}: matched `{}` instead of `{gt}`",
            h.address, h.matched_symbol
        );
        assert_eq!(
            stripped.function(h.address).map(|f| f.name.as_str()),
            Some(h.matched_symbol.as_str())
        );
    }

    // Also verify `.pat` format parse + trie match works cleanly
    let pat_src = lib_pats
        .iter()
        .map(|p| {
            let lead: String = p
                .leading
                .iter()
                .map(|b| match b {
                    Some(v) => format!("{v:02X}"),
                    None => "..".into(),
                })
                .collect();
            format!(
                "{lead} {:02X} {:04X} {:04X} :0000 {}\n",
                p.crc_len, p.crc16, p.total_len, p.primary_name
            )
        })
        .collect::<String>()
        + "---\n";
    let parsed_pat = parse_pat_file(&pat_src).unwrap();
    assert_eq!(parsed_pat.len(), targets.len());
}

const BINDIFF_V1_C: &str = r#"
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
uint32_t helper_mix(uint32_t x, uint32_t k) {
    uint32_t r = x ^ 0x55aau;
    if (k & 1u) r = (r << 3) | (r >> 29);
    else r = (r >> 2) | (r << 30);
    return r + k * 131u;
}

__attribute__((noinline))
uint32_t identical_hash(const uint8_t *p, uint32_t n) {
    uint32_t h = 0x811c9dc5u;
    for (uint32_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((noinline))
uint32_t process_packet(const uint8_t *buf, uint32_t len, uint32_t seed) {
    uint32_t acc = seed ^ 0x12345678u;
    for (uint32_t i = 0; i < len; ++i) {
        uint32_t v = buf[i];
        if ((v & 3u) == 0u) acc += v * 17u;
        else if ((v & 3u) == 1u) acc ^= helper_mix(v, i);
        else if ((v & 3u) == 2u) acc = ((acc << 7) | (acc >> 25)) + v;
        else acc -= (v ^ 0x5au) * 29u;
        acc ^= (acc >> 13);
        acc *= 0x85ebca6bu;
        acc ^= (acc >> 16);
    }
    return acc ^ identical_hash(buf, len);
}

// Large >300-instruction pipeline to verify Myers diff doesn't truncate at 256 insns
__attribute__((noinline))
uint32_t large_pipeline(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    uint32_t x = a, y = b, z = c, w = d;
    for (int round = 0; round < 3; ++round) {
        #define STEP(k) \
            x += y ^ (z * 0x45d9f3bu + (k)); \
            y = ((y << 7) | (y >> 25)) ^ w; \
            z += (x >> 3) ^ (y + (k) * 17u); \
            w = ((w << 11) | (w >> 21)) + x;
        STEP(1) STEP(2) STEP(3) STEP(4) STEP(5) STEP(6) STEP(7) STEP(8)
        STEP(9) STEP(10) STEP(11) STEP(12) STEP(13) STEP(14) STEP(15) STEP(16)
        STEP(17) STEP(18) STEP(19) STEP(20) STEP(21) STEP(22) STEP(23) STEP(24)
        #undef STEP
    }
    return x ^ y ^ z ^ w;
}

int main(void) {
    uint8_t data[16] = "abcdefghijklmnop";
    printf("%u %u %u\n",
        process_packet(data, 16, 42),
        identical_hash(data, 16),
        large_pipeline(1, 2, 3, 4));
    return 0;
}
"#;

const BINDIFF_V2_C: &str = r#"
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
uint32_t helper_mix(uint32_t x, uint32_t k) {
    uint32_t r = x ^ 0x55aau;
    if (k & 1u) r = (r << 3) | (r >> 29);
    else r = (r >> 2) | (r << 30);
    return r + k * 131u;
}

__attribute__((noinline))
uint32_t identical_hash(const uint8_t *p, uint32_t n) {
    uint32_t h = 0x811c9dc5u;
    for (uint32_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((noinline))
uint32_t process_packet(const uint8_t *buf, uint32_t len, uint32_t seed) {
    // Security patch: inserted early bounds check at top of function
    if (buf == NULL || len > 1024u) {
        return 0xffffu;
    }
    uint32_t acc = seed ^ 0x12345678u;
    for (uint32_t i = 0; i < len; ++i) {
        uint32_t v = buf[i];
        if ((v & 3u) == 0u) acc += v * 17u;
        else if ((v & 3u) == 1u) acc ^= helper_mix(v, i);
        else if ((v & 3u) == 2u) acc = ((acc << 7) | (acc >> 25)) + v;
        else acc -= (v ^ 0x5au) * 29u;
        acc ^= (acc >> 13);
        acc *= 0x85ebca6bu;
        acc ^= (acc >> 16);
    }
    return acc ^ identical_hash(buf, len);
}

__attribute__((noinline))
uint32_t large_pipeline(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    if ((a ^ b ^ c ^ d) == 0u) return 1u;
    uint32_t x = a, y = b, z = c, w = d;
    for (int round = 0; round < 3; ++round) {
        #define STEP(k) \
            x += y ^ (z * 0x45d9f3bu + (k)); \
            y = ((y << 7) | (y >> 25)) ^ w; \
            z += (x >> 3) ^ (y + (k) * 17u); \
            w = ((w << 11) | (w >> 21)) + x;
        STEP(1) STEP(2) STEP(3) STEP(4) STEP(5) STEP(6) STEP(7) STEP(8)
        STEP(9) STEP(10) STEP(11) STEP(12) STEP(13) STEP(14) STEP(15) STEP(16)
        STEP(17) STEP(18) STEP(19) STEP(20) STEP(21) STEP(22) STEP(23) STEP(24)
        #undef STEP
    }
    return x ^ y ^ z ^ w;
}

int main(void) {
    uint8_t data[16] = "abcdefghijklmnop";
    printf("%u %u %u\n",
        process_packet(data, 16, 42),
        identical_hash(data, 16),
        large_pipeline(1, 2, 3, 4));
    return 0;
}
"#;

#[cfg(unix)]
#[test]
fn real_bindiff_md_index_propagation_and_myers_diff_on_patched_c_v1_v2() {
    let dir = TempDir::new("bindiff");
    let v1_elf = link_elf(&dir, "v1_unstripped", BINDIFF_V1_C, &[]);
    let v2_elf = link_elf(&dir, "v2_unstripped", BINDIFF_V2_C, &[]);
    let v1_stripped_p = dir.path().join("v1_stripped");
    let v2_stripped_p = dir.path().join("v2_stripped");
    strip_elf(&v1_elf, &v1_stripped_p);
    strip_elf(&v2_elf, &v2_stripped_p);

    let v1_uns = Analysis::analyze(Arc::from(std::fs::read(&v1_elf).unwrap()), None, None).unwrap();
    let v2_uns = Analysis::analyze(Arc::from(std::fs::read(&v2_elf).unwrap()), None, None).unwrap();
    let v1_str = Analysis::analyze(
        Arc::from(std::fs::read(&v1_stripped_p).unwrap()),
        None,
        None,
    )
    .unwrap();
    let v2_str = Analysis::analyze(
        Arc::from(std::fs::read(&v2_stripped_p).unwrap()),
        None,
        None,
    )
    .unwrap();

    let v1_gt: BTreeMap<u64, String> = v1_uns
        .functions
        .iter()
        .map(|f| (f.start, f.name.trim_start_matches('_').to_owned()))
        .collect();
    let v2_gt: BTreeMap<u64, String> = v2_uns
        .functions
        .iter()
        .map(|f| (f.start, f.name.trim_start_matches('_').to_owned()))
        .collect();

    let diff = diff_analyses(&v1_str, &v2_str);
    assert!(
        diff.identical >= 2,
        "expected unchanged helpers to be Identical"
    );
    assert!(
        diff.modified >= 2,
        "expected patched process_packet & large_pipeline to be Modified"
    );

    let mut matched_by_gt: BTreeMap<String, &zeus_analysis::bindiff::FunctionDiff> =
        BTreeMap::new();
    for fd in &diff.functions {
        if let (Some(ba), Some(aa)) = (fd.before_address, fd.after_address)
            && let (Some(bn), Some(an)) = (v1_gt.get(&ba), v2_gt.get(&aa))
        {
            assert_eq!(
                bn, an,
                "stripped BinDiff mismatched `{bn}` (0x{ba:X}) -> `{an}` (0x{aa:X}) via {}",
                fd.match_strategy
            );
            matched_by_gt.insert(bn.clone(), fd);
        }
    }

    for expected in [
        "helper_mix",
        "identical_hash",
        "process_packet",
        "large_pipeline",
    ] {
        assert!(
            matched_by_gt.contains_key(expected),
            "expected stripped BinDiff to match `{expected}`, got {:?}",
            matched_by_gt.keys().collect::<Vec<_>>()
        );
    }

    assert_eq!(
        matched_by_gt["identical_hash"].status,
        MatchStatus::Identical
    );
    assert_eq!(matched_by_gt["helper_mix"].status, MatchStatus::Identical);

    let pkt = matched_by_gt["process_packet"];
    assert_eq!(pkt.status, MatchStatus::Modified);
    let pkt_eq = pkt.instruction_diff.iter().filter(|d| d.op == "=").count();
    let pkt_add = pkt.instruction_diff.iter().filter(|d| d.op == "+").count();
    eprintln!(
        "[X6 BinDiff stripped] process_packet strategy={} insns={}->{} eq={pkt_eq} add={pkt_add} md=({:?}->{:?})",
        pkt.match_strategy,
        pkt.before_insns,
        pkt.after_insns,
        pkt.md_index_before,
        pkt.md_index_after
    );
    assert!(
        pkt_add >= 2,
        "expected bounds check additions in process_packet"
    );
    assert!(
        pkt_eq * 2 >= pkt.before_insns,
        "expected Myers diff to keep >= 50% body instructions synchronized (`=`), got {pkt_eq}/{}",
        pkt.before_insns
    );

    let big = matched_by_gt["large_pipeline"];
    assert_eq!(big.status, MatchStatus::Modified);
    assert!(
        big.before_insns > 256 && big.instruction_diff.len() > 256,
        "expected >256-insn Myers diff without old 256 cap (got before={} diff={})",
        big.before_insns,
        big.instruction_diff.len()
    );
}
