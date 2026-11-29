# Phase N1: Native Decompiler Mastery, Modern SIMD & WARP Signature Engine

**Phase N1 verification is complete (`36 / 36` host verification suites passing).** Hand of Zeus elevates its native static analysis, SIMD lifting/emulation, and stripped library recognition stack across all four pillars while preserving `#![forbid(unsafe_code)]` across every new N1 module (`magic_div.rs`, `warp.rs`, `symbol_resolver.rs`).

---

## 1. Pillar Summary & Architecture Additions

### Pillar 1: Compiler & C++/STL Decompilation Mastery
- **Exact Magic-Number Multiplicative Division & Modulo Recovery** ([`crates/zeus-ir/src/magic_div.rs`](../crates/zeus-ir/src/magic_div.rs), `#![forbid(unsafe_code)]`, + [`crates/zeus-ir/src/opt.rs`](../crates/zeus-ir/src/opt.rs)):
  - Recovers both signed (`SDiv`/`SRem`) and unsigned (`UDiv`/`URem`) 32-bit and 64-bit compiler-synthesized high-multiply sequences across ARM64 (`umull`/`smull`/`umulh`/`smulh`) and x86-64 (`mul`/`imul` + shift + sign/overflow correction), including 32-in-64 `umull + lsr` encodings (`LShr(Mul(ZExt32, M), s)`) and `x - (x / C) * C -> x % C` remainder folding.
  - Verifies mathematical equivalence at boundary inputs (`0`, `1`, `INT_MIN`, `INT_MAX`, `UINT_MAX`, negative dividends) before rewriting.
- **Advanced Switch-Table & Decision-Tree Recovery** ([`crates/zeus-analysis/src/analysis.rs`](../crates/zeus-analysis/src/analysis.rs), [`crates/zeus-decompiler/src/switches.rs`](../crates/zeus-decompiler/src/switches.rs)):
  - Upgraded `arm64_compact_switch` to trace selector registers backward across `mov`/`uxtw`/`sxtw`/`ubfx`/`and` copies before `cmp` + `b.hi`/`b.hs`, and guarded byte-table loads (`ldrb`) from being misparsed as 16-bit/32-bit tables.
  - Collapses compiler binary-search `if/else` decision trees (`>= 4` constant comparisons on the same SSA root variable) into structured `switch` statements via `recover_decision_trees`.
- **Stack-Slot Live-Range Splitting & Non-Returning Propagation** ([`crates/zeus-ir/src/frame.rs`](../crates/zeus-ir/src/frame.rs), [`crates/zeus-decompiler/src/call_graph.rs`](../crates/zeus-decompiler/src/call_graph.rs), [`crates/zeus-decompiler/src/ssa_decompile.rs`](../crates/zeus-decompiler/src/ssa_decompile.rs)):
  - Splits reused stack slots into disjoint SSA live-range webs (`split_stack_slot_webs`) so distinct local variables sharing a frame offset retain independent types and names.
  - Interprocedurally propagates noreturn targets (`abort`, `__cxa_throw`, custom wrappers, etc.) and prunes unreachable fallthrough edges.
- **C++ Vtable / Structuring Polish** ([`crates/zeus-decompiler/src/aggregates.rs`](../crates/zeus-decompiler/src/aggregates.rs), [`crates/zeus-ir/src/structured.rs`](../crates/zeus-ir/src/structured.rs), [`crates/zeus-decompiler/src/hir/`](../crates/zeus-decompiler/src/hir.rs)):
  - Recovers vptr virtual dispatch slots, folds standard memory idioms, and improves loop/ternary/`for` structuring.

### Pillar 2: Modern SIMD Lifting & Semantics (AVX-512 & ARM64 SVE/SVE2)
- **x86-64 AVX-512 (`EVEX`)** ([`crates/zeus-arch/src/x86.rs`](../crates/zeus-arch/src/x86.rs), [`crates/zeus-ir/src/lift/vector.rs`](../crates/zeus-ir/src/lift/vector.rs), [`crates/zeus-ir/src/simd.rs`](../crates/zeus-ir/src/simd.rs)):
  - Full `EVEX` prefix decoding (`zmm0..zmm31`, opmasks `k0..k7`, zeroing `{z}` vs merging predication, `{1toN}` broadcast), ZIR lifting for AVX-512F/BW/DQ/VL (`vpadd*`, `vfmadd*`, `vpcompressd`/`vcompress*`, `kmov*`, etc.), and 512-bit upper-lane emulator storage (`[u64; 6]` + mask registers) in [`crates/zeus-dynamic/src/emu.rs`](../crates/zeus-dynamic/src/emu.rs).
- **ARM64 SVE / SVE2** ([`crates/zeus-arch/src/arm64.rs`](../crates/zeus-arch/src/arm64.rs), [`crates/zeus-ir/src/lift/vector.rs`](../crates/zeus-ir/src/lift/vector.rs), [`crates/zeus-dynamic/src/emu.rs`](../crates/zeus-dynamic/src/emu.rs)):
  - Pure-Rust `decode_sve_word` decoder supplementing `disarm64` on SVE/SVE2 encodings (`ptrue`/`ptrues`/`pfalse`/`ptest`, `whilelt`/`whilele`/`whilelo`/`whilels`, `cnt*`/`inc*`/`dec*`, `rdvl`/`addvl`/`addpl`, predicated/unpredicated int & FP ALU + `fmla`/`fmls`, int & FP compares, reductions `uaddv`/`saddv`/`faddv`, `dup`/`movprfx`/`sel`, contiguous `ld1*`/`ld1r*`/`st1*`, SVE2 `eor3`/`xar`/`aese`/`aesd`/`sm4e`).
  - Vector-length-agnostic ZIR semantics (`sve_vl_bytes` configurable across 16 / 32 / 64 bytes) executing real LLVM-23 `-march=armv8-a+sve2` kernels with `unlifted_steps == 0`.

### Pillar 3: WARP Structural Signature Engine & Offline-First Symbol Resolver
- **WARP `.zsigpack` v2 Engine** ([`crates/zeus-analysis/src/warp.rs`](../crates/zeus-analysis/src/warp.rs), `#![forbid(unsafe_code)]`, + [`crates/zeus-formats/src/binary.rs`](../crates/zeus-formats/src/binary.rs)):
  - Pure-Rust BSD and GNU `ar` static archive extractor + Mach-O `.o` relocation callee extractor + local Mach-O `ltmp*` atom filtering.
  - Computes relocation-masked, register-normalized, CFG-structural function GUIDs stored in `redb` (`META_TABLE`, buckets, C prototypes) with iterative call-graph collision disambiguation.
- **Offline-First Symbol Resolver** ([`crates/zeus-analysis/src/symbol_resolver.rs`](../crates/zeus-analysis/src/symbol_resolver.rs), `#![forbid(unsafe_code)]`, + [`crates/zeus-core/src/arch.rs`](../crates/zeus-core/src/arch.rs), [`crates/zeus-formats/src/debuginfo.rs`](../crates/zeus-formats/src/debuginfo.rs)):
  - Strict binary identity matching via `DebugIdentity` (`LC_UUID` for Mach-O/dSYM, GNU `.note.gnu.build-id` for ELF, `RSDS` PDB GUID + age for PE), rejecting mismatched UUIDs/build-IDs before applying offline `.dSYM`/`.debug`/`.pdb` symbols and prototypes.
- **CLI & MCP Integration** ([`crates/zeus-agent/src/lib.rs`](../crates/zeus-agent/src/lib.rs), [`crates/zeus-agent/src/suite_tools.rs`](../crates/zeus-agent/src/suite_tools.rs)):
  - Added `zeus siggen` / `zeus-headless siggen` CLI subcommands (`--output`, `--header`, `--match`, `--apply`, `--save-project`) and `zeus_signatures` actions (`warp_generate`, `warp_match`, `resolve_symbols`), persisting applied signatures and types cleanly in `.zeusdb`.

---

## 2. Observed Decompilation Improvements (`clang++ -O3` Mach-O ARM64)

Measured on the final release `zeus-headless` binary using [`verify_n1_compiler_idioms.py`](../benchmarks/n1/verify_n1_compiler_idioms.py):

- **Unsigned & Signed Magic Division / Modulo** (`_fn_u32_div7`, `_fn_i32_mod10` — replaces high-multiply + shift + sign-bit correction trees):
  ```c
  // _fn_u32_div7
  return (uint64_t)((uint32_t)((arg0 / 7)));

  // _fn_i32_mod10
  return (uint64_t)((uint32_t)((arg0 % 0xA)));
  ```
- **ARM64 `-O3` Compact Byte Jump-Table Recovery Across `mov w8, w0`** (`_fn_jump_table` — previously unrecovered `if (arg0 > 9) ... else jump_indirect(&g_100000C90[arg0] << 2)`):
  ```c
  switch (arg0) {
      case 0: {
          *(uint32_t *)arg2 = arg1 + 0xB;
          v0 = *(uint32_t *)arg2;
          v2 = _jt_helper((uint64_t)((uint32_t)(v0)));
          return v2;
      }
      case 1: {
          *(uint32_t *)arg2 = (arg1 + ((uint32_t)(arg1) << 1)) + 0x17;
          ...
  ```
- **Sparse Switch Binary Decision-Tree Collapsing** (`_fn_decision_tree`):
  ```c
  switch (arg0) {
      case 257: { return 1; }
      case 521: { return 2; }
      case 1045: { return 3; }
      case 2087: { return 4; }
      case 4147: { return 5; }
      case 8265: { return 6; }
      case 16537: { return 7; }
      default: { return 0; }
  }
  ```
- **Noreturn Propagation & Vtable Indirect Dispatch** (`_fn_caller_with_noreturn`, `_fn_virtual_dispatch`):
  ```c
  // _fn_caller_with_noreturn
  if ((arg0 & 0x80000000) != 0) {
      local_10 = x29;
      local_8 = x30;
      _fn_fatal_panic();
  }
  return (uint64_t)((uint32_t)(((arg0 + ((uint32_t)(arg0) << 1)) + 7)));

  // _fn_virtual_dispatch
  jump_indirect(*(uint64_t *)(*(uint64_t *)arg0 + 0x10));
  ```

---

## 3. Measured Verification Results (Apple Silicon M1 Air, `release --no-default-features`)

### Phase N1 Verification Suites (`4 / 4` PASS)

| Suite | Elapsed | Peak RSS / Metrics | Key Verified Scenarios |
|---|---:|---:|---|
| [`verify_n1_compiler_idioms.py`](../benchmarks/n1/verify_n1_compiler_idioms.py) | `1.03 s` | — | Real `clang++ -O3` ARM64 idioms: unsigned `/ 3`, `/ 7`, `% 10` & signed `/ 100` magic div/mod, 10-case `ldrb` jump-table `switch`, sparse binary decision-tree `switch`, `noreturn` propagation, reused-slot splitting + ternary `?:`, `for` loops, vtable dispatch |
| [`verify_n1_simd_avx512_sve.py`](../benchmarks/n1/verify_n1_simd_avx512_sve.py) | `0.36 s` | `unlifted_steps == 0` | Real LLVM-23 cross-compiled `x86_64` AVX-512 (`EVEX` `{k1}{z}` masked add + `vpcompressd`, `vfmadd213ps`) and `aarch64` SVE/SVE2 (`sve_sum_u32` verified identically at `VL=16`, `VL=32`, and `VL=64` bytes + `sve2_eor3_u64`) |
| [`verify_n1_warp_signatures.py`](../benchmarks/n1/verify_n1_warp_signatures.py) | `0.99 s` | `recall = 100.0%` | Static `.a` archive -> `.zsigpack` v2 pack generation (`zeus siggen` + MCP), stripped ARM64 binary matching with zero false positives, call-graph collision disambiguation (`mini_wrap_alpha` / `mini_wrap_beta`), offline `.dSYM` UUID match & mismatch rejection, `.zeusdb` reopen parity |
| [`verify_n1_extreme_stripped.py`](../benchmarks/n1/verify_n1_extreme_stripped.py) | `0.45 s` | `peak_rss = 13.7 MiB` | Stripped relocatable ARM64 `-O3` binary matched cleanly under `< 512 MiB` RAM cap (`13.7 MiB` measured) with `/ 7` and `% 10` recovered identically |

### Full Host Regression Sweep (`36 / 36` Suites Passing)
- **M10 (`4 / 4`)**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_semantics.py` (including real `libzstd.1.5.7.dylib` & `liblz4.1.11.1.dylib`) — all PASS.
- **M11 (`2 / 2`)**: `verify_m11_compiler_gauntlet.py` (`60/60`), `verify_m11_extreme.py` (`105/105`) — all PASS.
- **M12 (`4 / 4`)**: `verify_m12_workspace.py` (`2.58s`), `verify_m12_real_dsc.py` (`10.104s`), `verify_m12_hard_cases.py` (`2.36s`), `verify_m12_objc_swift.py` (`22.31s` total across ObjC, Swift 6.4 & live host DSC) — all PASS.
- **M13 (`4 / 4`)**: `verify_m13_5_sota.py` (`9.51s`), `verify_m13_dotnet.py` (`2.91s`), `verify_m13_android.py` (`0.59s`), `verify_m13_il2cpp_r2r.py` (`0.67s`) — all PASS.
- **M14 (`6 / 6`)**: `verify_m14_mba_smt.py` (`0.18s`), `verify_m14_ollvm.py` (`2.03s`), `verify_m14_devirt.py` (`1.06s`), `verify_m14_unpack.py` (`2.27s`), `verify_m14_5_sota.py` (`1.90s`), `verify_m14_8_domination.py` (`7.57s`) — all PASS.
- **M15 (`6 / 6`)**: `verify_m15_probe_feedback.py` (`1.76s`), `verify_m15_kernel_ttd.py` (`0.41s`), `verify_m15_dumps_and_native.py` (`0.79s`), `verify_m15_8_domination.py` (`2.46s`), `verify_m15_9_sota.py` (`1.90s`), `verify_m15_10_genius.py` (`2.46s`) — all PASS.
- **M16 (`6 / 6`)**: `verify_m16_plugins.py` (`1.229s`), `verify_m16_5_ir_plugins.py` (`0.58s`), `verify_m16_verify.py` (`0.498s`), `verify_m16_5_auto_verify.py` (`0.46s`), `verify_m16_collab.py` (`0.634s`), `verify_m16_5_realtime_collab.py` (`0.80s`) — all PASS.

---

## 4. Workspace Quality & Zero-`unsafe` Audit

- `cargo fmt --check`: **0 diffs**.
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**.
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (loopback socket tests verified cleanly outside the network sandbox).
- **Zero-`unsafe` audit**: Verified `#![forbid(unsafe_code)]` and zero `unsafe` blocks across all audited modules and all new Phase N1 modules ([`magic_div.rs`](../crates/zeus-ir/src/magic_div.rs), [`warp.rs`](../crates/zeus-analysis/src/warp.rs), [`symbol_resolver.rs`](../crates/zeus-analysis/src/symbol_resolver.rs)).

---

## 5. Honest Remaining Gaps

- **ARM64 SVE/SVE2 & AVX-512 Long Tail**: Core SVE/SVE2 integer/FP arithmetic, `while*`/`ptrue`/`cnt*`/`inc*`/`dec*`, contiguous `ld1*`/`st1*`, reductions, and SVE2 `eor3`/`xar`/`aese`/`aesd`/`sm4e` plus core AVX-512F/BW/DQ/VL ops are decoded, lifted, and emulated; obscure gather/scatter (`ld1w {z0.s}, [x0, z1.s]`), conflict-detection (`vpconflictd`), and FP16/BF16 matrix variants remain unimplemented until needed.
- **C++ Virtual Calls Without RTTI Symbols**: When a stripped C++ tail-call dispatches directly via a vtable slot (`jump_indirect(*(uint64_t *)(*(uint64_t *)arg0 + 0x10))`) with no loaded RTTI/struct type, slot indexing is surfaced accurately as indirect vtable dereference rather than guessing a named virtual method.
- **Remote Symbol Server Downloads (`allow_network`)**: The offline-first symbol resolver enforces strict UUID/Build-ID/PDB-GUID verification against local `.dSYM`/`.debug`/`.pdb` directories; optional HTTP `debuginfod` / Microsoft Symbol Server fetching remains outside the offline host test suite.
