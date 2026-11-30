# Phase N5 Evaluation: Commercial-Protector Adversarial Deobfuscation & Complete Rebuilder

**Status:** Complete & verified (`56 / 56` host end-to-end suites passing; Clang 23 `-O3` fixtures; Peak RSS `17.4 MiB < 512 MiB`).

## 1. Executive Summary

Phase N5 hardens Hand of Zeus (`zeus-ir`, `zeus-dynamic`, `zeus-formats`, `zeus-agent`) against commercial protector techniques — multi-layer nested VMs, rolling handler decryption keys, mutated dead stack-frame junk, exception-driven CFG (`sigaction` / VEH / SEH), `.text` anti-tamper self-checksumming, 9–16 variable nonlinear MBA / GF(2) ANF / affine-wrapped S-boxes + CEGIS, and PC-relative IAT / `.pdata` / Mach-O section rebuilding:

1. **Pillar 1 — Multi-Layer / Nested VM, Rolling-Key & Mutated Handler Devirtualization (`zeus-ir/src/deobf.rs`, `zeus-dynamic/src/devirt.rs`):**
   - Iterative outer→inner VM peeling (`explore_and_devirtualize_layered`, `devirtualize_from_traces_layered`) propagates trace/overlay inputs cleanly across internal callee boundaries, inlines devirtualized inner VMs via `inline_callee_zir` (preserving explicit and implicit ABI argument/return registers), and fuses nested VM loops into a single verified SSA CFG (`layers_peeled >= 2`, `converged == true`).
   - Detects rolling-key opcode/handler-table updates (`rolling_key_detected`, `rolling_key_updates`) and strips mutated scratch-frame dead stores and inverse junk ops via `eliminate_mutated_handler_junk`.
2. **Pillar 2 — Exception-Driven CFG Lifting & Anti-Tamper Shadow-Clean-Read (`zeus-dynamic/src/{exception_cfg,emu,posix_runtime,unpack}.rs`, `zeus-ir/src/deobf.rs`):**
   - `zeus_deobf action="lift_exceptions"` executes protected functions under `PosixRuntime` / Win64 SEH, records fault transitions (`ud2`, `int3`, `brk`, `udf`, null-deref, div-by-zero) + context register mutations (`SetConst`, `AddConst`, `XorConst`, pooled multi-run `LinearMulAdd`), neutralizes `sigaction`/`signal`/`AddVectoredExceptionHandler` setup calls, and emits explicit trap-free ZIR CFGs persisting cleanly to `.zeusdb` with full `zeus_decompile_ssa` parity.
   - `shadow_clean_read` + `code_patches` defeat `.text` integrity loops across both scalar (`Op::Load`) and `-O3` SIMD (`16/32/64`-byte vectorized `Op::Load`) code-page reads by serving original clean bytes to data reads while executing patched/decrypted instructions (`anti_tamper_detections`, `shadow_clean_reads_served`).
3. **Pillar 3 — Dense Nonlinear MBA (9–16 vars), GF(2) ANF, Affine S-Boxes & CEGIS (`zeus-ir/src/{mba,smt}.rs`):**
   - Recursive variable splitting, overlapping small-clique SiMBA partitioning up to 256 terms, GF(2) Zhegalkin ANF synthesis (up to 12 variables), abstracted degree-6 polynomial normalization, domain-exact `Lookup(name, idx)` S-box / inverse-S-box collapse (`sbox_tables`), and bounded SMT/Z3 CEGIS (`find_model_smtlib2`) strictly gated under `< 2 s` per expression (`max_expr_ms = 3 ms` observed on all 6 N5 test expressions) with unsoundness rejection intact.
4. **Pillar 4 — Complete Binary Rebuilder (`crates/zeus-formats/src/rebuild.rs`, `crates/zeus-dynamic/src/unpack.rs`):**
   - `rebuild_unpacked_binary_with_options` rewrites x86-64 `rip`-relative IAT references (`FF 15`, `FF 25`, `48/4C 8B/8D [rip+disp32]`) to `.idata2` / canonical GOT slots and ARM64 `ADRP`+`LDR`/`ADD` GOT slots, rebuilds sorted Win64 `.pdata2` (`RUNTIME_FUNCTION` + minimal 4-byte-aligned `UNWIND_INFO`, updating `DataDirectory[3]`) for recovered unpacked functions and internal `E8` callees, and appends page-aligned Mach-O `__UNPACK` segments cleanly when header headroom allows while refreshing `LC_MAIN` and `LC_CODE_SIGNATURE`.
   - `unpack.rs` extends Scylla IAT recovery across `api_stubs` and `FF 15`/`FF 25` indirect references, overriding synthetic `slot_va == resolved_va` fallback entries whenever real memory-backed IAT slots are observed.

## 2. Phase N5 Host Suites (`4 / 4` PASS at Clang 23 `-O3`, `0` unlifted steps)

All N5 fixtures are compiled on host with Clang 23 at `-O3` (`< 500 KB`) inside `tempfile.TemporaryDirectory()`.

| Suite | Observed Time | Key Observed Metrics | Scope |
|---|---|---|---|
| [`verify_n5_nested_vm.py`](../benchmarks/n5/verify_n5_nested_vm.py) | `0.54 s` | `layers_peeled=2`, `rolling_key_updates=28`, `all_equivalent=true`, `unlifted_steps=0` | Clang `-O3` ARM64 ELF64 2-layer nested VM + rolling XOR/LCG opcode key + dead scratch frames + fused SSA + `.zeusdb` parity |
| [`verify_n5_exception_antitamper.py`](../benchmarks/n5/verify_n5_exception_antitamper.py) | `0.94 s` | `exc_edges=1`, `at_detections=1`, `clean_bytes_served=4`, tampered=`0xDEAD` vs clean-read OEP=`0x1337`, `unlifted_steps=0` | Clang `-O3` ARM64 ELF64 `sigaction(SIGILL)` + `LinearMulAdd` ucontext dispatcher + `.text` FNV-1a integrity defeat + W^X unpack & `.zeusdb` parity |
| [`verify_n5_dense_mba_sbox.py`](../benchmarks/n5/verify_n5_dense_mba_sbox.py) | `1.82 s` | `6/6` expressions simplified, `max_expr_ms=3ms < 2000ms` | 9/12/16-var nonlinear MBA, 10-var GF(2) ANF, affine 4-bit/8-bit S-box + inverse cancellation (`sbox_tables`), soundness trap, plus Clang `-O3` ELF64 function `.zeusdb` parity |
| [`verify_n5_rebuilder_footprint.py`](../benchmarks/n5/verify_n5_rebuilder_footprint.py) | `0.90 s` | `iat_relocs=1`, `pdata_rebuilt=2`, `imports_rebuilt=1`, `Peak RSS=17.4 MiB < 512 MiB`, `unlifted_steps=0` | Cross-compiled `-O3` Win64 PE64 (`gs:[0x60]` PEB-walk -> `VirtualAlloc` + `FF 15` IAT + `.pdata2`) + Apple `arm64` `-O3` Mach-O + `/usr/bin/time -l` RSS + `.zeusdb` parity |

## 3. Cumulative Regression Summary (`56 / 56` Host Suites Passing)

- **Cargo Checks (`cargo fmt --check`, `clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`)**: 0 formatting diffs, 0 warnings, and 100% passing unit & integration tests across all 16 workspace crates (with `#![forbid(unsafe_code)]` preserved across `zeus-formats/src/{lib,rebuild}.rs`, `zeus-ir/src/{mba,smt,deobf}.rs`, `zeus-dynamic/src/{devirt,unpack,trace,exception_cfg}.rs`, `zeus-sleigh`, `zeus-android`, `zeus-dotnet`, `zeus-agent/src/verify.rs`, etc.).
- **End-to-End Suites (`56 / 56` PASS against `--release` headless binaries):**
  - **M10 (`4 / 4`)**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_semantics.py` — PASS.
  - **M11 (`2 / 2`)**: `verify_m11_compiler_gauntlet.py` (`60` checks), `verify_m11_extreme.py` (`105` checks) — PASS.
  - **M12 (`4 / 4`)**: `verify_m12_workspace.py` (`2.66 s`), `verify_m12_real_dsc.py` (`15.311 s`), `verify_m12_hard_cases.py` (`2.30 s`), `verify_m12_objc_swift.py` (`24.38 s`) — PASS.
  - **M13 (`4 / 4`)**: `verify_m13_5_sota.py` (`9.46 s`), `verify_m13_android.py` (`0.57 s`), `verify_m13_dotnet.py` (`2.86 s`), `verify_m13_il2cpp_r2r.py` (`0.71 s`) — PASS.
  - **M14 (`6 / 6`)**: `verify_m14_mba_smt.py` (`0.18 s`), `verify_m14_ollvm.py` (`1.94 s`), `verify_m14_devirt.py` (`1.05 s`), `verify_m14_unpack.py` (`2.24 s`), `verify_m14_5_sota.py` (`1.88 s`), `verify_m14_8_domination.py` (`13.14 s`) — PASS.
  - **M15 (`6 / 6`)**: `verify_m15_probe_feedback.py` (`2.30 s`), `verify_m15_kernel_ttd.py` (`0.41 s`), `verify_m15_dumps_and_native.py` (`0.82 s`), `verify_m15_8_domination.py` (`2.79 s`), `verify_m15_9_sota.py` (`1.96 s`), `verify_m15_10_genius.py` (`2.93 s`) — PASS.
  - **M16 (`6 / 6`)**: `verify_m16_plugins.py` (`1.01 s`), `verify_m16_5_ir_plugins.py` (`0.45 s`), `verify_m16_verify.py` (`0.48 s`), `verify_m16_5_auto_verify.py` (`0.45 s`), `verify_m16_collab.py` (`0.65 s`), `verify_m16_5_realtime_collab.py` (`0.68 s`) — PASS.
  - **N1 (`4 / 4`)**: `verify_n1_compiler_idioms.py` (`0.12 s`), `verify_n1_simd_avx512_sve.py` (`0.29 s`), `verify_n1_warp_signatures.py` (`1.00 s`), `verify_n1_extreme_stripped.py` (`0.46 s`) — PASS.
  - **N2 (`4 / 4`)**: `verify_n2_sleigh_upstream.py` (`0.09 s`), `verify_n2_privileged_vector_isas.py` (`0.22 s`), `verify_n2_wasm_wasi.py` (`0.08 s`), `verify_n2_extreme_footprint.py` (`0.10 s`) — PASS.
  - **N2.5 (`4 / 4`)**: `verify_n2_5_sleigh_decision_tree.py` (`0.05 s`), `verify_n2_5_arm_thumb_interworking.py` (`0.07 s`), `verify_n2_5_rvv_altivec_o2.py` (`0.22 s`), `verify_n2_5_wasm_simd128_linking.py` (`0.08 s`) — PASS.
  - **N3 (`4 / 4`)**: `verify_n3_swift_deep.py` (`0.83 s`), `verify_n3_objc_arc_blocks.py` (`0.75 s`), `verify_n3_dsc_cross_image_graph.py` (`18.98 s`), `verify_n3_extreme_footprint.py` (`16.82 s`) — PASS.
  - **N4 (`4 / 4`)**: `verify_n4_android_kotlin_r8.py` (`0.45 s`), `verify_n4_dotnet_modern_nativeaot.py` (`10.44 s`), `verify_n4_il2cpp_hardened.py` (`0.71 s`), `verify_n4_extreme_footprint.py` (`5.14 s`) — PASS.
  - **N5 (`4 / 4`)**: `verify_n5_nested_vm.py` (`0.54 s`), `verify_n5_exception_antitamper.py` (`0.94 s`), `verify_n5_dense_mba_sbox.py` (`1.82 s`), `verify_n5_rebuilder_footprint.py` (`0.90 s`) — PASS.
