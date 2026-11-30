# Phase N5.5 Evaluation: Adversarial Protector Hardening (`8.1 → 9.4+`)

**Status:** Complete & verified (`60 / 60` host end-to-end suites passing; Clang 23 `-O3` fixtures; Peak RSS `17.5 MiB < 512 MiB`).

## 1. Executive Summary

Phase N5.5 hardens Hand of Zeus across the four specific capability gaps separating proof-of-concept protector bypasses from commercial protector resilience (VMProtect 3.x / Themida / Denuvo-class techniques), while preserving `#![forbid(unsafe_code)]` across every deobfuscation, unpacking, rebuilding, and format module:

1. **Upgrade 1 — Threaded-Handler (Computed-Goto) Symbolic VM Lifter & VTIL Context Pruning (`zeus-dynamic/src/{devirt,native}.rs`):**
   - Tracks indirect dispatch sites (`BranchInd` / `branch_ind` / `trace.indirect_targets`) alongside multi-site dispatcher heuristics (`threaded_dispatch_detected`, `threaded_handler_sites`) with dynamic `EmulatedDebugSession` instruction continuation across mid-block and out-of-slice indirect targets (`jump_or_load_target`), multi-block virtual CFG reconstruction (`virtual_cfg_blocks`), and dead VTIL context store pruning (`vtil_context_stores_pruned`, `prune_vtil_context_stores`).
2. **Upgrade 2 — True IR Exception-Handler Inlining & Anti-Debug Virtualization (`zeus-ir/src/{lift,deobf}.rs`, `zeus-dynamic/src/{exception_cfg,emu}.rs`):**
   - `inline_exception_handler_into_zir` splices real lifted fault-handler ZIR directly into the caller CFG (supporting `LinuxArm64`, `DarwinArm64`, `LinuxX64`, `DarwinX64`, and Win64 `CONTEXT` structs, scratch register save/restore, `exc_ctx_write_target:*` annotations, `fault_pc == resume_pc` single-step splits, and full SSA dominance updates), reporting `handlers_inlined`.
   - Lifts and virtualizes `rdtsc`, `rdtscp`, `cpuid`, `pushfq`/`pushfd`, `popfq`/`popfd`, `syscall`, `svc`, and ARM64 timer `mrs` (`cntvct_el0`/`cntpct_el0`/`cntfrq_el0`) in `zeus-ir/src/lift.rs`, dispatches POSIX `x86_trap_flag` single-step `SIGTRAP` (`TRAP_TRACE`) and raw `rt_sigaction` syscalls (`rax=13`, `x8=134`, `x16=46`) in `emu.rs`, neutralizes raw syscall handler registrations in `deobf.rs`, and counts reads via `anti_debug_virtualized_reads`.
3. **Upgrade 3 — Permutation-Polynomial MBA (`mod 2^w`) & Automatic `.rodata` S-Box Extraction (`zeus-ir/src/{mba,deobf}.rs`):**
   - Implements Carlitz/Rivest permutation-polynomial detection and exact compositional inversion modulo $2^w$ (`is_permutation_poly`, `invert_permutation_poly`, `simplify_permutation_poly_mba`), coupled mixed-shift/bitwise 2-adic reduction (`simplify_mixed_shift_2adic` gated by `prove_equiv`), and `simplify_mba_in_function_with_mem` automatic `.rodata` S-box / inverse-S-box extraction (`auto_sboxes_extracted`) without requiring user-supplied `sbox_tables`.
4. **Upgrade 4 — Obfuscated IAT Thunk Tracing, Stolen OEP Prefix, Real Win64 `UNWIND_INFO`, `.reloc2` & Tight-Header Mach-O (`crates/zeus-dynamic/src/unpack.rs`, `crates/zeus-formats/src/rebuild.rs`):**
   - `trace_obfuscated_iat_thunk` runs bounded micro-emulation across obfuscated redirection thunks (`mov rax, enc; xor rax, key; jmp rax` -> target export), reporting `iat_thunks_traced`, alongside optional `stolen_oep_prefix` prepending.
   - `rebuild_unpacked_binary_with_options` synthesizes real Win64 `UNWIND_INFO` opcode streams (`UWOP_PUSH_NONVOL`, `UWOP_ALLOC_SMALL`, `UWOP_ALLOC_LARGE`, `UWOP_SET_FPREG`; `unwind_codes_emitted`), builds `.reloc2` (`IMAGE_REL_BASED_DIR64` base relocations via `rebuild_reloc` / `base_relocs_rebuilt`), and expands tight-header Mach-O64 binaries by shifting `__PAGEZERO`, `__TEXT`, `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS`, and `LC_CODE_SIGNATURE`.

## 2. Phase N5.5 Host Suites (`4 / 4` PASS at Clang 23 `-O3`, `0` unlifted steps)

All N5.5 fixtures are compiled on host with Clang 23 / Apple Clang at `-O3` (`< 500 KB`) inside `tempfile.TemporaryDirectory()`.

| Suite | Observed Time | Key Observed Metrics | Scope |
|---|---|---|---|
| [`verify_n5_5_threaded_vm.py`](../benchmarks/n5_5/verify_n5_5_threaded_vm.py) | `1.53 s` | `sites=15`, `vcfg_blocks=3`, `rolling_key_detected=true`, `all_equivalent=true`, `unlifted=0` | Clang `-O3` ARM64 ELF64 computed-goto (`&&label`) threaded VM + rolling key + data-dependent conditional virtual branch + `.zeusdb` parity |
| [`verify_n5_5_ir_handler_antidebug.py`](../benchmarks/n5_5/verify_n5_5_ir_handler_antidebug.py) | `0.93 s` | `arm64 handlers_inlined=1`, `cntvct_reads=4`, `x64 rdtsc_reads=4`, `edges_lifted >= 1`, `unlifted=0` | Clang `-O3` ARM64 ELF64 raw `svc #0` + `cntvct_el0` + nonlinear `(x*x)^(x>>3)^0xA5` `SIGILL` handler inlining & x86-64 raw `syscall` + `rdtsc` + `pushfq` `TF` `SIGTRAP` + `.zeusdb` parity |
| [`verify_n5_5_promba_rodata_sbox.py`](../benchmarks/n5_5/verify_n5_5_promba_rodata_sbox.py) | `0.54 s` | `perm_cost=3`, `auto_sboxes=2`, `fn_simplified=2` | Degree-2 permutation polynomial inverse composition `P(Q(x ^ y))` mod $2^{32}$, coupled mixed-shift MBA, non-inverse trap, plus Clang `-O3` ELF64 auto `.rodata` S-box collapse without `sbox_tables` + `.zeusdb` parity |
| [`verify_n5_5_thunk_unwind_reloc.py`](../benchmarks/n5_5/verify_n5_5_thunk_unwind_reloc.py) | `0.95 s` | `thunks=2`, `unwind_codes=4`, `relocs=1`, `Peak RSS=17.5 MiB < 512 MiB`, `unlifted=0` | Cross-compiled `-O3` Win64 PE64 with Win64 prologue + XOR-encrypted IAT thunk + `FF 15` + `movabs` reloc -> `.unpack`/`.idata2`/`.pdata2`/`.reloc2` + Apple `arm64` Mach-O + `/usr/bin/time -l` RSS + `.zeusdb` parity |

## 3. Cumulative Regression Summary (`60 / 60` Host Suites Passing)

- **Cargo Checks (`cargo fmt --check`, `clippy --workspace --all-targets -j 2 -- -D warnings`, `cargo test --workspace -j 2`)**: 0 formatting diffs, 0 warnings across all 16 crates, and 100% passing unit & integration tests (with `#![forbid(unsafe_code)]` preserved across `zeus-formats/src/{lib,rebuild}.rs`, `zeus-ir/src/{mba,smt,deobf,magic_div,wasm_lift}.rs`, `zeus-dynamic/src/{devirt,unpack,trace,exception_cfg}.rs`, `zeus-sleigh`, `zeus-android`, `zeus-dotnet`, `zeus-agent/src/verify.rs`, etc.).
- **End-to-End Suites (`60 / 60` PASS against `--release --no-default-features` headless binaries):**
  - **M10 (`4 / 4`)**: `verify_posix_dispatch.py` (`3.53 s`), `verify_posix_extreme.py` (`3.58 s`), `verify_windows_extreme.py` (`0.75 s`), `verify_semantics.py` (`arm64`/`x86_64`/`abi`/`cpp` PASS).
  - **M11 (`2 / 2`)**: `verify_m11_compiler_gauntlet.py` (`2.42 s`, `60` checks), `verify_m11_extreme.py` (`5.59 s`, `105` checks).
  - **M12 (`4 / 4`)**: `verify_m12_workspace.py` (`2.64 s`), `verify_m12_real_dsc.py` (`16.17 s`), `verify_m12_hard_cases.py` (`2.45 s`), `verify_m12_objc_swift.py` (`25.69 s`).
  - **M13 (`4 / 4`)**: `verify_m13_5_sota.py` (`9.59 s`), `verify_m13_android.py` (`0.58 s`), `verify_m13_dotnet.py` (`2.69 s`), `verify_m13_il2cpp_r2r.py` (`0.68 s`).
  - **M14 (`6 / 6`)**: `verify_m14_mba_smt.py` (`0.17 s`), `verify_m14_ollvm.py` (`2.02 s`), `verify_m14_devirt.py` (`1.01 s`), `verify_m14_unpack.py` (`2.31 s`), `verify_m14_5_sota.py` (`2.00 s`), `verify_m14_8_domination.py` (`13.47 s`).
  - **M15 (`6 / 6`)**: `verify_m15_probe_feedback.py` (`1.58 s`), `verify_m15_kernel_ttd.py` (`0.69 s`), `verify_m15_dumps_and_native.py` (`0.91 s`), `verify_m15_8_domination.py` (`2.77 s`), `verify_m15_9_sota.py` (`1.94 s`), `verify_m15_10_genius.py` (`2.78 s`).
  - **M16 (`6 / 6`)**: `verify_m16_plugins.py` (`1.10 s`), `verify_m16_5_ir_plugins.py` (`0.52 s`), `verify_m16_verify.py` (`0.55 s`), `verify_m16_5_auto_verify.py` (`0.52 s`), `verify_m16_collab.py` (`0.70 s`), `verify_m16_5_realtime_collab.py` (`0.73 s`).
  - **N1 (`4 / 4`)**: `verify_n1_compiler_idioms.py` (`0.16 s`), `verify_n1_simd_avx512_sve.py` (`0.58 s`), `verify_n1_warp_signatures.py` (`1.06 s`), `verify_n1_extreme_stripped.py` (`0.53 s`).
  - **N2 (`4 / 4`)**: `verify_n2_sleigh_upstream.py` (`0.15 s`), `verify_n2_privileged_vector_isas.py` (`0.26 s`), `verify_n2_wasm_wasi.py` (`0.12 s`), `verify_n2_extreme_footprint.py` (`0.13 s`).
  - **N2.5 (`4 / 4`)**: `verify_n2_5_sleigh_decision_tree.py` (`0.13 s`), `verify_n2_5_arm_thumb_interworking.py` (`0.11 s`), `verify_n2_5_rvv_altivec_o2.py` (`0.25 s`), `verify_n2_5_wasm_simd128_linking.py` (`0.12 s`).
  - **N3 (`4 / 4`)**: `verify_n3_swift_deep.py` (`0.89 s`), `verify_n3_objc_arc_blocks.py` (`0.83 s`), `verify_n3_dsc_cross_image_graph.py` (`16.17 s`), `verify_n3_extreme_footprint.py` (`13.62 s`).
  - **N4 (`4 / 4`)**: `verify_n4_android_kotlin_r8.py` (`0.51 s`), `verify_n4_dotnet_modern_nativeaot.py` (`11.58 s`), `verify_n4_il2cpp_hardened.py` (`0.75 s`), `verify_n4_extreme_footprint.py` (`5.56 s`).
  - **N5 (`4 / 4`)**: `verify_n5_nested_vm.py` (`0.62 s`), `verify_n5_exception_antitamper.py` (`1.00 s`), `verify_n5_dense_mba_sbox.py` (`0.51 s`), `verify_n5_rebuilder_footprint.py` (`0.97 s`).
  - **N5.5 (`4 / 4`)**: `verify_n5_5_threaded_vm.py` (`1.53 s`), `verify_n5_5_ir_handler_antidebug.py` (`0.93 s`), `verify_n5_5_promba_rodata_sbox.py` (`0.54 s`), `verify_n5_5_thunk_unwind_reloc.py` (`0.95 s`, Peak RSS `17.5 MiB`).
