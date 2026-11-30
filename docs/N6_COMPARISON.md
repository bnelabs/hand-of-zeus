# Phase N6 Evaluation: Cross-OS Live Dynamic Hardening, x86_64 Stalker & Streaming Million-Step TTD (`7.6 → 9.4+`)

**Status:** Complete & verified (`64 / 64` host end-to-end suites passing; `2,000,000`-step streaming TTD ingest + reverse watchpoint + taint backslice Peak RSS `26.0 MiB < 256 MiB`).

## 1. Executive Summary

Phase N6 advances Hand of Zeus's live instrumentation, time-travel debugging, and cross-OS debugger parity across four concrete pillars while preserving `#![forbid(unsafe_code)]` across every safe engine (`crates/zeus-core/src/db/ttd_store.rs`, `crates/zeus-dynamic/src/{probe,ttd,remote_stub}.rs`):

1. **Pillar 1 — x86_64 JIT Basic-Block Stalker & Store-TTD (`crates/zeus-dynamic/src/{probe,probe_runtime}.rs`):**
   - Adds pure-Rust `iced-x86` basic-block planning (`X64StalkBlockPlan`, `plan_x86_64_stalk_block`) alongside a full x86_64 C runtime JIT basic-block stalker in `PROBE_RUNTIME_C_SRC` (`zeus_x64_decode`, red-zone-safe `16B`-aligned trampoline save/restore preserving GPRs, `RFLAGS`, and `xmm0..xmm7` across C helper calls, `0F 38`/`0F 3A` 3-byte opcodes, RIP-relative near/far displacement fixup, `call`/`jmp`/`jcc`/indirect `call`/`jmp`/SIB/RIP dispatching into a thread-safe block cache, plus `zeus_stalk_pre_store`/`zeus_stalk_post_store` `ZEUSPRB1` store-TTD logging).
   - Enables live in-process JIT execution (`execute_trampoline_u64`) cleanly on both macOS (`arm64` & Rosetta 2 `x86_64`) and Linux (`dl_iterate_phdr` text bounds), verified end-to-end at `-O2` under Rosetta 2 (`unlifted=0`, `events=16`, `watch_hits=4`, `indirect_calls=1`).
2. **Pillar 2 — Disk-Backed Streaming Million-Step TTD (`crates/zeus-core/src/db/ttd_store.rs`, `crates/zeus-dynamic/src/ttd.rs`):**
   - Introduces `#![forbid(unsafe_code)]` `StreamingTtdWriter` / `StreamingTtdStore` backed by LZ4-compressed (`lz4_flex`) `redb` tables (`ttd_meta_v1`, `ttd_chunks_v1`, `ttd_checkpoints_v1`, `ttd_mem_idx_v1`) with periodic state checkpoints (`4,096` steps/chunk), reverse memory-write interval index, and bounded streaming ingest (`stream_ingest_ttd_trace`, `stream_generate_synthetic_workload`, `StreamingTtdSession`).
   - Implements deterministic `reverse_watchpoint`, backward register/memory dataflow slicing (`taint_backslice`, `BacksliceTracker`), forward/reverse stepping, and `.zeusdb` reopen parity — scaling to **2,000,000 instructions** (`489` chunks) in `1.69s` at **`26.0 MiB` Peak RSS** (`20.4 MiB` reopen RSS, strictly `< 256 MiB`).
3. **Pillar 3 — Ergonomic Live Introspection Templates & Offline Symbolication (`probe.rs`, `ttd.rs`, `zeus-formats/src/debuginfo.rs`, `suite_tools.rs`):**
   - Adds declarative probe template compilation (`ProbeTemplate`, `compile_probe_template`, `zeus_probe` `compile_template`, `persist_notes`, `record_evidence`) covering Objective-C `objc_msgSend` class+selector filtering (`objc_filter:`), demangled Swift tracing (`swift_trace:`), and typed C buffer capture (`cbuf:`), with live captures persisted as `.zeusdb` annotations and ECDSA P-256 `EvidenceChain` entries.
   - Adds DWARF line table row decoding (`parse_dwarf_line_rows`) and offline/local symbolication (`symbolicate_addresses`, `zeus_ttd action="symbolicate"`) resolving `.dSYM`, `.pdb`, and local `debuginfod`/`.build-id` caches without network access.
4. **Pillar 4 — Cross-OS Live Debugger Hardening & 3-OS CI Matrix (`crates/zeus-dynamic/src/{native,remote_stub}.rs`, `.github/workflows/ci.yml`):**
   - Hardens Windows (`AlignedContext` 16-byte-aligned `CONTEXT`, `MODULEENTRY32W`, full GPR `write_registers`, `DR7` hardware breakpoint set/clear) and Linux `x86_64` (`ptrace` `setregs` + `DR0..DR7` hardware breakpoints) live paths, extends `zeus-stub` (`remote_stub.rs`) with `qZeus.RecordTtd` and `mode` reporting in both live-attached and emulated modes, and upgrades `.github/workflows/ci.yml` to a real 3-OS CI matrix (`macos-14`, `ubuntu-latest`, `windows-latest`).

## 2. Phase N6 Host Suites (`4 / 4` PASS, `0` Unlifted Steps)

All Phase N6 fixtures are compiled and executed on host inside `tempfile.TemporaryDirectory()`.

| Suite | Observed Time | Key Observed Metrics | Scope |
|---|---|---|---|
| [`verify_n6_x86_64_stalker_ttd.py`](../benchmarks/n6/verify_n6_x86_64_stalker_ttd.py) | `2.36 s` | `events=16`, `watch_hits=4`, `indirect_calls=1`, `unlifted=0` | Clang `-arch x86_64 -O2` Mach-O under Rosetta 2 with `@stalk_ttd`, SSE vector store capture, `ZEUSPRB1` ring ingest, reverse memory watch, emulation & `.zeusdb` reopen parity |
| [`verify_n6_streaming_2m_ttd.py`](../benchmarks/n6/verify_n6_streaming_2m_ttd.py) | `1.69 s` | `2,000,000` steps, `chunks=489`, `ingest_rss=26.0 MiB`, `reopen_rss=20.4 MiB`, `max_rss=26.0 MiB < 256 MiB` | Streaming LZ4+`redb` 2M-step ingest, backward memory watchpoint, `taint_backslice`, seek/reverse-step & `.zeusdb` reopen parity |
| [`verify_n6_live_introspection.py`](../benchmarks/n6/verify_n6_live_introspection.py) | `1.91 s` | `objc_cbuf_events=5`, `swift_events=2`, `evidence=2`, `source="dwarf_line"` | Live ObjC (`VaultObjC:sealToken:`) + C buffer (`cbuf:`) + Swift (`swift_trace:`) templates, `.dSYM` & `.build-id` symbolication, `EvidenceChain` + `.zeusdb` reopen |
| [`verify_n6_cross_os_ci_audit.py`](../benchmarks/n6/verify_n6_cross_os_ci_audit.py) | `0.84 s` | `Peak RSS=11.5 MiB < 256 MiB`, `#![forbid(unsafe_code)]` intact | Dual-arch (`arm64` + `x86_64`) `-Wall -Wextra -Werror` `libzeus_probe.dylib` builds, live `zeus-stub` `qZeus.RecordTtd`, CI 3-OS matrix & safety audit |

## 3. Cumulative Verification Summary (`64 / 64` Host Suites Passing)

- **Cargo Checks (`cargo fmt --check`, `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`, `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`)**: `0` formatting diffs, `0` warnings across all `16` crates, and `100%` passing unit/integration tests (`#![forbid(unsafe_code)]` preserved across `crates/zeus-core/src/db/ttd_store.rs`, `crates/zeus-dynamic/src/{probe,ttd,remote_stub,devirt,unpack,trace,exception_cfg}.rs`, `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, `crates/zeus-ir/src/{mba,smt,deobf,magic_div,wasm_lift}.rs`, `crates/zeus-agent/src/verify.rs`, etc.).
- **Release Headless Verification (`zeus-headless`, `zeus-stub`, `zeus-sync`, `--no-default-features`) — `64 / 64` PASS**:
  - **M10 (`4 / 4`)**: `verify_posix_dispatch.py` (`3.82 s`), `verify_posix_extreme.py` (`3.70 s`), `verify_windows_extreme.py` (`0.79 s`), `verify_semantics.py` (all direct & indexed ARM64/x86_64/ABI/C++ checks PASS).
  - **M11 (`2 / 2`)**: `verify_m11_compiler_gauntlet.py` (`2.53 s`, `60` checks), `verify_m11_extreme.py` (`6.29 s`, `105` checks).
  - **M12 (`4 / 4`)**: `verify_m12_workspace.py` (`2.67 s`), `verify_m12_real_dsc.py` (`15.37 s`), `verify_m12_hard_cases.py` (`2.46 s`), `verify_m12_objc_swift.py` (`24.72 s`).
  - **M13 (`4 / 4`)**: `verify_m13_5_sota.py` (`9.78 s`), `verify_m13_android.py` (`0.71 s`), `verify_m13_dotnet.py` (`2.69 s`), `verify_m13_il2cpp_r2r.py` (`0.80 s`).
  - **M14 (`6 / 6`)**: `verify_m14_mba_smt.py` (`0.24 s`), `verify_m14_ollvm.py` (`2.08 s`), `verify_m14_devirt.py` (`1.15 s`), `verify_m14_unpack.py` (`2.45 s`), `verify_m14_5_sota.py` (`2.00 s`), `verify_m14_8_domination.py` (`13.69 s`).
  - **M15 (`6 / 6`)**: `verify_m15_probe_feedback.py` (`1.77 s`), `verify_m15_kernel_ttd.py` (`0.68 s`), `verify_m15_dumps_and_native.py` (`0.83 s`), `verify_m15_8_domination.py` (`2.89 s`), `verify_m15_9_sota.py` (`1.94 s`), `verify_m15_10_genius.py` (`3.18 s`).
  - **M16 (`6 / 6`)**: `verify_m16_plugins.py` (`1.10 s`), `verify_m16_5_ir_plugins.py` (`0.59 s`), `verify_m16_verify.py` (`0.56 s`), `verify_m16_5_auto_verify.py` (`0.56 s`), `verify_m16_collab.py` (`0.90 s`), `verify_m16_5_realtime_collab.py` (`0.67 s`).
  - **N1 (`4 / 4`)**: `verify_n1_compiler_idioms.py` (`0.17 s`), `verify_n1_simd_avx512_sve.py` (`0.38 s`), `verify_n1_warp_signatures.py` (`1.07 s`), `verify_n1_extreme_stripped.py` (`0.58 s`, `14.2 MiB` Peak RSS).
  - **N2 (`4 / 4`)**: `verify_n2_sleigh_upstream.py` (`0.15 s`), `verify_n2_privileged_vector_isas.py` (`0.26 s`), `verify_n2_wasm_wasi.py` (`0.12 s`), `verify_n2_extreme_footprint.py` (`0.13 s`, `10.61 MiB` reload RSS).
  - **N2.5 (`4 / 4`)**: `verify_n2_5_sleigh_decision_tree.py` (`0.10 s`), `verify_n2_5_arm_thumb_interworking.py` (`0.12 s`), `verify_n2_5_rvv_altivec_o2.py` (`0.26 s`), `verify_n2_5_wasm_simd128_linking.py` (`0.12 s`).
  - **N3 (`4 / 4`)**: `verify_n3_swift_deep.py` (`0.95 s`), `verify_n3_objc_arc_blocks.py` (`0.82 s`), `verify_n3_dsc_cross_image_graph.py` (`17.66 s`, `193.09 MiB` Peak RSS), `verify_n3_extreme_footprint.py` (`14.03 s`).
  - **N4 (`4 / 4`)**: `verify_n4_android_kotlin_r8.py` (`0.51 s`), `verify_n4_dotnet_modern_nativeaot.py` (`10.70 s`), `verify_n4_il2cpp_hardened.py` (`0.75 s`), `verify_n4_extreme_footprint.py` (`5.14 s`).
  - **N5 (`4 / 4`)**: `verify_n5_nested_vm.py` (`0.65 s`), `verify_n5_exception_antitamper.py` (`0.98 s`), `verify_n5_dense_mba_sbox.py` (`0.50 s`), `verify_n5_rebuilder_footprint.py` (`0.98 s`, `17.6 MiB` Peak RSS).
  - **N5.5 (`4 / 4`)**: `verify_n5_5_threaded_vm.py` (`0.59 s`), `verify_n5_5_ir_handler_antidebug.py` (`0.98 s`), `verify_n5_5_promba_rodata_sbox.py` (`0.60 s`), `verify_n5_5_thunk_unwind_reloc.py` (`1.00 s`, `17.7 MiB` Peak RSS).
  - **N6 (`4 / 4`)**: `verify_n6_x86_64_stalker_ttd.py` (`2.36 s`), `verify_n6_streaming_2m_ttd.py` (`1.69 s`, `26.0 MiB` Peak RSS), `verify_n6_live_introspection.py` (`1.91 s`), `verify_n6_cross_os_ci_audit.py` (`0.84 s`, `11.5 MiB` Peak RSS).
