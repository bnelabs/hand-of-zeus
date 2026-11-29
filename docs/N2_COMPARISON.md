# Phase N2: Upstream Ghidra SLEIGH Ingestion, Privileged/Vector ISA Depth & Standalone WebAssembly

**Phase N2 verification is complete (`40 / 40` host verification suites passing).** Hand of Zeus elevates its multi-ISA frontend, pure-Rust SLEIGH runtime, and WebAssembly/WASI stack across all four pillars while preserving `#![forbid(unsafe_code)]` across `crates/zeus-sleigh/src` and every new Phase N2 module ([`cache.rs`](../crates/zeus-sleigh/src/cache.rs), [`lift/ext.rs`](../crates/zeus-ir/src/lift/ext.rs), [`wasm.rs` format parser](../crates/zeus-formats/src/wasm.rs), [`wasm.rs` decoder](../crates/zeus-arch/src/wasm.rs), [`wasm_lift.rs`](../crates/zeus-ir/src/wasm_lift.rs)).

---

## 1. Pillar Summary & Architecture Additions

### Pillar 1: Upstream Ghidra SLEIGH Compatibility & `.zsla` Binary Cache
- **Multi-File Preprocessor & Upstream Syntax** ([`crates/zeus-sleigh/src/parser.rs`](../crates/zeus-sleigh/src/parser.rs), [`crates/zeus-sleigh/src/ast.rs`](../crates/zeus-sleigh/src/ast.rs), [`crates/zeus-sleigh/src/engine.rs`](../crates/zeus-sleigh/src/engine.rs)):
  - Full recursive `@include "file.sinc"` resolution (including relative paths + `include_dirs`, cycle detection, and `file:line` error diagnostics).
  - Preprocessor conditionals and expansion: `@define`, `@undef`, nested `@ifdef` / `@ifndef` / `@if defined(...)` / `@if NAME == "..."` / `@elif` / `@else` / `@endif`, and `$(NAME)` macro expansion across tokens, bit ranges, display sections, and semantic actions.
  - `define context <reg> (... noflow ...);`, `globalset(addr, field)`, `[ ctx_field = val; ]` pre-decode context actions, `define bitrange`, nested parameterized `macro name(...) { ... }` expansion, `delayslot(N)` with post-slot target resolution, multi-level `build`/`export` subconstructors, and `define pcodeop` propagation into `Op::CallOther` (`pcodeop:<name>`) in [`crates/zeus-ir/src/sleigh.rs`](../crates/zeus-ir/src/sleigh.rs) & [`crates/zeus-ir/src/ir.rs`](../crates/zeus-ir/src/ir.rs).
- **Versioned LZ4 + SHA-256 `.zsla` Binary Cache** ([`crates/zeus-sleigh/src/cache.rs`](../crates/zeus-sleigh/src/cache.rs), `#![forbid(unsafe_code)]`, + [`crates/zeus-core/src/db.rs`](../crates/zeus-core/src/db.rs), [`crates/zeus-agent/src/suite_tools.rs`](../crates/zeus-agent/src/suite_tools.rs)):
  - Deterministic binary serialization combining LZ4-compressed `SleighSpec` tables with the root `.slaspec` + transitive `@include` `.sinc` SHA-256 digest (`ZSLA_CACHE` table in `.zeusdb` plus standalone `.zsla` files), rejecting corrupted/truncated blobs and digest mismatches fail-closed.
  - Observed release latency & footprint (`zeus_sleigh_compile`): `0.11 ms` warm `.zsla` reload (`9.53 MiB` child RSS on synthetic ISA spec; `10.44 MiB` child RSS on 360-constructor stress spec compressed to `15,113` bytes, `12x` below the `128 MiB` budget).

### Pillar 2: Privileged, DSP & Vector ISA Depth (`unlifted_steps == 0`)
- **ARM Thumb-2 `IT` Blocks, Bitfields & System Instructions** ([`crates/zeus-formats/src/binary.rs`](../crates/zeus-formats/src/binary.rs), [`crates/zeus-arch/src/armv7.rs`](../crates/zeus-arch/src/armv7.rs), [`crates/zeus-ir/src/lift.rs`](../crates/zeus-ir/src/lift.rs), [`crates/zeus-ir/src/lift/ext.rs`](../crates/zeus-ir/src/lift/ext.rs)):
  - ELF `EM_ARM` loader detects Thumb-only objects (`$t` mapping symbols without `$a`, entry bit-0, or `STT_FUNC` Thumb bit-0) automatically as `Architecture::Thumb`.
  - Decodes & lifts Thumb-2 `it`/`ite`/`itt` predicated sequences (snapshotting condition `VarNode`s at the `it` instruction so flag/operand writes inside the block remain sound), `ubfx`/`sbfx`/`bfi`/`bfc`, `cbz`/`cbnz`, `tbb`/`tbh`, `mrs`/`msr`/`svc`/`cpsid`/`cpsie`.
- **PowerPC Book-E SPRs & AltiVec VMX** ([`crates/zeus-arch/specs/ppc32.slaspec`](../crates/zeus-arch/specs/ppc32.slaspec), [`crates/zeus-arch/specs/ppc64.slaspec`](../crates/zeus-arch/specs/ppc64.slaspec), [`crates/zeus-sleigh/src/engine.rs`](../crates/zeus-sleigh/src/engine.rs)):
  - Book-E `mfspr`/`mtspr` (`LR`, `CTR`, `XER`, `SRR0`/`SRR1`, `SPRG0..3`, `DEC`, `TB`, `HID0`, `IVPR`), `mfmsr`/`mtmsr`/`rfi`/`sc`/`isync`/`sync`, and 128-bit AltiVec (`lvx`, `stvx`, `vspltisw`, `vadduwm`, `vaddubm`, `vsubuwm`, `vxor`, `vand`, `vor`, `vperm`) with exact 16-byte `UserOp` output sizing.
- **RISC-V `RV64GCV` / `RVV 1.0`** ([`crates/zeus-arch/src/riscv.rs`](../crates/zeus-arch/src/riscv.rs), [`crates/zeus-dynamic/src/emu.rs`](../crates/zeus-dynamic/src/emu.rs), [`crates/zeus-agent/src/suite_tools.rs`](../crates/zeus-agent/src/suite_tools.rs)):
  - Configurable `vlen_bytes` (`16` / `32` / `64`) via `zeus_emulate`, executing `vsetvli` (including `x0` max-`vl` mode), `vle32.v`/`vse32.v`, `vadd.vx`/`vadd.vv`, `vredsum.vs`, `vmv.x.s`.
- **MIPS32 Delay-Slot Hazards & CP0, SuperH, TriCore & Xtensa** ([`crates/zeus-arch/src/mips_avr.rs`](../crates/zeus-arch/src/mips_avr.rs), [`crates/zeus-arch/specs/superh.slaspec`](../crates/zeus-arch/specs/superh.slaspec), [`crates/zeus-arch/specs/tricore.slaspec`](../crates/zeus-arch/specs/tricore.slaspec), [`crates/zeus-arch/specs/xtensa.slaspec`](../crates/zeus-arch/specs/xtensa.slaspec)):
  - MIPS `clz`, likely branch (`beql`) fallthrough/delay-slot split semantics, and `mfc0`/`mtc0`; SuperH `mac.l`/delay-slot/`trapa`; TriCore CSA `svlcx`/`rslcx`/`ret`; Xtensa register-windowed `entry`/`addi.n`/`retw.n`.

### Pillar 3: Complete Standalone `.wasm` + WASI Preview1
- **Container & Bytecode Pipeline** ([`crates/zeus-core/src/arch.rs`](../crates/zeus-core/src/arch.rs), [`crates/zeus-formats/src/wasm.rs`](../crates/zeus-formats/src/wasm.rs), [`crates/zeus-arch/src/wasm.rs`](../crates/zeus-arch/src/wasm.rs), [`crates/zeus-ir/src/wasm_lift.rs`](../crates/zeus-ir/src/wasm_lift.rs)):
  - Full WebAssembly binary section parser (sections `1..=12` + `"name"` custom section) with active data-segment file-offset preservation and fail-closed truncated-section detection (`wasm_is_truncated`).
  - Complete standalone LEB128 Wasm instruction decoder (`zeus-arch`) + structured CFG, operand-stack, local/global, bulk memory (`memory.fill`/`memory.copy`), multi-value return, `call`, and type-checked `call_indirect` lifter (`zeus-ir`, supporting both container `.wasm`/`.o` modules and raw `Architecture::Wasm` bytecode snippets).
- **WASI Preview1, Cross-References & Runtime Traps** ([`crates/zeus-types/src/stdlib.rs`](../crates/zeus-types/src/stdlib.rs), [`crates/zeus-analysis/src/analysis.rs`](../crates/zeus-analysis/src/analysis.rs), [`crates/zeus-decompiler/src/ssa_decompile.rs`](../crates/zeus-decompiler/src/ssa_decompile.rs), [`crates/zeus-dynamic/src/emu.rs`](../crates/zeus-dynamic/src/emu.rs)):
  - Built-in WASI Preview1 prototypes (`wasi_snapshot_preview1.*` / `wasi_unstable.*` / `env.*` normalization) + emulator runtime hooks (`fd_write` capturing `wasi_stdout`, `proc_exit` capturing `wasi_exit_code`, `fd_read`, `args_sizes_get`, `args_get`, `clock_time_get`, `random_get`, `environ_*`).
  - Type-filtered `call_indirect` candidate annotations in SSA decompilation and `ReferenceKind::Call` xrefs in static analysis.
  - Deterministic Wasm runtime traps verified: `call_indirect` type mismatch, linear memory out-of-bounds access, integer divide-by-zero, and `unreachable`.

---

## 2. Capability Comparison vs. Ghidra / Binary Ninja / IDA Pro

| Capability | Ghidra | Binary Ninja | IDA Pro | Hand of Zeus (Phase N2) |
|---|---|---|---|---|
| **Multi-file SLEIGH ingestion** | Native (`sleighc` C++) | Limited / external | No | Pure safe Rust (`#![forbid(unsafe_code)]`): `@include`, `@define`/`@if`, `$(MACRO)`, `context noflow`/`globalset`, `bitrange`, `delayslot`, `pcodeop` |
| **Compiled spec persistence** | `.sla` XML (slow cold load) | Custom BNIL plugins | Native plugins | LZ4 + SHA-256 `.zsla` + `.zeusdb` `ZSLA_CACHE` (`0.11 ms` warm reload, `9.53–10.44 MiB` RSS) |
| **Privileged / Vector ISA execution** | P-code emulator | High-level IL (no RVV/VMX emu) | Appcall/GDB only | Native ZIR SSA + bounded emulation (`unlifted_steps == 0` across Thumb-2 IT, PPC64 SPR/VMX, RV64GCV `VLEN=16/32`, MIPS `beql`/CP0, SH, TriCore, Xtensa) |
| **Standalone `.wasm` + WASI** | Requires plugin | External plugin | Wasm procmod (limited decomp) | Native parser + decoder + structured CFG/stack/multi-value SSA decompiler + WASI Preview1 hooks + `call_indirect`/OOB/div0/`unreachable` traps |

---

## 3. Measured Verification Results (Apple Silicon M1 Air, `release --no-default-features`)

### Phase N2 Verification Suites (`4 / 4` PASS)

| Suite | Elapsed | Observed Metrics | Key Verified Scenarios |
|---|---:|---:|---|
| [`verify_n2_sleigh_upstream.py`](../benchmarks/n2/verify_n2_sleigh_upstream.py) | `0.11 s` | `cold_ms=0.29`, `warm_zsla_ms=0.11`, `warm_db_ms=22.59`, `rss_mib=9.53` (`< 128 MiB`) | Nested `@include` + `include_dirs`, `@if`/`@elif`/`$(MACRO)`, `context noflow` vs `globalset`, `bitrange`, nested macros, `delayslot`, `pcodeop` -> `Op::CallOther`, `.zsla` & `.zeusdb` roundtrip, SHA-256 invalidation, corrupt `.zsla` & cycle fail-closed rejection |
| [`verify_n2_privileged_vector_isas.py`](../benchmarks/n2/verify_n2_privileged_vector_isas.py) | `0.23 s` | `7 / 7` ISA families, `unlifted_steps == 0` | LLVM 23 `thumbv7` IT block (`25` / `15`), `powerpc64` Book-E `SPRG0` + AltiVec VMX (`0x1357`, `00000008`x4), `riscv64` `RV64GCV` (`VLEN=128` -> `50`, `VLEN=256` -> `116`), MIPS32 `clz`/`beql`/CP0 (`99` vs `0x00FF0000`), SuperH (`42`), TriCore CSA (`0x55AA`), Xtensa windowed (`15`) |
| [`verify_n2_wasm_wasi.py`](../benchmarks/n2/verify_n2_wasm_wasi.py) | `0.07 s` | `clang_wasm_fib=55`, `multi_value=[17,4]`, `wasi_stdout='Hi!\n'`, `wasi_exit_code=7`, `traps=4/4` | Real LLVM 23 `clang --target=wasm32-wasip1 -O2 -c` object + synthetic Wasm module: structured SSA `while`/`memset`/`memcpy`/`__builtin_trap()`/indirect candidates, type-filtered `call_indirect` xrefs, multi-value `[17,4]`, bulk mem `0x41414141`, 4 traps, WASI `fd_write` + `proc_exit` |
| [`verify_n2_extreme_footprint.py`](../benchmarks/n2/verify_n2_extreme_footprint.py) | `0.08 s` | `constructors=360`, `zsla_bytes=15113`, `reload_rss_mib=10.44` (`< 128 MiB`) | 360-constructor split `.slaspec`/`.sinc` tree compiled & serialized (`15,113 B` `.zsla`), fresh-process warm reload at `10.44 MiB` RSS, fail-closed truncated `.wasm` & truncated `.zsla` checks |

### Full Host Regression Sweep (`40 / 40` Suites Passing)
- **M10 (`4 / 4`)**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_semantics.py` — all PASS.
- **M11 (`2 / 2`)**: `verify_m11_compiler_gauntlet.py` (`60/60`), `verify_m11_extreme.py` (`105/105`) — all PASS.
- **M12 (`4 / 4`)**: `verify_m12_workspace.py` (`2.54s`), `verify_m12_real_dsc.py` (`7.757s`), `verify_m12_hard_cases.py` (`2.36s`), `verify_m12_objc_swift.py` (`19.07s`) — all PASS.
- **M13 (`4 / 4`)**: `verify_m13_5_sota.py` (`8.48s`), `verify_m13_dotnet.py` (`1.35s`), `verify_m13_android.py` (`0.58s`), `verify_m13_il2cpp_r2r.py` (`0.69s`) — all PASS.
- **M14 (`6 / 6`)**: `verify_m14_mba_smt.py` (`0.17s`), `verify_m14_ollvm.py` (`2.02s`), `verify_m14_devirt.py` (`1.03s`), `verify_m14_unpack.py` (`2.34s`), `verify_m14_5_sota.py` (`1.92s`), `verify_m14_8_domination.py` (`7.25s`) — all PASS.
- **M15 (`6 / 6`)**: `verify_m15_probe_feedback.py` (`1.57s`), `verify_m15_kernel_ttd.py` (`0.42s`), `verify_m15_dumps_and_native.py` (`1.14s`), `verify_m15_8_domination.py` (`2.96s`), `verify_m15_9_sota.py` (`1.95s`), `verify_m15_10_genius.py` (`2.78s`) — all PASS.
- **M16 (`6 / 6`)**: `verify_m16_plugins.py` (`1.113s`), `verify_m16_5_ir_plugins.py` (`0.45s`), `verify_m16_verify.py` (`0.49s`), `verify_m16_5_auto_verify.py` (`0.47s`), `verify_m16_collab.py` (`0.968s`), `verify_m16_5_realtime_collab.py` (`0.70s`) — all PASS.
- **N1 (`4 / 4`)**: `verify_n1_compiler_idioms.py` (`0.10s`), `verify_n1_simd_avx512_sve.py` (`0.27s`), `verify_n1_warp_signatures.py` (`1.01s`, `100.0%` recall), `verify_n1_extreme_stripped.py` (`0.48s`, `13.7 MiB` RSS) — all PASS.
- **N2 (`4 / 4`)**: `verify_n2_sleigh_upstream.py` (`0.11s`), `verify_n2_privileged_vector_isas.py` (`0.23s`), `verify_n2_wasm_wasi.py` (`0.07s`), `verify_n2_extreme_footprint.py` (`0.08s`) — all PASS.

---

## 4. Workspace Quality & Zero-`unsafe` Audit

- `cargo fmt --check`: **0 diffs**.
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**.
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (`zeus-sleigh`: 5, `zeus-formats`: 31 + 1 fuzz, `zeus-arch`: 4 + 1 fuzz, `zeus-ir`: 42, `zeus-types`: 8, `zeus-core`: 14, `zeus-analysis`: 29, `zeus-decompiler`: 26, `zeus-dynamic`: 46, `zeus-firmware`: 14 + 1 fuzz, `zeus-android`: 2, `zeus-dotnet`: 2, `zeus-script`: 7, `zeus-ui`: 15, `zeus-agent`: 7 + 10 + 4 + 8 + 9, `zeus`: 4 + 2 + 7).
- **Zero-`unsafe` audit**: Verified `#![forbid(unsafe_code)]` and zero `unsafe` occurrences across `crates/zeus-sleigh/src/`, [`crates/zeus-ir/src/lift/ext.rs`](../crates/zeus-ir/src/lift/ext.rs), [`crates/zeus-formats/src/wasm.rs`](../crates/zeus-formats/src/wasm.rs), [`crates/zeus-arch/src/wasm.rs`](../crates/zeus-arch/src/wasm.rs), [`crates/zeus-ir/src/wasm_lift.rs`](../crates/zeus-ir/src/wasm_lift.rs), `crates/zeus-formats/src/`, `crates/zeus-android/src/`, and `crates/zeus-dotnet/src/`.

---

## 5. Honest Remaining Gaps

- **Upstream Multi-Thousand-Line Ghidra Processor Packs (`x86-64.slaspec` / `ARM8.slaspec`)**: Core upstream preprocessor directives, context flow/noflow, bitranges, nested macros, `delayslot`, `build`/`export`, `pcodeop`, and LZ4+SHA-256 `.zsla` persistence are verified on synthetic multi-file specs up to 360 constructors; compiling full unmodified upstream Ghidra `.slaspec` packs verbatim may uncover additional corner-case constructs (such as complex `with` block nesting or external P-code table extensions).
- **Mixed ARM + Thumb ELF Interworking**: Thumb-only ELFs (`$t` without `$a` or Thumb `STT_FUNC` bit-0) auto-select `Architecture::Thumb`, whereas mixed ARM+Thumb objects containing `$a` + `$t` sections default to `Architecture::Arm` at container level rather than per-function mode switching.
- **WebAssembly Post-MVP Proposals & Relocatable Object Linking Section**: Standalone MVP + multi-value + bulk memory + WASI Preview1 are decoded, decompiled, and emulated end-to-end; `v128` SIMD, GC reference instructions, Component Model canonical ABI, and ELF-style Wasm `"linking"` symbol tables inside unlinked `.o` files remain future extensions.
