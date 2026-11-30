# Phase N10 Verification & Benchmark Report — 1-Click Compilable-C11 Recompilation Engine (`zeus export-c` / `zeus_export_c`)

This document records the directly observed verification results for **Phase N10** on macOS arm64 (`osx-arm64`, 16 GiB RAM, Apple clang 21.0.0, `YRX_REGENERATE_MODULES_RS=false`, `-j 2`).

---

## 1. Architecture Delivered

1. **Zero-Pseudo-Intrinsic C11 & IR Lowering (`crates/zeus-ir`, `crates/zeus-types`, `crates/zeus-decompiler`)**:
   - Folded SIMD zero-splat patterns, ARM64 `ccmp` `Select`-chains, `Pl`/`Mi` against zero, `tst`/`bics` flag conditions, and normalized `Op::Phi` widths across mixed 32/64-bit register definitions (`crates/zeus-ir/src/opt.rs`, `ssa.rs`).
   - Fixed ARM64 `extr` / `ror` rotate lifting (`crates/zeus-ir/src/lift.rs`), lifted ARM64 NEON `ushr`/`sshr`/`shl`/`cmeq`/`cmgt`/`bic`/`bsl`/`bif`/`bit` (`crates/zeus-ir/src/lift/vector.rs`), and added fortified `_chk`/`__bzero` declarations (`crates/zeus-types/src/stdlib.rs`).
   - Added ABI-exact variadic format recovery across Darwin ARM64 (`sp_arg:*` stack slots + `hoz_darwin_vfmt` runtime fallback), SysV x86-64 / Linux ARM64 register+stack varargs, Win64 vararg slots, AAPCS64 `sret` (`x8`) live-in tracking (`call_graph.rs`), indirect tail-call conversion, and Mach-O chained fixup decoders (`crates/zeus-formats/src/metadata/cpp.rs`).
2. **Whole-Binary Compilable-C11 Exporter (`crates/zeus-decompiler/src/export_c.rs`, `#![forbid(unsafe_code)]`)**:
   - CLI: `zeus export-c <binary> --out <dir> [--verify-compile] [--binary-name <name>]` (also `zeus-headless export-c ...`).
   - MCP: `zeus_export_c` (39th tool in `TOOLS`; 38 exposed when opened read-only via `--project <.zeusdb>`).
   - Emits a standalone zero-dependency C11 project: `hoz_runtime.h`, `hoz_globals.h`, `hoz_globals.c` (`.rodata`/`.data`/`.bss` arenas + Mach-O chained fixups / ELF `.rela.dyn` relocations or Wasm memories/globals/tables), `hoz_imports.h`, `funcs.c`, `main.c`, `Makefile`, and `manifest.json`.

---

## 2. Phase N10 Verification Suites (`81` Total Host Suites)

All recompiled binaries below were built via `make -C <out>` / `cc -std=c11 -O2` **100% untouched** from `zeus-headless export-c` or MCP `zeus_export_c` and compared verbatim (stdout + exit code) against the stripped originals.

| Suite | Target & Scenario | Functions | Compile OK | Behavioral Parity | Export Wall (s) | Peak RSS (MiB) |
|---|---|---:|---|---|---:|---:|
| [`verify_n10_calc_verbatim_export.py`](../benchmarks/n10/verify_n10_calc_verbatim_export.py) | Stripped `-O2` ARM64 Scientific Calculator (`--eval` + stateful stdin REPL) | `12` (`4` clean, `8` assisted) | `True` (`0` edits) | `60/60` eval + `4/4` sessions | `1.371` | `45.38` |
| [`verify_n10_multi_algo_c_gauntlet.py`](../benchmarks/n10/verify_n10_multi_algo_c_gauntlet.py) | Stripped `-O2` ARM64 `lz_codec` + vectorized NEON `bit_hash` + 12-case switch `tok_eval` | `lz_codec`, `bit_hash`, `tok_eval` | `True` (`0` edits) | `60/60` (`20/20` + `20/20` + `20/20`) | `0.151`–`0.173` | `43.09` max (`43.1` / `42.6` / `42.4`) |
| [`verify_n10_rust_and_wasm_export.py`](../benchmarks/n10/verify_n10_rust_and_wasm_export.py) | Stripped Rust `#![no_std]` CLI (`mod_pow`, `collatz`, `isqrt64`, `poly_mix`) + standalone `.wasm` (`fib`, `gcd`, `.data` `mem_sum`, mutable global `bump`, `call_indirect` `dispatch`) | Rust `8`, Wasm `9` | `True` (`0` edits) | `20/20` Rust + `18/18` Wasm (vs Node.js) | `0.15` / `0.15` | `42.6` / `42.6` |
| [`verify_n10_x86_64_and_mcp_export.py`](../benchmarks/n10/verify_n10_x86_64_and_mcp_export.py) | Cross-ISA stripped `-O2` `x86_64` (Rosetta 2 vs native ARM64 C11) + `.zeusdb` MCP `zeus_export_c` | Cross-ISA + `.zeusdb` MCP | `True` (`mcp_compile_ok=True`) | `26/26` `x86_64` + `10/10` MCP | `0.16` / `0.27` | `42.3` / `42.5` |

### Regression Suites Re-Verified After N10 Changes

| Suite | Observed Output | Time (s) | Peak RSS (MiB) |
|---|---|---:|---:|
| [`verify_n9_calculator_roundtrip.py`](../benchmarks/n9/verify_n9_calculator_roundtrip.py) | `12` decompiled functions, `456` SSA lines, `60/60` eval + `4/4` sessions | `0.012` overview / `0.037` decompile_all | `19.41` |
| [`verify_n7_5_hardening.py`](../benchmarks/n7/verify_n7_5_hardening.py) | v2 package tamper rejected, persisted findings + EvidenceChain survived `.zeusdb` reopen, `register_history` bounded | `1.41` | `16.6` |

---

## 3. Honest Limitations & Scope Boundaries

- **Standard libc / POSIX imports vs. OS frameworks**: `hoz_imports.h` provides typed C11 bridge wrappers for core libc/POSIX (`stdio`, `string`, `stdlib`, `ctype`, `math`, `errno`, fortified `*_chk`, `__bzero`). Unrecognized external symbols (e.g., Objective-C runtime selectors, GUI frameworks, syscalls) emit safe 8-arg stub functions and are flagged explicitly in `manifest.json` (`unresolved_imports` / `unsupported_constructs`).
- **Instruction coverage**: Unimplemented architecture/wide-SVE instructions emit comments and still compile, while runtime execution of functions containing unimplemented instructions is incomplete unless covered in ZIR.
- **No dynamic-linker / ASLR self-relocation**: Static Mach-O chained fixups and ELF GOT/`.rela.dyn` pointers inside `.data`/`.rodata` are rewritten to C symbol addresses at export time, whereas arbitrary self-modifying code or runtime `dlopen`/`dlsym` indirections require manual stubs.
