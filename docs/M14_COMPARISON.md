# M14 & M14.5 Adversarial Deobfuscation Engine (OLLVM, MBA, VM Devirtualization & SMC Unpacking)

**Phase M14 + M14.5 milestone verification is complete.** Hand of Zeus now embeds a pure-Rust, zero-`unsafe` adversarial deobfuscation, bitvector proof, trace-guided/concolic VM devirtualization, and multi-stage self-modifying code (SMC) unpacking & binary reconstruction pipeline spanning [`zeus-ir`](../crates/zeus-ir/src/lib.rs), [`zeus-dynamic`](../crates/zeus-dynamic/src/lib.rs), [`zeus-formats`](../crates/zeus-formats/src/lib.rs), [`zeus-decompiler`](../crates/zeus-decompiler/src/ssa_decompile.rs), [`zeus-analysis`](../crates/zeus-analysis/src/workspace.rs), and the unified [`zeus_deobf`](../crates/zeus-agent/src/suite_tools.rs) MCP/CLI surface backed by `.zeusdb` (`redb`) persistence.

---

## 1. Pure-Rust MBA Simplifier & Embedded Bitvector SMT Solver (`crates/zeus-ir`)

- **Width-Aware Algebraic & MBA Simplifier ([`mba.rs`](../crates/zeus-ir/src/mba.rs), zero `unsafe`)**:
  - `simplify_mba_expr` / `simplify_mba_in_function` simplify 8/16/32/64-bit modulo-$2^w$ Mixed Boolean-Arithmetic expressions (`MbaExpr`, `MbaConfig`, `MbaRewriteResult`, `MbaStats`) without requiring external solvers:
    - SiMBA-style linear truth-table basis decomposition across 1–5 variables (handling both canonical two-operand identities like `(x ^ y) + 2*(x & y) -> x + y`, `2*(x | y) - (x ^ y) -> x + y`, constant-mixed affine combinations, and larger 5-variable sub-expression decompositions).
    - GAMBA-style polynomial expansion/cancellation (e.g., collapsing `(x + y)*(x + y) - x*x - y*y - 2*x*y -> 0`) and odd-multiplier modular inverse composition (`mod_inverse_odd` collapsing invertible affine bijections such as `((3*x + 5) * 2863311531) - 1431655767 -> x` mod $2^{32}$).
  - **Equivalence Guardrail**: Every candidate rewrite is evaluated exhaustively for narrow variable counts and multi-vector corner-case tested against `eval_mba` before acceptance (`soundness` traps like non-uniform masked `(x & 1) + (y & 1)` never over-generalize).
- **Embedded Pure-Rust Bitvector SMT & Optional External Z3 Adapter ([`smt.rs`](../crates/zeus-ir/src/smt.rs), zero `unsafe`)**:
  - Deterministic, strictly budgeted proof interface (`ProofResult::{ProvenTrue, ProvenFalse, Unknown}`, `ProofEngine`, `SolverConfig`, `prove_predicate`, `prove_equiv`, `find_model`) combining:
    - Known-bits & interval abstract domains,
    - Modular/number-theoretic ring reasoning (proving non-trivial opaque predicates such as `7*y*y - 1 != x*x` mod $2^w$ in constant time),
    - Bounded pure-Rust CDCL bit-blasting (`find_model` used directly by concolic VM branch exploration).
  - **Pluggable SMT-LIB2 Adapter**: Configurable `smt_solver` binary path (verified live against `/opt/homebrew/bin/z3`) for nonlinear/wide-width theorem checking when explicitly supplied; `Unknown`/timeout results always preserve the original expression and CFG untouched.

---

## 2. Automated OLLVM / Tigress IR Deobfuscation Passes (`crates/zeus-ir` & `crates/zeus-decompiler`)

- **Multi-Pass IR/SSA Deobfuscator ([`deobf.rs`](../crates/zeus-ir/src/deobf.rs), zero `unsafe`; wired into [`ssa_decompile.rs`](../crates/zeus-decompiler/src/ssa_decompile.rs))**:
  - **Control-Flow Unflattening (`deobfuscate_function`)**: Identifies dispatcher switch/state variables, rotated loop-latch exit guards (`is_rotated_latch`), multi-block default-cascade `CBranch` backbones (`is_pure_dispatcher_block`), copy-propagated Phi nodes across rejoin blocks (`Op::Copy | ZExt | Trunc`), and hoisted loop-invariant or XOR-encoded state updates (`resolve_disp_const_ssa` + `Op::Select` arms), rebuilding direct edges and eliminating dispatcher scaffolding (`cff_dispatchers_removed`).
  - **Bogus Control Flow & Opaque Predicate Pruning**: Feeds path assumptions and branch conditions through [`smt.rs`](../crates/zeus-ir/src/smt.rs), pruning proven-dead blocks (`opaque_branches_pruned`) while leaving unprovable branches intact.
  - **MBA Pass & Bounded ZIR String/Indirect Target Recovery**: Applies `simplify_mba_in_function` in SSA alongside optional bounded `ZirEmulator` execution in `zeus_deobf` (`deobfuscate`) to recover runtime-decrypted stack/encrypted strings and indirect jump targets into `DeobfReport` and decompiler views.

---

## 3. Trace-Guided & Concolic VM Devirtualization Pipeline (`crates/zeus-dynamic`)

- **Execution Trace Model & Importers ([`trace.rs`](../crates/zeus-dynamic/src/trace.rs), zero `unsafe`)**:
  - Records native ZIR traces (`record_function_trace`) and imports external JSONL (`import_jsonl_trace`) or PC-list (`import_pc_list_trace`) execution traces alongside `analyze_trace_hotspots`.
  - Persists traces (`WORKSPACE_TRACES_KEY = "workspace_m14_traces_v1"`) and deobfuscation/devirtualization overlays (`WORKSPACE_DEOBF_KEY = "workspace_m14_deobf_v1"`) inside `.zeusdb` (`redb`) via [`workspace.rs`](../crates/zeus-analysis/src/workspace.rs).
- **VM Structure Detection, Backward Taint Slicing & M14.5 Concolic Explorer ([`devirt.rs`](../crates/zeus-dynamic/src/devirt.rs), zero `unsafe`)**:
  - `detect_vm_structure` discovers hot dispatcher loops, virtual PC (`vPC`), and virtual SP (`vSP`) stride patterns across ARM64 and x86_64 interpreters.
  - `devirtualize_from_traces_verified` and M14.5 `explore_and_devirtualize` shadow-slice dynamic traces (`Op::Select` / `csel` / `cmov` branchless updates included, with width-masked sub-register reads), automatically negate path constraints via `find_model` (up to `max_paths`) from even a **single concrete seed**, lift surviving handler slices into compact `ZirFunction` CFGs, run `deobfuscate_function` + MBA simplification + dead-store/flag elimination, emit clean structured C via [`decompile_zir_function`](../crates/zeus-decompiler/src/ssa_decompile.rs), and cross-check semantic equivalence against held-out concrete `verify_inputs` on the original obfuscated binary.

---

## 4. Self-Modifying / Packed Binary Unpacker & Multi-Format Rebuilder (`crates/zeus-dynamic` & `crates/zeus-formats`)

- **W^X Transition Tracker & Memory Timeline Unpacker ([`unpack.rs`](../crates/zeus-dynamic/src/unpack.rs), zero `unsafe`)**:
  - `unpack_binary_via_emu` executes packed/SMC stubs inside `ZirEmulator` (including x86_64 SSE2 vectorized decryptors and ARM64 NEON/scalar loops with `unlifted_steps == 0`), capturing `WxTransition` events, multi-stage `MemoryTimelineSnapshot`s, `pre_unpack_entropy` / `post_unpack_entropy` (Shannon entropy telemetry), stack/heap `recovered_strings`, recovered API call sites, and Original Entry Point (`oep`).
- **Clean Multi-Format Binary Reconstruction ([`rebuild.rs`](../crates/zeus-formats/src/rebuild.rs), zero `unsafe`)**:
  - `rebuild_unpacked_binary` produces clean, mountable ELF64 (`SHF_EXECINSTR` applied to OEP `SHT_PROGBITS` + updated entry), Win64 PE (synthesized `.idata2` IAT directory/thunks + refreshed PE `CheckSum`), and ARM64 Mach-O64 (`LC_MAIN` entry offset recomputed relative to `__TEXT`, `S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`, plus structural code signature handling).
  - Integrated directly into `zeus_deobf` (`action = "unpack"`, `mount: true`) so reconstructed binaries immediately mount into `Workspace` and decompile/verify cleanly across `.zeusdb` save/reopen.

---

## 5. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. Phase M14 & M14.5 Adversarial Verification Suites (`6.81s` total across all 5 suites)

1. **MBA Simplifier, Embedded SMT & Live Z3 Adapter (`benchmarks/m14/verify_m14_mba_smt.py` — `0.18s`)**:
   - Verified 8/16/32/64-bit linear MBA (`(x ^ y) + 2*(x & y)`, `(x | y) + (x & y)`, `2*(x | y) - (x ^ y)`, `(x & ~y) + (~x & y)`), polynomial quadratic cancellation (`-> 0`), 32-bit affine bijection inversion (`-> x`), `known_bits_interval`, `modular_ring` (`7*y*y - 1 != x*x`), `bit_blast_cdcl`, soundness traps (`(x & 1) + (y & 1)` untouched), and `/opt/homebrew/bin/z3` SMT-LIB2 equivalence checking.
2. **OLLVM / Tigress Pass Suite (`benchmarks/m14/verify_m14_ollvm.py` — `1.82s`)**:
   - Compiled live with Apple Clang (`ARM64 -O2`, `ARM64 -O0`, `x86_64 -O2`) and LLVM Clang + `ld.lld` (`x86_64 ELF -O2`).
   - Verified CFF unflattening (`cff_dispatchers_removed`), bogus control-flow pruning (`opaque_branches_pruned`), MBA simplification, XOR stack-string decryption via `ZirEmulator` (`unlifted_steps == 0`), multi-input semantic equivalence, and `.zeusdb` save/reopen parity.
3. **Trace-Guided VM Devirtualizer Suite (`benchmarks/m14/verify_m14_devirt.py` — `0.98s`)**:
   - Live Clang `-O2` ARM64 Mach-O & LLVM `-O2` x86_64 ELF rolling-key bytecode VMs with MBA handlers and dead stores; verified `trace_record`, JSONL `trace_import`, `devirt` CFG merge + clean structured C emission + `all_equivalent == true` (`unlifted_steps == 0`), and `.zeusdb` parity.
4. **Multi-Stage SMC Unpacker & Rebuilder Suite (`benchmarks/m14/verify_m14_unpack.py` — `2.10s`)**:
   - Live 2-stage XOR SMC binaries across **x86_64 ELF**, **ARM64 ELF**, **x86_64 Win64 PE** (with API stub -> rebuilt `.idata2` IAT), and **ARM64 Mach-O**; verified `stages >= 2`, `unlifted_steps == 0`, OEP detection, rebuilt format mounting, OEP SSA decompilation, and `.zeusdb` parity.
5. **M14.5 SOTA Hardening Gauntlet (`benchmarks/m14/verify_m14_5_sota.py` — `1.73s`)**:
   - 5-variable SiMBA + constant-mixed linear + sub-expression + polynomial MBA in pure Rust.
   - Real Clang `-O2` XOR-encoded state-transition CFF (ARM64 Mach-O & x86_64 ELF, including `csel`/loop-rotated latch guards): `cff_dispatchers_removed >= 1` + behavioral equivalence.
   - Single-seed SMT concolic VM exploration (`auto_explore: true`, `max_paths: 8`) on a compiled 3-way custom bytecode VM (`a > b`, `a == b`, `a < b`), discovering all 3 paths from 1 input and passing **6 held-out unseen `verify_inputs`** (`all_equivalent == true`, `unlifted_steps == 0`) on ARM64 Mach-O and x86_64 ELF.
   - Auto-vectorized (`-O2` SSE2 `pxor`) 2-stage SMC packer unpacking with `pre_unpack_entropy` / `post_unpack_entropy` telemetry, recovered strings, OEP mount, and `.zeusdb` parity.

### B. Workspace Quality, Zero-`unsafe` Audit & M10–M13.5 Regression Sweep

- `cargo fmt --check`: **0 diffs**
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (all workspace + loopback `gdb_rsp` tests pass; loopback `gdb_rsp` tests require unsandboxed execution on macOS host).
- **Zero-`unsafe` check**: Verified clean (only `#![forbid(unsafe_code)]` declarations and comments) across `crates/zeus-ir/src/{smt,mba,deobf,structured}.rs`, `crates/zeus-dynamic/src/{trace,devirt,unpack}.rs`, `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, and `crates/zeus-dotnet/src`.
- **M13 / M13.5 suites**: `verify_m13_5_sota.py` (**9.61s**), `verify_m13_dotnet.py` (**3.54s**), `verify_m13_android.py` (**0.84s**), `verify_m13_il2cpp_r2r.py` (**1.04s**) — **all passed**.
- **M12 suites**: `verify_m12_workspace.py` (**5/5, 3.01s**), `verify_m12_real_dsc.py` (**20.107s**, reopen **8.272s**, 4,115 images / 81 subcaches — note a cold-cache first run hit 3.417s on Foundation before warming to 1.405s), `verify_m12_hard_cases.py` (**4/4, 3.44s**), `verify_m12_objc_swift.py` (**3/3, 52.98s** with `CLANG_MODULE_CACHE_PATH=/tmp/zeus-modcache`) — **all passed**.
- **M11 suites**: `verify_m11_compiler_gauntlet.py` (**60/60**), `verify_m11_extreme.py` (**105/105**) — **all passed**.
- **M10 suites**: `verify_posix_dispatch.py` (`11+11+11+8+8+8`), `verify_posix_extreme.py` (`8+8+8+4+4+4`), `verify_windows_extreme.py` (`6+6`), and `verify_semantics.py` (`26+26, 33+33, 56+56, 27+27, 26+26, 8+8, 3+3, libzstd 3+3, liblz4 4+4`) — **all passed**.
  - *Honest Baseline Note on `verify_windows_access.py`*: Not runnable cleanly on this host because `windows-dispatch.exe` from the M10 Windows guest run is absent on disk and `/private/tmp/hoz-m10-access.yTP7749a/fixtures/windows-access.exe` is an incomplete diagnostic fixture that also fails the pre-M14 `zeus-before` binary (`Exited: 2` after 79 steps).

---

## 6. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M14 + M14.5) | Binary Ninja / IDA + D-810 / Goomba | Triton / Miasm / angr | VMProtect / Themida Manual Stack |
|---|---|---|---|---|
| **Built-in Integrated Workflow** | Single MCP/headless tool (`zeus_deobf`) running `trace/concolic -> taint -> lift -> MBA/SMT/OLLVM -> C -> rebuild` and persisting in `.zeusdb` | IDA requires external plugins (Hex-Rays microcode D-810, Goomba, HRTng); Binja requires WARP/custom HLIL plugins | Scripted Python libraries requiring custom loaders, lifters, and glue code | Requires chaining IDA + Scylla + VTIL/NoVmp/custom Triton scripts |
| **Pure-Rust Zero-Solver Core** | 100% safe Rust SiMBA/GAMBA + known-bits/modular/CDCL bitvector solver with optional Z3 adapter (`0` runtime Python/C++ deps) | D-810 relies on IDA microcode rules; Goomba ships Z3 C++ bindings (`msynth`/Goomba) | Triton embeds Z3/Bitwuzla C++; Miasm embeds Python + Z3 | Heavily depends on Z3/LLVM C++ toolchains |
| **OLLVM Unflattening & BCF** | SSA CFF unflattening with rotated-latch guards, `Op::Select` arms, XOR-encoded state transitions, and SMT-checked BCF pruning | Mature community plugins (D-810, HexRaysDeob) handle many compiler/OLLVM variants, plus interactive Graph patching | Strong symbolic path exploration (Triton/angr), slower & requires scripting CFF reconstruction | N/A |
| **Trace/Concolic VM Devirtualization** | Single-seed concolic `explore_and_devirtualize` (`csel`/`cmov`-aware), rolling-key handler slicing, C output, held-out `verify_inputs` parity | Manual lifting/scripting | Triton dynamic taint + symbolic slicing handles huge traces well if scripted | VTIL excels on native x64 VMProtect IL optimization once traces are captured |
| **SMC Unpacking & Rebuilding** | Multi-stage W^X tracking + entropy telemetry + clean ELF64 / PE64 (`.idata2`) / Mach-O64 reconstruction + live workspace mount | Requires external Scylla / x64dbg / Unicorn dumps before importing into IDA/Binja | Unicorn/Qiling scripting for emulation, no unified persistent project format | Scylla / TitanHide / live Windows kernel debugger for anti-debug targets |

### Known Remaining Gaps (No Sugarcoating)
1. **Complex / Nonlinear MBA Beyond 5 Variables**: Pure-Rust SiMBA handles up to 5 variables and standard algebraic/polynomial/affine patterns deterministically (`0.18s` across the suite); deeply nested nonlinear MBA expressions across 6+ variables or non-standard ring identities still require enabling the optional external SMT-LIB2 `/opt/homebrew/bin/z3` solver and heavier rewriting rules.
2. **`-O0` Stack-Spilled OLLVM CFGs**: At `-O0`, Clang often spills the CFF state variable and intermediate predicates to stack slots on every iteration instead of keeping SSA registers or `csel`. Without full intra-dispatcher stack-slot store-to-load forwarding in [`deobf.rs`](../crates/zeus-ir/src/deobf.rs), register/SSA unflattening targets optimized (`-O1`/`-O2`/`-Os`) CFF and direct SSA dispatchers cleanly while leaving arbitrary `-O0` stack-spilled switches only partially simplified.
3. **Hardened Commercial VM Protections**: While `explore_and_devirtualize` handles multi-path rolling-key, MBA-hardened, and `csel`/`cmov` branchless custom bytecode VMs from a single seed + external JSONL traces, full production VMProtect 3.x / Themida / Denuvo features—such as nested VM layers, obfuscated SEH/veh anti-debug/RDTSC checks, multi-threaded VM dispatch, or mutated/inlined Windows kernel imports—exceed what single-process ZIR emulation recovers unaided and rely on importing external PT/TTD traces (`trace_import`).
4. **Arbitrary Windows PE Import Recovery During Unpacking**: `rebuild_unpacked_binary` reconstructs clean `.idata2` PE import tables from statically linked or emulated API stubs, and `ZirEmulator` covers core Win64/POSIX stubs; wild packers dynamically walking `PEB->Ldr`, resolving dozens of unmodeled NT/Win32 APIs, or patching heap JIT allocators still need additional stub coverage or live memory-dump imports.
