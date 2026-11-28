# M14, M14.5 & M14.8 Adversarial Deobfuscation Engine (OLLVM, MBA, VM Devirtualization & SMC Unpacking)

**Phase M14 + M14.5 + M14.8 Domination Round verification is complete.** Hand of Zeus now embeds a pure-Rust, zero-`unsafe` adversarial deobfuscation, bitvector proof, trace-guided/concolic/cyclic-loop VM devirtualization, and multi-stage self-modifying code (SMC) PEB-walk/Scylla unpacking & binary reconstruction pipeline spanning [`zeus-ir`](../crates/zeus-ir/src/lib.rs), [`zeus-dynamic`](../crates/zeus-dynamic/src/lib.rs), [`zeus-formats`](../crates/zeus-formats/src/lib.rs), [`zeus-decompiler`](../crates/zeus-decompiler/src/ssa_decompile.rs), [`zeus-analysis`](../crates/zeus-analysis/src/workspace.rs), and the unified [`zeus_deobf`](../crates/zeus-agent/src/suite_tools.rs) MCP/CLI surface backed by `.zeusdb` (`redb`) persistence.

---

## 1. Pure-Rust MBA Simplifier & Embedded Bitvector SMT Solver (`crates/zeus-ir`)

- **Width-Aware Algebraic & MBA Simplifier ([`mba.rs`](../crates/zeus-ir/src/mba.rs), zero `unsafe`)**:
  - `simplify_mba_expr` / `simplify_mba_in_function` simplify 8/16/32/64-bit modulo-$2^w$ Mixed Boolean-Arithmetic expressions (`MbaExpr`, `MbaConfig`, `MbaRewriteResult`, `MbaStats`) without requiring external solvers:
    - SiMBA-style linear truth-table basis decomposition across 1–5 variables AND **M14.8 8-variable partitioned additive SiMBA** (`simba_partition_linear`), multi-template 2–3 step greedy peel (`((x ^ y) + 2*(x & y)) * 3 + ((y | z) + (y & z)) - 2*x -> x + 4*y + z`), canonical two-operand identities, and constant-mixed affine combinations.
    - GAMBA-style polynomial expansion/cancellation up to **M14.8 sparse degree-4 polynomials** (e.g., collapsing cubic `((x ^ y) + 2*(x & y))*(x*x + y*y) - x*x*x - x*y*y - y*x*x - y*y*y -> 0` in `< 1 ms` at full 64-bit) and odd-multiplier modular inverse composition (`mod_inverse_odd` collapsing invertible affine bijections mod $2^{32}$).
  - **Equivalence Guardrail & `defs` Soundness**: Every candidate rewrite is evaluated exhaustively for narrow variable counts and multi-vector corner-case tested against `eval_mba` before acceptance (`soundness` traps like non-uniform masked `(x & 1) + (y & 1)` never over-generalize), and `simplify_mba_in_function` refreshes SSA definition indices when splicing multi-instruction replacements.
  - **Speed vs. Z3**: HoZ solves full 64-bit 8-variable partitioned linear (`0.010s`), multi-template affine (`< 0.001s`), and cubic degree-3 MBA (`< 0.001s`) purely in Rust, where external Z3 `QF_BV` times out (`> 10s`) on 64-bit `(bvmul (_ bv2 64) ...)` bitblasting.
- **Embedded Pure-Rust Bitvector SMT & Optional External Z3 Adapter ([`smt.rs`](../crates/zeus-ir/src/smt.rs), zero `unsafe`)**:
  - Deterministic, strictly budgeted proof interface (`ProofResult::{ProvenTrue, ProvenFalse, Unknown}`, `ProofEngine`, `SolverConfig`, `prove_predicate`, `prove_equiv`, `find_model`) combining known-bits/interval domains, modular ring reasoning (`7*y*y - 1 != x*x` mod $2^w$), bounded CDCL bit-blasting, and an optional pluggable `/opt/homebrew/bin/z3` SMT-LIB2 adapter (`Unknown`/timeout always preserves original expressions and CFGs untouched).

---

## 2. Automated OLLVM / Tigress IR Deobfuscation Passes (`crates/zeus-ir` & `crates/zeus-decompiler`)

- **Multi-Pass IR/SSA Deobfuscator ([`deobf.rs`](../crates/zeus-ir/src/deobf.rs), zero `unsafe`; wired into [`ssa_decompile.rs`](../crates/zeus-decompiler/src/ssa_decompile.rs) & [`ssa.rs`](../crates/zeus-ir/src/ssa.rs))**:
  - **M14.8 Mem2Reg & SSA Lost-Copy Preservation**: Intra-function Mem2Reg (`promote_local_stack_slots`) promotes non-escaping callee local stack slots into SSA registers, allowing `-O0` stack-spilled OLLVM CFGs to unflatten cleanly; `preserve_clobbered_ssa_versions` materializes clobbered live ranges into SSA-trackable `__ssa_tmp_*` registers during SSA deconstruction so lost-copy overlaps (such as ARM64 `x8`/`w8` shared-register clobbers across CFF rejoins) remain 100% semantically sound; `ssa.rs` `eliminate_phis` synthesizes unique split-block addresses (`>= 0xFFFF_0000_0000_0000`) with explicit `Op::Branch` terminators and retargeted predecessors so `ZirEmulator` executes critical-edge Phi copies accurately.
  - **Control-Flow Unflattening (`deobfuscate_function`)**: Handles both optimized (`-O2`) and stack-spilled (`-O0`) cascaded dispatchers (including `-O0` scratch-register reloads inside `CBranch` cascade chains, `sw.default` trampolines, rotated loop-latch exit guards `is_rotated_latch`, backbone live-out soundness verification, XOR/relative state updates, and `Op::Select` transitions).
  - **BCF Pruning & Bounded Emulation**: Proves opaque branches and `Op::Select` (`csel`/`cmov`) guards via `smt.rs`, resolves indexed jump tables and constant indirect branches, and recovers encrypted stack strings (`ZirEmulator` with full x86/x86_64 `rol`/`ror` lifting in `lift/x86_flags.rs` and SSA-mode register isolation in `emu.rs`).

---

## 3. Trace-Guided, Concolic & Cyclic-Loop VM Devirtualization (`crates/zeus-dynamic`)

- **Execution Trace Model & Importers ([`trace.rs`](../crates/zeus-dynamic/src/trace.rs), zero `unsafe`)**:
  - Records native ZIR traces (`record_function_trace`) and imports external JSONL (`import_jsonl_trace`) or PC-list (`import_pc_list_trace`) execution traces, persisting traces (`workspace_m14_traces_v1`) and overlays (`workspace_m14_deobf_v1`) in `.zeusdb`.
- **VM Structure Detection, Concolic Explorer & M14.8 Cyclic Loop Synthesizer ([`devirt.rs`](../crates/zeus-dynamic/src/devirt.rs), zero `unsafe`)**:
  - `detect_vm_structure` identifies hot dispatchers, `vPC`, and `vSP` strides across ARM64 and x86_64 interpreters.
  - `explore_and_devirtualize` shadow-slices traces (`Op::Select` / `csel` / `cmov` aware), negates path predicates with `find_model`, and **M14.8 `try_build_virtual_loop_cfg` detects repeating bytecode handler runs to synthesize genuine cyclic `while`/`do` CFG loops with induction/loop-carried state registers** — generalizing across unseen trip counts (`n = [0, 1, 7, 15, 25]`) rather than unrolling straight-line trace slices — then emits clean structured C via [`decompile_zir_function`](../crates/zeus-decompiler/src/ssa_decompile.rs) and verifies behavioral equivalence (`unlifted_steps == 0`).

---

## 4. Importless PEB-Walk/Scylla Unpacker & Multi-Format Rebuilder (`crates/zeus-dynamic` & `crates/zeus-formats`)

- **W^X Transition Tracker & Synthetic Win64 PEB/LDR/Export Environment ([`unpack.rs`](../crates/zeus-dynamic/src/unpack.rs) & [`emu.rs`](../crates/zeus-dynamic/src/emu.rs), zero `unsafe`)**:
  - Seeds Win64 `TEB`/`PEB` (`gs:[0x60]`, `BeingDebugged = 0`, `Ldr->InMemoryOrderModuleList`) and an in-memory `KERNEL32.DLL` PE32+ Export Directory alongside synthetic loader/heap stubs (`VirtualAlloc`, `LoadLibrary{A,W}`, `GetModuleHandle{A,W}`, `GetProcAddress`, `IsDebuggerPresent`), enabling importless packers to decompress RWX payloads (e.g. LZSS/XOR/SSE2) and resolve APIs via PEB walking + ROR13 export hashing with **no `api_stubs` provided**.
  - Runs Scylla-style 8-byte aligned IAT pointer scanning over the written overlay (`overlay` + `synth_exports`) to auto-recover `(library, symbol, slot_va)` imports, Shannon entropy telemetry, recovered strings, and OEP.
- **Clean Multi-Format Binary Reconstruction ([`rebuild.rs`](../crates/zeus-formats/src/rebuild.rs), zero `unsafe`)**:
  - `select_unpack_cluster` isolates the contiguous unmapped payload cluster around `oep` (filtering out distant stack writes near `0x7FFF_...`), appending `.unpack` (PE64) or `PT_LOAD` (ELF64) plus `.idata2` PE Import Directory + refreshed `CheckSum` and `LC_MAIN`/`S_ATTR_PURE_INSTRUCTIONS` updates on Mach-O64, mounting cleanly into `Workspace` for immediate SSA decompilation across `.zeusdb` reopen.

---

## 5. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. Phase M14 + M14.5 + M14.8 Adversarial Verification Suites (`16.42s` total across all 6 suites)

1. **MBA Simplifier, Embedded SMT & Live Z3 Adapter (`benchmarks/m14/verify_m14_mba_smt.py` — `1.23s`)**:
   - Verified 8/16/32/64-bit linear MBA, quadratic polynomial cancellation (`-> 0`), 32-bit affine bijection inversion (`-> x`), `known_bits_interval`, `modular_ring`, `bit_blast_cdcl`, soundness traps, and `/opt/homebrew/bin/z3` SMT-LIB2 checking.
2. **OLLVM / Tigress Pass Suite (`benchmarks/m14/verify_m14_ollvm.py` — `2.10s`)**:
   - Real Clang `ARM64 -O2`, `ARM64 -O0`, `x86_64 -O2` Mach-O and LLVM `x86_64 ELF -O2`: CFF unflattening, BCF pruning, MBA simplification, encrypted stack-string recovery, multi-input behavioral equivalence (`unlifted_steps == 0`), and `.zeusdb` parity.
3. **Trace-Guided VM Devirtualizer Suite (`benchmarks/m14/verify_m14_devirt.py` — `0.92s`)**:
   - Real Clang `-O2` ARM64 Mach-O & LLVM `-O2` x86_64 ELF rolling-key bytecode VMs with MBA handlers and dead stores + JSONL trace import + `.zeusdb` parity.
4. **Multi-Stage SMC Unpacker & Rebuilder Suite (`benchmarks/m14/verify_m14_unpack.py` — `2.02s`)**:
   - Live 2-stage XOR SMC binaries across **x86_64 ELF**, **ARM64 ELF**, **x86_64 Win64 PE** (with `.idata2` IAT), and **ARM64 Mach-O** + mounted OEP SSA decompilation + `.zeusdb` parity.
5. **M14.5 SOTA Hardening Gauntlet (`benchmarks/m14/verify_m14_5_sota.py` — `2.07s`)**:
   - 5-variable SiMBA + constant-mixed linear + sub-expression + polynomial MBA, Clang `-O2` XOR-CFF (`csel`/rotated latch), single-seed concolic 3-way VM exploration + 6 unseen `verify_inputs` (`ARM64` & `x86_64`), and `-O2` SSE2 `pxor` SMC unpacking.
6. **M14.8 Domination Round (`benchmarks/m14/verify_m14_8_domination.py` — `8.08s`)**:
   - **Pillar 1 (Genuine LLVM 23 `-fpass-plugin` / `opt` OLLVM Pass Plugin `libhoz_ollvm_plugin.dylib`)**: Real LLVM NewPM IR MBA + BCF (`7*y*y - 1 == x*x`) + `DemoteRegToStack` + XOR CFF compiled at **`-O2` ARM64 Mach-O**, **`-O2` x86_64 ELF**, and **`-O0` ARM64 Mach-O** (`all_equivalent == true`, `cff_dispatchers_removed >= 1`, `opaque_branches_pruned >= 1`, `.zeusdb` parity).
   - **Pillar 2 (Hard 64-bit MBA & Z3 Cross-Check)**: 8-var partitioned additive (`0.010s`), multi-template greedy peel (`< 0.001s`), and cubic degree-3 sparse polynomial (`< 0.001s` -> `0`) at 64-bit in pure Rust + edge/randomized 64-bit verification + Z3 `QF_BV` theorem proofs (`64`-bit shifts, `4`-bit multi-tpl `0.021s`, `8`-bit cubic `1.929s`; monolithic `64`-bit Z3 `QF_BV` bitblast times out at `>10s`).
   - **Pillar 3 (Cyclic Loop Bytecode VM Devirtualization)**: Compiled `ARM64 Mach-O` & `x86_64 ELF` looping VMs recovered into genuine cyclic `while`/`do`/`for` loops in C, passing all **5 unseen trip counts `n = [0, 1, 7, 15, 25]`** (`all_equivalent == true`, `unlifted_steps == 0`) + `.zeusdb` parity.
   - **Pillar 4 (Hostile Importless Win64 PEB+ROR13+LZSS+Scylla)**: Zero `api_stubs` supplied; unpacks RWX LZSS buffer via emulated `PEB.BeingDebugged == 0`, `Ldr` walk, `KERNEL32.DLL` ROR13 export resolution, auto-recovers `("user32.dll", "MessageBoxA")` & `("user32.dll", "wsprintfA")` via Scylla IAT scan, rebuilds valid PE64 with `.unpack` + `.idata2` + `CheckSum`, mounts OEP, decompiles cleanly, and matches across `.zeusdb` save/reopen (`(7 * 13) ^ 0x55AA == 0x55F1`).

### B. Workspace Quality, Zero-`unsafe` Audit & M10–M13.5 Regression Sweep

- `cargo fmt --check`: **0 diffs**
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (including `37` in `zeus-ir`, `26+1` in `zeus-formats`, `24` + `5` unsandboxed loopback `gdb_rsp` tests in `zeus-dynamic`).
- **Zero-`unsafe` check**: Verified clean (only `#![forbid(unsafe_code)]` declarations and comments) across `crates/zeus-ir/src/{smt,mba,deobf,structured}.rs`, `crates/zeus-dynamic/src/{trace,devirt,unpack}.rs`, `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, and `crates/zeus-dotnet/src`.
- **M13 / M13.5 suites**: `verify_m13_5_sota.py` (**14.33s**), `verify_m13_dotnet.py` (**3.67s**), `verify_m13_android.py` (**0.56s**), `verify_m13_il2cpp_r2r.py` (**0.61s**) — **all passed**.
- **M12 suites**: `verify_m12_workspace.py` (**5/5, 2.26s**), `verify_m12_real_dsc.py` (**13.465s**, reopen **4.968s**, 4,115 images / 81 subcaches), `verify_m12_hard_cases.py` (**4/4, 2.22s**), `verify_m12_objc_swift.py` (**3/3, 25.30s** with `CLANG_MODULE_CACHE_PATH=/tmp/zeus-modcache`) — **all passed**.
- **M11 suites**: `verify_m11_compiler_gauntlet.py` (**60/60**), `verify_m11_extreme.py` (**105/105**) — **all passed**.
- **M10 suites**: `verify_posix_dispatch.py` (`11+11+11+8+8+8`), `verify_posix_extreme.py` (`8+8+8+4+4+4`), `verify_windows_extreme.py` (`6+6`), and `verify_semantics.py` — **all passed**.
  - *Honest Baseline Note on `verify_windows_access.py`*: Not runnable cleanly on this host because `windows-dispatch.exe` from the M10 Windows guest run is absent on disk and `/private/tmp/hoz-m10-access.yTP7749a/fixtures/windows-access.exe` is an incomplete diagnostic fixture that also fails the pre-M14 `zeus-before` binary (`Exited: 2` after 79 steps).

---

## 6. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M14 + M14.5 + M14.8) | Binary Ninja / IDA + D-810 / Goomba | Triton / Miasm / angr | VMProtect / Themida Manual Stack |
|---|---|---|---|---|
| **Built-in Integrated Workflow** | Single MCP/headless tool (`zeus_deobf`) running `trace/concolic -> taint -> lift -> Mem2Reg/MBA/SMT/OLLVM -> cyclic C -> PEB/Scylla unpack -> .zeusdb` | IDA requires external plugins (D-810, Goomba, HRTng); Binja requires HLIL scripts | Scripted Python libraries requiring custom loaders, lifters, and glue code | Requires chaining IDA + Scylla + VTIL/NoVmp/custom Triton scripts |
| **Pure-Rust Zero-Solver Core** | 100% safe Rust SiMBA (up to 8-var partitioned) + multi-template peel + degree-4 poly MBA + ring/CDCL solver (`<= 10 ms` on 64-bit MBA where Z3 times out), optional Z3 adapter | D-810 relies on IDA microcode rules; Goomba ships Z3 C++ bindings | Triton embeds Z3/Bitwuzla C++; Miasm embeds Python + Z3 | Heavily depends on Z3/LLVM C++ toolchains |
| **OLLVM Unflattening & BCF** | Real LLVM-23 `-O2` & `-O0` CFF unflattening (Mem2Reg + lost-copy SSA preservation + scratch-cascade + XOR/relative CFF), `Op::Select` & `CBranch` BCF pruning | Mature community plugins (D-810, HexRaysDeob) cover many OLLVM passes + interactive IR edits | Strong symbolic exploration (Triton/angr), slower & requires scripting CFF reconstruction | N/A |
| **Trace/Concolic & Cyclic VM Devirt** | Single-seed concolic `explore_and_devirtualize` + cyclic `while`/`do` loop synthesis (`try_build_virtual_loop_cfg`) generalizing across unseen trip counts (`n=[0..25]`) | Manual lifting/scripting | Triton taint + slicing scales to massive traces if scripted | VTIL excels on native x64 VMProtect IL optimization once traces are captured |
| **SMC Unpacking & Import Recovery** | W^X tracker + Win64 `TEB`/`PEB`/`LDR`/`KERNEL32` export dir + Scylla IAT pointer scan (`No api_stubs`) + cluster-isolated `.unpack` / `.idata2` / `CheckSum` rebuild + live mount | Requires external Scylla / x64dbg / Unicorn dumps before importing into IDA/Binja | Unicorn/Qiling scripting for emulation, no persistent DB/rebuilder | Scylla / TitanHide / live kernel debugger for anti-debug targets |

### Known Remaining Gaps (Honest Scope Boundaries — No Sugarcoating)
1. **Arbitrary High-Degree Non-Sparse Multivariate Polynomials & 9+ Variable Entangled MBA**: Partitioned linear SiMBA handles up to 8 variables, and sparse polynomial cancellation handles up to degree-4 expressions; dense non-partitionable 9+ variable nonlinear MBA or exotic cryptographic S-boxes still return simplified sub-terms or preserve original nodes conservatively.
2. **Deep Commercial VMProtect 3.x / Themida / Denuvo Native Layers**: While M14.8 covers concolic 3-path VMs and single-loop cyclic VM CFG synthesis + Win64 `PEB`/`LDR`/ROR13 importless packers, production commercial protectors with nested virtualizers, multi-threaded VM integrity checks, syscall/veh obfuscation, or undocumented NT/Win32 kernel callbacks beyond synthetic stubs still rely on importing host/hardware traces (`trace_import` from Intel PT / TTD / GDB).
3. **PE64 Import Thunk Relocation vs. New IAT Descriptor**: `rebuild_pe64` appends a clean mountable `.idata2` Import Directory + `.unpack` code section and updates `CheckSum`; if unpacked OEP code references absolute hardcoded IAT slots (`RUNTIME_IAT[i]`) via PC-relative `.data` pointers rather than PE loader-patched thunks, `rebuilt` exposes clean `user32.dll!*` symbols and descriptors in `.idata2` without rewriting PC-relative code operands in `.unpack` unless slot addresses align.
