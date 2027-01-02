<p align="center"><img src="assets/hoz-monogram.jpg" alt="HoZ — Hand of Zeus" width="240"></p>

# Changelog

Notable changes to **Hand of Zeus (`HoZ`)** are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.6.0-rc.2] - 2027-01-02

Release candidate addressing 23 reported issues (`#51`–`#73`) across RISC-V/WebAssembly/ARMv7/x86-64-v3/AArch64 lifting and decompilation, C++/Rust ABI recovery and demangling, `certify` C11 codegen and pointer/destructor comparisons, dynamic analysis (`devirt`, `taint`, `unpack`, `solve`), IoT SquashFS symlink sanitization, Linux multi-thread `ptrace` debugging in `zeus-stub`, and QEMU `target.xml` register descriptions.

### Added
- **WebAssembly SIMD128 helpers & `wasmi` SIMD (`zeus-decompiler`, `zeus-agent`, `#52`, `#70`):** Added C11 SIMD128 runtime helpers for `export-c` and enabled `wasmi` `features = ["simd"]` so SIMD128 modules compile cleanly inside the `wasmi` oracle. Unsupported SIMD128 lowering in `certify`'s scalar C11 harness is reported honestly as `unchecked` (`wasm_simd_unsupported_in_certify_c_harness`).
- **Expanded multi-ISA lifting (`zeus-arch`, `zeus-ir`, `#69`):** Added x86-64-v3 BMI1/BMI2, scalar AVX FP (`vmovss`/`vmovsd` and arithmetic/compare/convert), SSE4.1/AVX2 `pextr*`/`pinsr*`, and `vextracti128`/`vinserti128`/`vextractf128`/`vinsertf128`; AArch64 `mrs` (`cntvct_el0`, `cntfrq_el0`, `tpidr_el0`/`tpidrro_el0`, `sysreg_*`) and `frint*`; RV32C/RV64C compressed FP loads/stores; and RISC-V `Zbs` (`bset`/`bclr`/`binv`/`bext`).
- **C++ Itanium/Rust symbol demangling (`zeus-agent`, `#71`):** Demangled Itanium C++ (`_Z*`) and Rust symbol names (including `@plt` suffixes) across `sweep` and `decompile_ssa` output.
- **Portable C11 bit-count helpers (`zeus-agent`, `#56`):** Added strict ISO C11 `lzcount`, `tzcount`, and `popcount` helpers in `C_CAND_PREAMBLE`.
- **Linux multi-thread `ptrace` support (`zeus-stub`, `#65`):** Enabled `PTRACE_O_TRACECLONE` with per-thread all-stop state, `SIGSTOP` accounting for clone/`tgkill` races, per-TID register read/write, `qfThreadInfo`/`T<tid>`/`qC`/`qOffsets` RSP handlers, and full child/worker reaping.

### Changed
- **Release footprint:** `zeus-headless` (`--no-default-features`) is `38,980,656 B` (`37.17 MiB`), `zeus-sync` is `972,648 B`, `zeus-stub` is `896,928 B`, and `zeus` is `52,337,560 B` (`49.91 MiB`). Workspace suite: `1274 passed; 0 failed; 1 ignored` (`67` test suites).
- **Honest `certify` destructor & TLS pointer checks (`zeus-agent`, `#67`):** Void C++ destructors (`_Z*D0Ev`/`D1Ev`/`D2Ev`, `::~`) compare observable memory hash and trap parity without stale caller-saved `rax`; ASLR TLS pointer returns are tagged `unchecked` (`aslr_pointer_return`) when only pointer bases differ.
- **Documentation alignment (`docs/LIMITS.md`):** Updated release binary sizes and documented Linux `PTRACE_O_TRACECLONE`, IoT symlink traversal rejection, and Wasm SIMD128 scope.

### Fixed
- **RISC-V `c.lui` shift (`zeus-arch`, `#51`):** Fixed `c.lui` immediate shifting from 24 bits to 12 bits (`libstbi_riscv64.so` `stbi__bitreverse16` agrees `20/20` under `qemu_riscv64`).
- **WebAssembly `f64` typing & `br_table` wrapping (`zeus-ir`, `zeus-decompiler`, `zeus-agent`, `#53`, `#57`):** Preserved `double` typing across `f64` ops, `reinterpret`, and `trunc_sat`; fixed wrapped `u32` `br_table` dispatch offsets; and honestly reported `wasm_fuel_exhausted` on `wasmi` `OutOfFuel` edge vectors.
- **Rust `&dyn Trait` fat-pointer slots (`zeus-ir`, `zeus-decompiler`, `#54`):** Preserved distinct fat-pointer stack slots and call arguments instead of collapsing fields onto a single slot.
- **ARMv7 Thumb-2 discovery, Cortex-M7 ELF & `zeus_emulate` honesty (`zeus-arch`, `zeus-analysis`, `zeus-decompiler`, `zeus-dynamic`, `#55`, `#62`, `#63`):** Enabled full discovery for `Arm`/`Thumb` ELFs `<= 1 MiB` on sweep, decoded 4-byte Thumb-2 NEON instructions linearly, fixed `pop.w {pc}` and `fcmp` folds, emitted `arm_*` helper names and Cortex-M MMIO labels, and validated Thumb entry decoding in `zeus_emulate`.
- **`certify` 32-bit `armhf` `-Wint-conversion` (`zeus-decompiler`, `#56`):** Wrapped unary `*ident` dereferences on non-pointer scalar locals (including after scalar C casts) in `*(uint8_t *)(uintptr_t)ident` (`libstbi_armhf.so` `compile_failed: 2 -> 0`).
- **Dynamic suite: `devirt`, `taint`, `unpack`, `solve` (`zeus-dynamic`, `zeus-agent`, `#58`, `#59`, `#60`, `#61`):** Honored caller `timeout_ms` inside `devirt` and shadow slicing; supported instruction-VA and `VA:reg` taint source seeding in `analyze_taint`; verified `mmap`+`mprotect` W^X self-unpacking without `SIGSEGV`; and added `Op::InsertBits`, parallel `Phi` snapshots, concrete BV/predicate folding, and single-successor fallthrough handling in `sym_solve` (raising per-block visit limit `4 -> 16`).
- **IoT/SquashFS symlink traversal sanitization (`zeus-firmware`, `#64`):** Rejected absolute, rooted, drive-prefixed, NUL, and root-escaping symlinks during extraction, recorded `warnings`/`rejected_symlinks` in `IotUnpackReport`, guarded against dangling symlinks with `symlink_metadata()`, and refused to overwrite existing symlinks with regular files.
- **QEMU `target.xml` register descriptions (`zeus-stub`, `#66`):** Advertised `qXfer:features:read+`, expanded `<xi:include href="..."/>` annexes recursively (with DTD parsing enabled), and matched `rip`/`eip`/`pc`/`r15` case-insensitively across `aarch64`, `riscv64`, and 32-bit `armhf`.
- **C++ LSDA/RTTI, PIC jump tables & SysV `xmm0` params (`zeus-formats`, `zeus-analysis`, `zeus-ir`, `zeus-decompiler`, `#68`, `#72`, `#73`):** Recovered `.gcc_except_table` LSDA / `.cold` landing pads and extern GOT globals, handled GCC `-fPIC` relative jump tables with cold defaults and compact AArch64/RISC-V switches, raised `abs_targets` cap `64 -> 256`, and inferred SysV `xmm0` FP parameters.

---

## [0.6.0-rc.1] - 2027-01-01

Release candidate fixing Linux live `ptrace` debugging, Thumb-2 signed bitfield extraction and post-indexed load writeback, honest deobfuscation equivalence reporting and bounded deadlines, VM devirtualization lookup-table masking and sub-register width preservation, strict ISO C11 recursion/array-decay casts and RISC-V Vector (`rvv_*`) runtime helpers for `certify`, tail-call traversal in `zeus_call_path`, and ratified RISC-V `Zcb` compressed instruction decoding and lifting.

### Added
- **RISC-V `Zcb` compressed instruction support (`zeus-arch`, `zeus-ir`, `#50`):** Added `decode_riscv_c_extra` covering all 12 ratified `Zcb` compressed encodings (`c.lbu`, `c.lhu`, `c.lh`, `c.sb`, `c.sh`, `c.mul`, `c.zext.b`, `c.sext.b`, `c.zext.h`, `c.sext.h`, RV64-only `c.zext.w`, and `c.not`) and extended ZIR lifting for `zext.b` and `zext.w`. On stripped `liblz4_rv64.so`, `complete` functions rose from `41/67` to `58/67` and unmodeled instructions dropped from `433` to `68` (`-84.3%`).
- **ISO C11 RISC-V Vector (`rvv_*`) runtime helpers (`zeus-decompiler`, `zeus-agent`, `#48`):** Added strict ISO C11 (`-std=c11 -Wall -Werror` clean) runtime helpers for `rvv_vsetvli`, `rvv_vsetivli`, `rvv_vsetvl`, `rvv_vle{8,16,32,64}`, `rvv_vse{8,16,32,64}`, and whole-register `rvv_vl*re*`/`rvv_vs*r` operations using UB-free `memcpy` rotating shadow buffers (supporting `vl=16` copies without 64-bit truncation) and explicit pointer/integer macro casts. Unsupported exotic `rvv_*` ops are marked `has_unmodeled_intrinsic = true` and graded honestly as `unchecked`.

### Changed
- **Honest `zeus_deobf` equivalence gating & bounded budgets (`zeus-ir`, `zeus-decompiler`, `zeus-agent`, `#45`):** Added `equivalence_status` (`"budget_exceeded" | "unlifted_steps" | "unchecked" | "mismatch" | "verified"`) and ensured `all_equivalent` is never `true` when `test_inputs` is empty, a budget expires, or `unlifted_steps > 0`. Propagated explicit `Instant` deadlines through `DeobfConfig`, `MbaConfig`, and the decompiler pipeline so `coalesce` and MBA passes terminate promptly (GCC 15 `x86_64` obfuscated ChaCha20 quarter-round dropped from `307,089.74 ms` to `459.6 ms`).
- **Tail-call traversal in `zeus_call_path` (`zeus-analysis`, `zeus-agent`, `#49`):** Extended `Analysis::shortest_call_path` to traverse cross-function tail-call `ReferenceKind::Branch` edges targeting recognized function entries outside the caller's range (excluding intra-function jumps and self-loops), and updated scope descriptions to reflect direct and tail calls.
- **Pre-release packaging & GitHub Release workflow:** Sanitized pre-release hyphens for `.deb` (`~`), `.rpm` (`~`), Arch `.pkg.tar.zst`, `PKGBUILD`, and FreeBSD `.pkg` (`.`) metadata while keeping archive filenames matching the tag, and set `prerelease: ${{ contains(needs.meta.outputs.tag, '-') }}` in `.github/workflows/release.yml` so release candidates publish as pre-releases without replacing the latest stable release.
- **Release footprint:** `zeus-headless` (`--no-default-features`) is `38,298,576 B` (`36.52 MiB`), `zeus-sync` is `972,648 B`, `zeus-stub` is `855,296 B`, and `zeus` is `51,615,256 B`. Workspace suite: `1246 passed; 0 failed; 1 ignored`.

### Fixed
- **`zeus-stub` Linux live `ptrace` tracer thread (`zeus-stub`, `#42`):** Moved all Linux `fork`/`PTRACE_TRACEME`, `PTRACE_ATTACH`, register/memory I/O, breakpoints, single-step, continue-and-wait, kill, and detach calls onto a single dedicated `"zeus-linux-ptrace"` OS thread communicating over `mpsc`. Reported real `waitpid` stop signals (`Sxx`, `Wxx`, `Xxx`), logged errors to `stderr` instead of collapsing to `E05`, and ensured `k` and `SIGTERM` cleanly kill and reap spawned children with zero orphans.
- **Thumb-2 `sbfx` sign extension (`zeus-ir`, `#43`):** Fixed `"sbfx"` in both `bitfield_cond.rs` and `structured.rs` to sign-extend via `Op::Shl` + `Op::AShr` instead of emitting an unsigned mask.
- **Thumb-2/ARM post-indexed load/store writeback (`zeus-arch`, `#44`):** Set `writeback_disp` unconditionally on `Operand::RegDerefPostindexOffset` (matching architecture semantics where `yaxpeax-arm` passes `wb=false`), preserving loop-carried pointer increments in `ldr.w r3, [r2], #4`.
- **VM devirtualization lookup-table & sub-register soundness (`zeus-ir`, `zeus-dynamic`, `#46`):** Normalized `MbaExpr::Var` widths, masked `MbaExpr::Lookup` indices to table length, stopped hoisting offsets across narrowing `ZExt`/`SExt`, removed the fallback length `16` in `resolve_ro_sbox_load`, fixed `Op::ZExt`/`Op::LShr` width handling in `extract_with_width`, and preserved 1-byte sub-register truncation via `adapt_width` in `devirt::resolve_sym_var`.
- **Strict ISO C11 recursion & array-to-integer coercion (`zeus-decompiler`, `#47`):** Coerced self-recursive call arguments inside `hir.expressions` (including `if`/`while` conditions) and decayed fixed-size array locals (such as `uint8_t[8]`) to pointer types for expression typing and `(uintptr_t)` casts under GCC 15 (`compile_failed = 0` with zero `#pragma GCC diagnostic` or `-fpermissive`).

---

## [0.5.9] - 2027-01-01

Major hardening release for user-mode adversarial reverse engineering: automated string decryptor emulation and hardware/runtime crypto detection, bounded symbolic input solving verified on original IR, Windows and Linux anti-debug API virtualization, generalized looping and nested VM devirtualization with held-out equivalence checks, CFF Phi-copy soundness fixes, accurate unpacking telemetry, and direct patched-binary export (`zeus_patch action="export"`).

### Added
- **Automated string decryptor emulation & crypto detection (`zeus-analysis`, `zeus-dynamic`, `zeus-agent`, `plugins/crypto-hunter`):** Added `zeus_deobf action="decrypt_strings"` to score candidate decryptor functions, recover callsite arguments through bounded micro-emulation, and return decrypted strings with callsite and decryptor provenance. Added hardware crypto instruction scanning (`AES-NI`, `SHA-NI`, `ARMv8` AES/SHA) alongside masked byte signatures in `zeus_signatures`, runtime memory detection for generated AES forward/inverse S-boxes and RC4 S-box permutations on `EmuResult`, and `read_disasm` capability to the signed `crypto-hunter` plugin.
- **Bounded symbolic input solver (`zeus-ir`, `zeus-dynamic`, `zeus-agent`):** Added `zeus_deobf action="solve"` supporting direct `<= 64`-bit bitvector predicate solving (with Newton-Raphson modular inverses and rotate inversion) and bounded single-function target-path solving (`target_address` / `expected_return`, `max_depth`). Every candidate input is re-verified against the original un-deobfuscated function in `ZirEmulator` so unverified paths are never reported as solutions.
- **Windows & Linux anti-debug virtualization (`zeus-dynamic`, `plugins/anti-debug-hunter`):** Virtualized Windows `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtSetInformationThread`, `OutputDebugString`, and monotonic `GetTickCount`/`GetTickCount64`/`QueryPerformanceCounter` checks alongside Linux `ptrace(PTRACE_TRACEME)` dual-call semantics, `/proc/self/status` `TracerPid:\t0`, `clock_gettime`, `gettimeofday`, and `fopen`/`fgets`/`fread`/`fclose`. Updated and re-signed `anti-debug-hunter`.
- **Linux `mmap` unpacking & CRT loader stubs (`zeus-dynamic`):** Added Linux x86-64 `mmap`, `mprotect`, and `munmap` syscall handling for multi-stage self-unpackers, plus read-write Win32 CRT data-export stubs (`_acmdln`, `_wcmdln`, `_fmode`, `_commode`, `_environ`) and common heap/memory helpers (`malloc`, `calloc`, `free`, `memcpy`, `memset`, `strlen`) with a dedicated virtual heap reservation.
- **Patched binary export (`zeus-agent`):** Added `zeus_patch action="export"` (`output_path`) backed by `export_patched_source`, refreshing Windows PE CheckSums and Mach-O ad-hoc `LC_CODE_SIGNATURE` page hashes while preserving Unix executable permissions. Verified end-to-end on a stripped iterated-SHA-256 ELF64 decision branch patch.

### Changed
- **Generalized virtual loop CFG recovery & held-out verification (`zeus-dynamic`, `zeus-agent`):** Upgraded `try_build_virtual_loop_cfg` to handle stride-grouped (`1..=4`) repeating loop-header branch groups (such as paired `cmov*` updates), ordered-subsequence matching for exiting iterations where dead loop-carried updates were sliced away, optional pre-loop zero-trip guards, and 2-way post-loop exit branch diamonds with fresh temp renumbering. Added `EquivalenceCheck::is_held_out` and separated `training_checks` from `held_out_checks` in `zeus_deobf action="devirt"`.
- **Clear, scoped capability documentation (`docs/LIMITS.md`, wiki, docstrings):** Aligned module docstrings in `zeus-dynamic/src/devirt.rs` and `zeus-ir/src/deobf.rs` with verified capabilities, added Section 6 in `docs/LIMITS.md` stating the deterministic user-mode single-threaded scope explicitly, and documented `decrypt_strings`, `solve`, `export`, and hardware/runtime crypto scanning in the wiki (`43` base MCP tools, `44` with `--output-dir`).
- **Release footprint:** `zeus-headless` (`--no-default-features`) is `38,278,096 B` (`36.50 MiB`), `zeus-sync` is `972,632 B`, `zeus-stub` is `704,920 B`, and `zeus` is `51,454,360 B`. Workspace suite: `1236 passed; 0 failed; 1 ignored`.

### Fixed
- **Unpacker entropy, anti-tamper calibration, & string noise filtering (`zeus-dynamic`, `zeus-agent`):** Computed `pre_unpack_entropy` from file-backed sections rather than zero-raw-size virtual buffers (UPX PE32: `0.0` -> `7.9238`), grounded `post_unpack_entropy` at the recovered OEP, gated anti-tamper warnings to avoid clean-unpack false positives (`616` -> `0` on `upx.exe`), and filtered opcode-garbage recovered strings while keeping real strings (`37,790` -> `4,382`, `33,410` noise entries filtered).
- **Patched code execution under `shadow_clean_read` (`zeus-dynamic`):** Checked `has_code_patch_in_range` in `interproc.rs` function caching so `apply_code_patch` executes patched instructions while `shadow_clean_read` serves pristine original bytes to integrity checks.
- **CFF target Phi-copy soundness & MBA width extraction (`zeus-ir`):** Captured `backbone_block -> target_id` Phi copies before `eliminate_phis` in `apply_unflatten_plan` and emitted parallel copies in rewired feeders, fixing silent value drops on Clang 21 binary-search CFF dispatchers. Hardened modular `Trunc` recursion, sound `ZExt` width masking, intra-block stack-slot forwarding, and displacement constant resolution (depth `6 -> 16`).

---

## [0.5.8] - 2026-12-30

Differential verification sandbox hardening for modern glibc, strict low-virtual-address PIE memory bounds and `.rodata` symbolization, honest faulted-block coverage reporting, and ZIR-mode byte-array binding for external data symbols.

### Fixed
- **Seccomp `madvise` handling & harness signal hygiene (`zeus-agent`, `#41`):** Added an `#ifdef __NR_madvise` BPF rule returning `SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)` to `HOZ_BPF_COMMON` so glibc transparent-hugepage allocation hints (`GLIBC_TUNABLES=glibc.malloc.hugetlb=1`) no longer trigger `SIGSYS` oracle fallbacks or false `differs` results. Disabled lazy stdio buffer allocation (`setvbuf(..., NULL, _IONBF, 0)`) before installing seccomp across all sandboxed child entry points, and gated `siglongjmp` behind `hoz_jmp_armed` so signals outside the target function call restore `SIG_DFL` and terminate instead of masquerading as `TRAP k`.
- **Section-aware low-VA strict memory bounds & honest block coverage (`zeus-dynamic`, `#40`):** Allowed strict-mode accesses below `0x1000` only when range-contained in a real non-`__PAGEZERO` backing segment (`Execute` requires executable permission; `Read`/`Write` additionally require `address != 0 && seg.base > 0` so `NULL`, small-offset ELF header dereferences, and `__PAGEZERO` still trap). Deferred `covered_blocks` and `edge_coverage_hashes` recording for the first instruction of a block until after `WinAccess::Execute` succeeds so faulted entry blocks are not reported as reached.
- **Low-VA `.rodata` symbolization & ZIR-mode external array binding (`zeus-decompiler`, `zeus-agent`):** Allowed non-Wasm, read-only, non-metadata low-VA sections (`0 < addr < 0x1000`, `sec.address > 0`) to resolve table symbols, C strings, and UEFI data pointers when pointer-width constants are used, preventing raw `*(uint8_t *)(uintptr_t)(0x... + i)` dereferences in compiled candidates for ARM64 PIE binaries. Fixed `prepare_cand_c` in ZIR-only mode to bind `extern uint8_t <sym>[];` declarations to mapped `uint8_t` arrays instead of `uintptr_t` variables so `*(sym + i)` compiles cleanly.

---

## [0.5.7] - 2026-12-28

Embedded import- and content-scoped type libraries, 3GPP and AUTOSAR E2E crypto/CRC fingerprints with anchor-string function identification, stack-spilled variadic recovery, `.eh_frame` split-function parent resolution, ARM64 RCPC2 lifting, cleaner C11 output with over 40% fewer redundant casts, zero-clone type resolution for faster sweeps, and desktop CFG layout polish.

### Added
- **Embedded sharded type libraries (`crates/zeus-types`):** Added 9 lazily decoded, zlib-compressed binary type shards (`378,605 B` compressed, `12,100` function signatures, `4,302` types including `3,639` composite `struct`/`union`/`enum` definitions) covering Win32 Core/GUI (MIT `marlersoft/win32json`), OpenSSL `3.5.5` (Apache-2.0), POSIX/C11, zlib/zstd/sqlite3/libcurl, IoT/RTOS (FreeRTOS, Zephyr, lwIP, mbedTLS, ESP-IDF, STM32 CMSIS, OP-TEE), telecom/networking (OpenWrt, dropbear, hostapd, 3GPP public specs), automotive ECU/QNX (AUTOSAR, UDS, DoIP, SOME/IP), and macOS SDK interfaces. Shards are selected strictly by binary format, imports, architecture, or static firmware markers so cold `triage` incurs zero decompression overhead.
- **Signature metadata (`noreturn`, `format_arg_index`):** Extended `FunctionSignature` with `noreturn` and `format_arg_index` fields, populated canonical standard-library tables, parsed `_Noreturn` / `__attribute__((noreturn))`, and wired them into call-graph pruning, differential verification, and variadic call-site recovery.
- **3GPP & AUTOSAR E2E fingerprints and anchor-string identification (`zeus-analysis`, `zeus_signatures`):** Added 20 public-spec byte rules (SNOW 3G `S_Q`, ZUC `S0`/`S1`/`EK_d`, KASUMI `S7`/`S9`, AUTOSAR E2E `CRC-8`, `CRC-8H2F`, `CRC-16-CCITT`, `CRC-32P4`, `CRC-64-ECMA`) and ISA-independent `identify_functions_by_anchors_and_crypto` using direct code-to-data cross-references with non-overlapping signature spans.
- **Reproducible shard generator & attribution:** Added `scripts/build_embedded_type_shards.py` and updated `CREDITS.md` with full permissive and public-specification source provenance.

### Changed
- **Cross-architecture cast reduction & type propagation:** Reduced redundant casts across stripped multi-architecture binaries by eliding unnecessary `return (uint32_t)(int_fn(...))` casts, propagating multi-hop `void` tail-call signatures, promoting address-of-pointer `uint64_t *` / `int64_t *` local holders to `uint8_t **` / `void **`, handling shard-typed extern return/parameter types safely without breaking strict C11, and emitting forward-declared opaque handles (such as `X509_NAME`) as opaque structs instead of `uint64_t`.
- **Zero-clone type lookups & sweep throughput/RSS bounds:** Eliminated per-local `TypeLibrary::clone()` calls inside `stack_cfg` C-type parsing and redundant empty debug-type clones in the decompiler pipeline, made library struct-field population and C11 typedef emission demand-driven, and tuned x86 sweep worker caps. Direct sweep peak memory on `7zz` dropped from `208.37 MiB` to `156.83 MiB`, and `putty.exe` direct sweep runs in `2.21s` (`130.89 MiB`, `0` errors) with `openssl` in `1.09s` (`0` errors).
- **Desktop CFG node layout polish:** Measured basic-block text width dynamically (clamped to `[305px, 560px]` scaled by zoom) with clean ellipsis fallback (`fit_text_to_width`) so long branch targets such as `-> __libc_start_main@plt` render without right-edge clipping in both Dark and Light themes.

### Fixed
- **Strict C11 validity & prototype hygiene:** Resolved ternary pointer/integer mismatches, self-recursive symbol collisions and pointer coercions, thunk arity mismatches, and false typedef emission from string-literal words inside `format_override`.
- **Stack-spilled variadic recovery & call-site arity:** Recovered stack-spilled variadic arguments (such as `BIO_printf` format arguments beyond register slots) and refined call-site arity inference across stripped ELF and PE binaries.
- **Differential verification (`zeus certify`) accuracy:** Fixed tail-call fault propagation (`__chk_fail`), ASLR-invariant DSO pointer normalization, `ctype` macro handling in native oracle mode, `R_X86_64_COPY` global self-seeding, sub-64-bit unsigned argument masking, and harness symbol interception.
- **Split functions, sectionless MIPS32 BE, & ARM64 lifting:** Resolved `.eh_frame` cold split-fragment parents (`.text.unlikely`), filtered sectionless MIPS32 BE GOT entries to eliminate sweep errors on stripped firmware binaries (`dropbear`: `0` errors), and lifted ARM64 RCPC2 instructions.

---

## [0.5.6] - 2026-12-28

Full function discovery by default in `zeus sweep`, deeper C11 decompiler lowering and cast reduction, higher differential-verification accuracy, faster parallel indexing and sweeps, and desktop workstation UI polish.

### Added
- **Opt-in seed-only sweep (`--lazy`):** Added `--lazy` to `zeus sweep` and `zeus-headless sweep` for fast entry/seed-only sweeps when full discovery is not required.
- **Desktop launch flags:** Added `--theme dark|light` and `--view code|graph|pseudocode|bytes|overview|firmware|palette|update` to `zeus` for reproducible workspace launch and screenshot capture.
- **Provenance walkthrough:** Added a Rust walkthrough documenting per-instruction provenance (`Fate`) in [docs/articles/per-instruction-provenance.md](docs/articles/per-instruction-provenance.md).

### Changed
- **Full function discovery by default in `zeus sweep`:** Direct sweeps on stripped ELF PIE (`ET_DYN`) and other executables now run full function discovery automatically instead of sweeping only entry/seed functions.
- **Cleaner C11 output & cast reduction:** Propagated standard-library string parameter types (`char *`, `const char *`, `char **`), folded register-held and cold-fallthrough stack canaries, isolated caller heap-struct synthesis from callee allocator wrappers, elided redundant array-decay, narrowing, and shift casts, and safely inlined short printable ASCII `.rodata` string literals.
- **Faster indexing & parallel sweep throughput:** Switched compact project indexing to a streaming single-transaction bulk writer, moved interprocedural summary analysis to work-stealing scheduling, cached control-flow cleanup indices, and added post-HIR fast paths while keeping peak memory bounded on desktop and embedded targets.
- **Desktop workstation chrome & theme tokens:** Compacted the top menu bar, document header, workspace tabs, and status bar with unified button heights, consolidated dark and light semantic palette tokens across panels and visualizations, and refined Command Palette row alignment and Software Update modal padding.

### Fixed
- **Decompiler lowering fidelity:** Wired `x86` string-instruction (`rep stos*`) operands and stack buffers into `memset` lowering, resolved constant-register Linux `x86_64` and `ARM64` syscalls with typed arguments, folded `x86` decrement-flag predicates into plain C comparisons, and explicitly marked functions with unresolved live-in registers as `partial`.
- **Differential verification (`zeus certify`) accuracy:** Preserved scaled pointer steps, propagated `void` callee signatures, sized escaped stack buffers, and hardened array-lvalue globals to eliminate C11 compilation and semantic-equivalence mismatches.
- **UTF-8 safety on non-ASCII string literals:** Fixed character-boundary slicing in post-HIR identifier and string-literal helpers on binaries containing multi-byte UTF-8 data.
- **Desktop layout & dock synchronization:** Replaced the overflowing single-row Pseudocode pane header with a non-colliding title and wrapped action toolbar (resolving header overlap and left-edge code clipping), synchronized top workspace tabs with dock pane focus and full-canvas views (`Overview`, `Notes`, `Segments`, `Firmware`, `Contents`), and replaced unsupported arrow glyphs in the Command Palette footer.

---

## [0.5.5] - 2026-12-27

Added opt-in, SHA-256-verified self-update support for CLI and desktop UI with no background network calls.

### Added
- **CLI self-updater:** Added `zeus update` and `zeus-headless update` with `--check`, `--yes`/`-y`, `--force`, `--source auto|github|gitlab`, and `--json`.
- **Desktop GUI update dialog:** Added **Help → Check for Updates…** and a Command Palette entry running checks and downloads on a background worker, with mirror selection (`Auto` / `GitHub` / `GitLab`), scrollable release notes, and copyable install commands for system packages.
- **Verified transport & mirror fallback:** Added `zeus_core::updater` with OS-native HTTPS tools (`curl` / `fetch` / `wget` on Unix, `curl.exe` / PowerShell on Windows), strict HTTPS host allowlisting, automatic GitHub → GitLab fallback, mandatory `SHA256SUMS.txt` verification, and atomic executable replacement for portable installs (zero new third-party dependencies).

---

## [0.5.4.1] - 2026-12-27

Patch release addressing macOS bundle opening, desktop drag-and-drop, and UI color palette issues.

### Added
- **macOS bundle resolution:** Opening or dragging `.app`, `.framework`, `.kext`, `.xpc`, `.appex`, `.bundle`, `.plugin`, `.saver`, `.qlgenerator`, `.prefpane`, `.driver`, `.dext`, and `.systemextension` directories now resolves the inner executable from `Info.plist` (`CFBundleExecutable`, XML and `bplist00`) with stem and Mach-O magic fallback scanning and path-traversal checks.
- **Drag-and-drop overlay:** Hovering a file over the desktop window now displays a foreground drop-zone overlay.

### Changed
- **Desktop theme & chrome:** Switched default theme to dark mode with neutral obsidian/graphite surfaces and steel-blue accents (plus a slate/cobalt light palette), locked `egui::ThemePreference` to the selected app theme to prevent OS dark-mode mismatches, and tightened top toolbar and tab bar heights.
- **Crate version metadata:** `Cargo.toml` uses `0.5.4+1` (3-part SemVer with build metadata); release tags, installers, and packages use `v0.5.4.1` / `0.5.4.1`.

### Fixed
- **Viewport drag-and-drop:** Explicitly enabled `.with_drag_and_drop(true)` on the desktop window viewport.
- **Windows post-install drag-and-drop:** Updated the NSIS installer finish page to launch `zeus.exe` through `explorer.exe` so Explorer drag-and-drop is not blocked by installer elevation (UIPI).

---

## [0.5.4] - 2026-12-26

Initial public release of Hand of Zeus (`HoZ`): a source-available, self-contained reverse-engineering toolkit covering static analysis, SSA-based C11 decompilation, firmware and protocol inspection, managed-code recovery, bounded emulation and differential verification, desktop UI, and MCP integration.

### Highlights
- **Multi-ISA static analysis & C11 decompilation:** Native decoders and SSA-to-C11 decompilation for `x86`, `x86_64`, `i386` (PIC GOT jump tables, x87 FP), `ARM64` (`arm64e`), `ARMv7`/`Thumb-2` (`IT`-block structuring, flag propagation, extended Thumb-2 lifting), `RISC-V 32/64` (`Zicond`/`Zbb`/`Zba`), `MIPS32/64` (incl. MIPS16e and `$gp`-relative GOT resolution), `AVR`, `Hexagon` (`QDSP6`), `Xtensa` (ESP32 family mask-ROM tables and flash auto-selection), UEFI/PE32+, and WebAssembly 1.0/2.0, plus built-in and external SLEIGH `.slaspec`/`.sla` support.
- **Explicit provenance & differential verification (`zeus certify`):** Functions report `partial` when opaque instructions, unaccounted bytes, capped bodies, or unresolved indirect branches remain. Independent oracles cover Linux `ET_DYN`/PIE (`--unsafe-host-exec`), QEMU user-mode (`ARM32`/`Thumb-2`, static-PIE, `MIPS`), and sandboxed `wasmi` for WebAssembly; built-in ZIR emulator results are reported separately as `tentative_zir_agrees`.
- **Deobfuscation & unpacking:** E-graph MBA simplification, bounded `<= 64`-bit CDCL SMT (+ optional external `z3`), OLLVM CFF/BCF unflattening, trace-guided VM devirtualization, PE64/PE32 W^X unpacking with header expansion and on-disk `.idata2` rebuild, and Win64 unpacker stub handling.
- **Firmware, IoT & ICS dissection:** Recursive unpackers (`SquashFS`, `UBIFS`, `LittleFS v2`, `YAFFS2`, `ext2–4`, `cpio`, `uImage`, `FIT`, `UF2`, `ESP32` NVS) and validated stream carving; Cortex-M vector-table and Thumb discovery; external `FreeRTOS`/`Zephyr`/`ESP32` `.zsigpack` packs; and dissectors for `BLE`, `Zigbee`, `MQTT`, `CoAP` (incl. CBOR), `Modbus`, `6LoWPAN` (reassembly & HC1/IPHC/NHC), key-assisted `Matter` (AES-128-CCM/HKDF/TLV), `BACnet` ASN.1, `DNP3` (CRC/CROB), and `S7comm` (COTP/SZL).
- **Automotive ECU, telecom & TEE:** DBC/ARXML per-frame CAN signal decoding, AUTOSAR Classic/Adaptive triage, ODX/PDX/CDD and `VBF`/`ODX-F` containers, calibration maps and A2L migration, 3GPP NAS/RRC/NGAP/S1AP/GTP/Diameter/SIP/SS7 header and signaling dissectors, OP-TEE/Secure Boot inspection, GlobalPlatform/JCDK 3.0.x JavaCard `.cap` (`Debug.cap` support), and UICC APDU trace auditing.
- **Apple, mobile & managed targets:** Swift 5/6 demangling and reflection, ObjC ARC folding and block recovery, bounded streaming `dyld_shared_cache` indexing, Android APK/DEX/OAT/Kotlin/JNI analysis, and .NET CIL/R2R/NativeAOT/IL2CPP recovery.
- **Desktop UI, plugins, sync & MCP:** Native `egui` workstation (`zeus`), headless CLI and MCP stdio/HTTP server (`zeus-headless`, `43` tools / `44` with `--output-dir`, default `18`-tool `core` profile), P-256-signed Rhai/Wasm/IPC plugins, standalone `zeus-stub` debug agent, and encrypted (`ZENC`) CRDT `zeus-sync`.
- **Binary footprint:** `zeus-headless` (`--no-default-features`) is `37,041,104 B` (`35.33 MiB`), with companion binaries `zeus-sync` (`972,632 B`) and `zeus-stub` (`704,920 B`), keeping signature and type packs external.
