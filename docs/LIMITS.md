# Known Limits & Architectural Boundaries

This document states **Hand of Zeus (`HoZ`)**'s current limits plainly: unsupported ISAs, thin built-in SLEIGH packs, decompiler and C11 emission boundaries, emulator and certification constraints, optional feature gates, and footprint trade-offs.

---

## 1. Architecture & Built-in SLEIGH Coverage Tiers

| Tier | Architectures | Status & Limits |
|---|---|---|
| **Tier-1 Native** | `x86`, `x86_64` (`i386` included), `ARM64` (`arm64e`), `ARMv7` / `Thumb-2` | Structured decoding, ZIR lifting, typed SSA, HIR/SAILR decompilation, and `export-c`. Direct PE IAT and ELF `.plt.got`/GOT slots resolve to named calls; dynamic runtime dispatch tables remain typed function-pointer calls. Includes `i386` PIC GOT jump tables, x87 FP lifting, and Thumb `IT`-block structuring with flag propagation. |
| **Tier-2 Native** | `RISC-V 32/64`, `MIPS 32/64` (incl. MIPS16e), `AVR`, `Hexagon` (`QDSP6`), `Xtensa`, `Wasm 2.0` | Native decoders. Includes `Zicond`/`Zbb`/`Zba` on RISC-V, MIPS16e and `$gp`-relative GOT call resolution where dynamic GOT metadata exists, Xtensa LX6/LX7 windowed ABI with `chip_id`-keyed mask-ROM tables (ESP32, S2, C3, S3, C6, H2), and WebAssembly 1.0/2.0 (unified `WasmAbi`, `.data*` UTF-8 string inlining, 2-value multivalue tuple lowering, integer div/rem trap helpers). **Limits:** Wasm exports calling ambient host imports or using `externref` / `>2`-value multivalue shims remain `unchecked`; unmodeled reachable instructions emit `Op::Opaque` and force `status = "partial"`. |
| **Rich Built-in `.slaspec`** (`>= 600` lines) | `TriCore`, `PowerPC 32 / VLE`, `RH850`, `TI C28x`, `RL78`, `HCS12` | Embedded `.slaspec` definitions for ECU triage and bare-metal `export-c`. |
| **Medium Built-in `.slaspec`** (`250–600` lines) | `PPC64`, `GTM MCS`, `Z80`, `eBPF`, `C166`, `RX`, `MOS 6502`, `M68k`, `WDC 65C816`, `SM83` | Cover common control-flow and ALU instructions; exotic or vendor coprocessor opcodes may remain unmodeled. |
| **Thin Built-in `.slaspec`** (`< 250` lines) | `MCS-51 / 8051`, `Cell SPU`, `s390x`, `SuperH`, `SPARC64`, `SPARC32` *(plus fallback specs for `Hexagon`, `Wasm`, `Xtensa` where native decoders take precedence)* | Minimal subset specs for basic disassembly and control flow. Full coverage requires loading external SLEIGH `.sla` v3 (XML+zlib) or `.sla` v4 (`PackedDecode`) files via `zeus-sleigh` / `zeus_sleigh_compile`. |
| **Unsupported** | `LoongArch`, `Alpha`, `PA-RISC`, `IA-64` / Itanium, JVM `.class`, Python `.pyc`, Lua bytecode | Not decoded or lifted. Managed runtimes are limited to Android DEX/ODEX/OAT, .NET CIL/R2R/NativeAOT/IL2CPP, and WebAssembly 2.0. |

---

## 2. Decompiler & C11 Emission Limits

- **Readability:** Complex functions can retain extra casts, conservative struct layouts, and unresolved indirect calls. Hand of Zeus prioritizes compilable ISO C11 output and explicit coverage reporting over speculative reconstruction.
- **Honest status accounting:** Functions with `opaque > 0`, `unaccounted > 0`, `needs_review > 0`, capped bodies, or unresolved indirect branches are marked `partial`, never `complete`. Budget-truncated callees are excluded from inferred `noreturn` propagation.
- **Unstructured CFGs & budgets:** Deep or large functions that exceed structuring budgets keep labels and `goto`s; vector operations emit `hoz_*` intrinsic helpers. Complex dynamic stack-pointer arithmetic can stay unresolved in edge cases. Functions hitting `deadline_ms` return explicit `Partial`/`BudgetExceeded` status with blind-spot addresses.
- **Isolated single-function replay:** Subtle flag propagation, narrowing/signedness edge cases, and uninitialized global or heap pointer assumptions can still cause mismatches on a subset of functions under single-function replay.

---

## 3. Formats, Debug Info & Firmware Limits

- **PDB, DWARF & runtime packs:** Companion PDB files match by CodeView RSDS GUID and stem and load lazily. DWARF `.debug_info` ingestion supports up to `64 MiB`. External `.ztil`/`.zsigpack` runtime packs (built with `scripts/generate_packs.py`) are discovered from `~/.local/share/zeus/packs/` and are not embedded in `zeus-headless`.
- **UEFI & OEM GUIDs:** Standard UEFI GUIDs, `gST`/`gBS`/`gRT` tables, and UTF-16LE literals are resolved; proprietary OEM GUIDs remain `guid_<hex>`.
- **Firmware unpacking & carving:** Handles `uImage`, `SquashFS` (incl. LZO1X), `UBIFS`, `LittleFS v2`, `YAFFS2`, `ext2–4`, `cpio`, `UF2`, `ESP32` segments/NVS, and validated gzip, PNG, zlib, and LZMA raw stream carving. Custom vendor formats or uncompressed asset tables remain uncarved.
- **`.zsigpack` format:** Native signature pack container format; **not** wire-compatible with external `.warp` files.
- **Matter decryption:** Key-assisted decryption requires caller-supplied key material; encrypted captures without keys cannot be decrypted.

---

## 4. Emulator, `zeus certify` & Built-in SMT

- **Bounded ZIR VM:** Executes single functions (default `50,000` steps, `256`-byte pointer buffers) and stops on unmodeled instructions (`Op::Opaque`), external calls, or OS syscalls. It is not a full-system OS emulator.
- **`zeus certify` scope:**
  - Supports up to **8 arguments** (`MAX_CERTIFY_ARITY = 8`), scalar `float`/`double` on SysV `x86_64`, Win64 PE, and `ARM64` (Linux & PE), 2-level pointer-graph arenas, and deterministic bump-arena libc interposition. Non-`x86_64`/`ARM64` targets mark scalar FP as `floating_point_abi_unsupported`.
  - Independent execution oracles cover:
    - **Linux `ET_DYN` shared libraries & PIE executables** (`--unsafe-host-exec`, sandboxed via `RLIMIT_*` + `seccomp-bpf`).
    - **Cross-ISA QEMU user-mode oracles** for `ARM32`/`Thumb-2`, Linux static-PIE, and `MIPS` when matching QEMU user-mode binaries are installed on the host.
    - **Sandboxed WebAssembly (`wasmi`)** with a `4 MiB` sparse linear-memory snapshot cap, 2-value multivalue tuple lowering, and pure internal callee linking.
  - Windows PE DLLs currently use the built-in ZIR emulator only.
  - **Oracle separation:** Results backed only by `ZirEmulator` (`self_referential_oracle: true`) are graded `tentative_zir_agrees` — never counted as independent `agrees`. Pure PLT trampolines and zero-effect void CRT stubs remain `unchecked`.
- **Built-in CDCL SMT:** Bounded `<= 64`-bit bitvector solver; complex or quantified formulas require an external `z3` binary via `smt_solver`.

---

## 5. Optional Features, Live Debugging & Sync

- **YARA-X (`--features yara`):** Off by default. Default builds use built-in literal matching (`memchr::memmem`); custom rule text requires `--features yara`.
- **Live debugging (`zeus-stub`):** User-mode process attach (`ptrace`/Mach/Win32) and GDB RSP; on Linux, `PTRACE_O_TRACECLONE` tracks spawned `pthread` worker threads across breakpoints and `qfThreadInfo`/`T<tid>` queries. Does not attach to live kernels.
- **Hypervisor & KDNet scope:** The hypervisor harness targets Apple Silicon EL2 snippets only; KDNet framing is tested over UDP loopback, not live Windows kernel hardware.
- **`zeus-sync` transport:** Encrypted by default (`ZENC` P-256 ECDH + AES-256-GCM) without X.509 CA pinning (`--insecure-plaintext` is opt-in). Put TLS termination in front of it on untrusted networks.

---

## 6. Deobfuscation, Unpacking, Anti-Debug, Symbolic Solving & Patching Scope

- **User-mode, single-threaded execution model:** Unpacking, anti-debug virtualization, string decryption, symbolic solving, combined deobfuscation, and VM devirtualization run inside a fast, deterministic user-mode `ZirEmulator` without kernel privileges or host risk. Kernel-mode drivers, anti-cheat hypervisors, and multi-threaded race-based protections are intentionally outside this tool's execution model.
- **Unpacking (`zeus_deobf action="unpack"`):** Verified on single- and multi-stage W^X unpackers including UPX PE32 and Linux ELF64 `mmap`/`mprotect` self-unpackers with file-backed entropy metrics, OEP-window import recovery, and opcode-noise string filtering. Post-OEP emulation proceeds through modeled Win32/CRT and POSIX stubs; custom virtualized packers or unmodeled OS APIs can be extended with manual stubs.
- **Anti-debug virtualization:** Models common Windows (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtSetInformationThread`, `OutputDebugString`, monotonic tick/QPC APIs) and Linux (`ptrace(PTRACE_TRACEME)`, `/proc/self/status` `TracerPid`, `clock_gettime`, `gettimeofday`) checks, executing `apply_code_patch` modifications while returning pristine original bytes to `shadow_clean_read` integrity checks. Environment probes outside those modeled APIs can be handled via hooks or patches.
- **Automated string decryption (`zeus_deobf action="decrypt_strings"`):** Scores candidate decryptor functions, recovers callsite arguments via bounded micro-emulation, and returns strings with callsite and decryptor provenance. Candidate and callsite budgets keep latency predictable on large binaries; heavily obfuscated dispatchers or multi-stage network-keyed decryptors can be targeted manually via `zeus_emulate`.
- **Hardware and runtime crypto detection:** Scans instruction streams for AES-NI, SHA-NI, and ARMv8 AES/SHA instructions alongside masked byte signatures, and identifies AES forward/inverse S-boxes and RC4 S-box permutations generated into memory during emulation. Proprietary or white-box ciphers without standard instructions or tables are left to manual analysis.
- **Bounded symbolic input solving (`zeus_deobf action="solve"`):** Solves direct bitvector predicates (`<= 64`-bit) and bounded acyclic/unrolled single-function target paths. Every candidate solution is re-verified against the original un-deobfuscated function in `ZirEmulator`, guaranteeing zero unverified false positives. One-way cryptographic hashes and server-enforced secrets are outside practical solving scope by design.
- **Combined deobfuscation (`zeus_deobf action="deobfuscate"`):** Simplifies linear and polynomial MBA (including mixed-width 32/64-bit extensions and stack-spilled intermediates), prunes proof-checked opaque predicates, and unflattens CFF state dispatchers while preserving original Phi copies on rewired targets. Inconclusive proofs preserve the original branch verbatim to guarantee semantic soundness.
- **VM devirtualization (`zeus_deobf action="devirt"`):** Reconstructs compact CFGs for bytecode-interpreted, rolling-key, computed-goto threaded, looping (including stride-grouped `cmov*` guards, zero-trip guards, and 2-way post-loop exit branches), and multi-layer nested user-mode VMs, separating `training_checks` from `held_out_checks`. `all_equivalent` is reported `true` only when every training and held-out check matches with `unlifted_steps == 0`. Kernel-coupled commercial DRM, VM-state timing defenses, and multi-threaded dispatchers are outside this user-mode pipeline's scope.
- **Local binary patching (`zeus_patch`):** Rewrites local decision branches and exports runnable patched binaries with refreshed PE CheckSum and Mach-O ad-hoc `LC_CODE_SIGNATURE` page hashes. Patching operates on local client control flow and does not forge server-validated secrets, signatures, or remote authorization responses.

---

## 7. Binary Footprint & Payloads

- **Release sizes (`v0.6.0-rc.1` working build):** `zeus-headless` (`--no-default-features`) is **`38,980,656 B` (`37.17 MiB`)**, `zeus-sync` is **`972,648 B`**, `zeus-stub` is **`896,928 B`**, and `zeus` is **`52,337,560 B` (`49.91 MiB`)**. Large signature and type packs remain external; compact import- and content-scoped type shards (`378,605 B` compressed) are embedded directly.
- **IoT & Wasm safety boundaries:** IoT/SquashFS extraction rejects absolute, rooted, drive-prefixed, and root-escaping symlinks while keeping safe intra-rootfs links, logging each rejection in `warnings`/`rejected_symlinks`. WebAssembly export/certification supports SIMD128 via C11 helpers and `wasmi` SIMD.
- **MCP payload modes (`zeus_decompile_ssa`):** Defaults to `provenance_mode = "compact"`. Use `"full"` for detailed per-line diagnostics, or `"summary"` / `"none"` for joined `"code"` strings.
- **Whole-binary C11 export:** Streaming keeps memory bounded, but whole-binary exports can still write large C source trees. Use `--function VA` to limit output to specific call closures.

---

*See [Architecture](wiki/Architecture.md) for the workspace layout and [Wiki Home](wiki/Home.md) for guides.*
