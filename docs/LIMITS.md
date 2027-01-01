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
- **Live debugging (`zeus-stub`):** User-mode process attach (`ptrace`/Mach/Win32) and GDB RSP; does not attach to live kernels.
- **Hypervisor & KDNet scope:** The hypervisor harness targets Apple Silicon EL2 snippets only; KDNet framing is tested over UDP loopback, not live Windows kernel hardware.
- **`zeus-sync` transport:** Encrypted by default (`ZENC` P-256 ECDH + AES-256-GCM) without X.509 CA pinning (`--insecure-plaintext` is opt-in). Put TLS termination in front of it on untrusted networks.

---

## 6. Deobfuscation, Unpacking, Anti-Debug, Symbolic Solving & Patching Scope

- **User-mode, single-threaded scope:** Unpacking, anti-debug virtualization, string decryption, symbolic solving, combined deobfuscation, and VM devirtualization operate on user-mode single-threaded execution models inside `ZirEmulator`. Kernel-mode drivers, anti-cheat hypervisors, and multi-threaded race-based protections are outside scope.
- **Unpacking (`zeus_deobf action="unpack"`):** Verified on single- and multi-stage W^X unpackers including real UPX PE32 and Linux ELF64 `mmap`/`mprotect` self-unpackers with file-backed entropy metrics, OEP-window import recovery, and opcode-noise string filtering. Post-OEP emulation can still halt on unmodeled CRT or Win32/POSIX API calls after the original payload is unpacked; custom virtualized packers or kernel-coupled loaders may require manual stubs.
- **Anti-debug virtualization:** Virtualizes common Windows (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtSetInformationThread`, `OutputDebugString`, monotonic tick/QPC APIs) and Linux (`ptrace(PTRACE_TRACEME)`, `/proc/self/status` `TracerPid`, `clock_gettime`, `gettimeofday`) checks, and honors `apply_code_patch` while serving clean original bytes under `shadow_clean_read`. Syscall or environment checks outside those modeled APIs may remain exposed.
- **Automated string decryption (`zeus_deobf action="decrypt_strings"`):** Scores candidate decryptor functions, recovers callsite arguments via bounded micro-emulation, and returns strings with callsite/decryptor provenance. Heavily obfuscated dispatchers or multi-stage network-keyed decryptors can exceed candidate or callsite limits.
- **Hardware and runtime crypto detection:** Scans instruction streams for AES-NI, SHA-NI, and ARMv8 AES/SHA instructions alongside masked byte signatures, and detects AES forward/inverse S-boxes and RC4 S-box permutations generated into memory during emulation. Custom or white-box ciphers without standard tables or instructions are not flagged automatically.
- **Bounded symbolic input solving (`zeus_deobf action="solve"`):** Supports direct bitvector predicate solving (`<= 64`-bit) and bounded acyclic/unrolled single-function target-path solving. Every candidate input is re-verified against the original un-deobfuscated function in `ZirEmulator`; unverified or unlifted paths are never reported as verified solutions. One-way cryptographic hashes and server-enforced secrets are outside practical solving scope.
- **Combined deobfuscation (`zeus_deobf action="deobfuscate"`):** Handles combined linear/polynomial MBA, proof-checked opaque predicates (including mixed-width 32/64-bit extensions and stack-spilled intermediates), and CFF state dispatchers while preserving original Phi copies on rewired targets. Inconclusive proofs leave the original branch untouched.
- **VM devirtualization (`zeus_deobf action="devirt"`):** Recovers compact CFGs for bytecode-interpreted, rolling-key, computed-goto threaded, looping (including stride-grouped `cmov*` guards, zero-trip guards, and 2-way post-loop exit branches), and multi-layer nested user-mode VMs, and reports `training_checks` separately from `held_out_checks`. `all_equivalent` is `true` only when every training and held-out check matches with `unlifted_steps == 0`. Heavily randomized commercial protectors with anti-cheat kernel integration, VM-state timing checks, or massive multi-threaded dispatchers are outside verified scope.
- **Local binary patching (`zeus_patch`):** Rewrites local decision branches and exports patched binaries (refreshing PE CheckSum and Mach-O ad-hoc `LC_CODE_SIGNATURE` page hashes). Local patching modifies client control flow only and cannot forge server-validated secrets, signatures, or remote authorization responses.

---

## 7. Binary Footprint & Payloads

- **Release sizes (`v0.5.8`):** `zeus-headless` (`--no-default-features`) is **`38,071,696 B` (`36.31 MiB`)**, `zeus-sync` is **`972,632 B`**, and `zeus-stub` is **`704,920 B`**. Large signature and type packs remain external; compact import- and content-scoped type shards (`378,605 B` compressed) are embedded directly.
- **MCP payload modes (`zeus_decompile_ssa`):** Defaults to `provenance_mode = "compact"`. Use `"full"` for detailed per-line diagnostics, or `"summary"` / `"none"` for joined `"code"` strings.
- **Whole-binary C11 export:** Streaming keeps memory bounded, but whole-binary exports can still write large C source trees. Use `--function VA` to limit output to specific call closures.

---

*See [Architecture](wiki/Architecture.md) for the workspace layout and [Wiki Home](wiki/Home.md) for guides.*
