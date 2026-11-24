# Hand of Zeus (HoZ) — Major Upgrade Plan & Architecture Blueprint

> **Vision:** Evolve **Hand of Zeus (HoZ)** from a lightweight static-analysis prototype (`v0.1`, ~15k LOC) into a **100% self-contained, pure-Rust, all-in-one reverse-engineering suite** unifying the best workflows of **IDA Pro**, **Ghidra**, **Binwalk**, **Binary Ninja**, and **modern dynamic/AI-assisted RE tools** — with **zero external runtime tools** and a single portable binary.

---

## 1. Core Architectural Principles

1. **100% Self-Contained Pure-Rust Engine**
   - Zero external runtime dependencies: no shelling out to Ghidra, Rizin, Binwalk, GDB, LLDB, Frida, `unsquashfs`, or a system Python installation.
   - Eliminate even the current external `libcapstone.a` C dependency (`build.rs`) so `cargo build --release` builds hermetically out-of-the-box on macOS, Linux, and Windows.
2. **Evidence-First Provenance**
   - Every function, pseudocode AST node, firmware extraction, emulation state, YARA match, and AI note retains verifiable linkage to source SHA-256, mapping revision, virtual address, and original file offset.
3. **Unified IR Core (Zeus IR / ZIR)**
   - Lift every architecture once into **ZIR** (an SSA-ready, P-Code-inspired intermediate representation). Decompilation, dataflow, type inference, emulation, taint analysis, and vulnerability scanning all operate on ZIR — meaning every new architecture gets the entire analysis pipeline automatically.
4. **Demand-Driven & Scalable**
   - Replace v0.1's eager linear sweep (`MAX_INSTRUCTIONS = 550_000`) and flat JSON project limit (`16 MiB`) with a transactional embedded database (`.zeusdb` via pure-Rust `redb`) and parallel, demand-paged analysis (`rayon`).
5. **Dual Human + AI First-Class Ergonomics**
   - Every capability implemented in the core library is simultaneously exposed in the **Desktop Docking Workstation (`egui`)**, the **CLI (`zeus ...`)**, the **Embedded Scripting Engine**, and the **MCP Server (`zeus --mcp`)**.

---

## 2. Target Workspace Architecture

Refactor the current single-crate `zeus` binary into a modular Cargo workspace:

```text
hand-of-zeus/
├── Cargo.toml                  # Workspace manifest
├── crates/
│   ├── zeus-core/              # Memory spaces, CoW patch layers, .zeusdb (redb), events/undo
│   ├── zeus-formats/           # ELF, Mach-O/dyld, PE/COFF, DEX, WASM, .NET, DWARF, PDB, demanglers
│   ├── zeus-arch/              # Pure-Rust decoders, assemblers/encoders, ZIR lifters
│   ├── zeus-ir/                # Zeus IR (ZIR), CFG, dominators, SSA form, optimization passes
│   ├── zeus-types/             # C/ABI type system, struct/enum/union layouts, C header parser
│   ├── zeus-analysis/          # Recursive disassembly, jump tables, FLIRT/zsig, YARA-X, BinDiff
│   ├── zeus-decompiler/        # SSA -> types -> control-flow structuring -> C AST + source map
│   ├── zeus-firmware/          # Binwalk++ recursive unpacker, FS parsers, entropy/Hilbert, SVD
│   ├── zeus-dynamic/           # Pure-Rust ZIR emulator, taint/symbolic, GDB RSP + native debugger
│   ├── zeus-script/            # Embedded Rhai / RustPython / Wasm sandboxed plugin engine
│   ├── zeus-agent/             # Headless CLI + expanded MCP stdio/HTTP tool suite
│   └── zeus-ui/                # Multi-pane docking egui desktop workstation
├── binaries/zeus/              # Thin entrypoint binary wiring GUI, CLI, MCP, and scripts
├── signatures/                 # Built-in .zsig, YARA-X, firmware magic, and SVD packs
└── docs/
    └── UPGRADE_PLAN.md
```

---

## 3. Baseline (v0.1) vs. Target Suite Comparison

| Capability Area | Current `v0.1` | Target HoZ Suite (Pure Rust) |
| --- | --- | --- |
| **Project Storage** | `.zeus.json` (16 MiB cap, annotations only) | Transactional `.zeusdb` (`redb`), undo/redo history, snapshots, `.zeus.json` export |
| **Disassembly & Arch** | External Capstone 5 C lib; 7 ISAs; 550k cap | Pure-Rust decoders + encoders; x86/64, ARM64/32/Thumb, RISC-V 32/64, MIPS, PPC, AVR, Xtensa, eBPF, WASM, Dalvik, CIL |
| **Binary Loaders** | Basic Mach-O, ELF, PE, Raw | Full headers, PLT/GOT, relocs, `.eh_frame`/`.pdata`, ObjC/Swift/Go/Rust metadata, DWARF (`gimli`), PDB (`pdb`), demangling |
| **Static Analysis** | Linear sweep, simple direct calls & xrefs | Recursive descent + unwind/prologue recovery, switch tables, non-return detection, VTable/indirect resolution, FLIRT-style `.zsig`, `yara-x`, structural BinDiff |
| **Decompiler (`F5`)** | Register-level lifter, self-loops + `goto` | Multi-stage SSA decompiler: flag folding, local variables, type solver, full `if/else`/`for`/`while`/`switch`, interactive AST ↔ ASM sync |
| **Type System** | None | Full C/ABI type library, struct/enum/union editor, C header parser, DWARF/PDB import, stack frame editor |
| **Firmware (Binwalk++)** | Flat scan (7 types), single gzip expand | 100+ validated signatures, recursive Matryoshka extraction tree, pure-Rust SquashFS/CPIO/TAR/FAT/EXT/JFFS2/UBI/DTB-to-DTS/UEFI/IMG4, secret hunter, Hilbert map |
| **Patching & Assembly** | Read-only | Copy-on-write patch layer, in-place assembler & hex editor, patch diff manager, export & checksum/ad-hoc sign fixup |
| **Emulation & Dynamic** | None | Pure-Rust ZIR emulator (hooks, snapshots, decryptor), taint & bounded symbolic solver, GDB RSP client + native OS debugger (`mach2`/`ptrace`/Win32) |
| **Scripting & Plugins** | None | Embedded pure-Rust scripting (Rhai + RustPython) & Wasm plugin sandbox, interactive console, headless batch mode |
| **Desktop UI** | Fixed single-tab layout | Multi-pane docking (`egui_dock`), synchronized views, Sugiyama CFG + minimap, IDA-style nav bar, dark/light themes, keymap presets |
| **AI / MCP** | 11 read/note tools | Full RE agent toolkit (~30 tools): decompile/retype, emulate/decrypt, firmware unpack, YARA/sig scan, diff, patch, run scripts |

---

## 4. Phased Implementation Roadmap

### Phase 0 — Repository & Workspace Foundation (Weeks 1–2)
- [x] Establish clean standalone Git repository (`bnelabs/hand-of-zeus`).
- [x] Split monolithic `src/` into the Cargo workspace (`zeus-core`, `zeus-formats`, `zeus-arch`, `zeus-analysis`, `zeus-decompiler`, `zeus-firmware`, `zeus-agent`, `zeus-ui`) with **zero regressions** on the existing 33 tests.
- [x] Add CI workflow (`.github/workflows/ci.yml`: `cargo test`, `cargo clippy`, `cargo fmt --check`, cross-platform builds) and release-mode packaging in `package-macos.sh` (`--release`).
- [x] Introduce `zeus-core` memory map (`AddressSpace` + `Segment` permissions/overlays) and copy-on-write `PatchLayer`.
- [x] Implement `.zeusdb` transactional persistence using pure-Rust `redb` (preserving backward-compatible `.zeus.json` import/export) + command undo/redo stack.

### Phase 1 — Pure-Rust Disassembly, Formats & Deep Static Analysis (Weeks 3–6)
- [x] **Remove external Capstone C dependency (`build.rs`)**:
  - Integrate pure-Rust `iced-x86` (x86/x86-64 decode + encode).
  - Build/integrate pure-Rust decoders for ARM64 (`disarm64`), ARM/Thumb2 (`yaxpeax-arm`), RISC-V 32/64 (`raki`), safe zero-`unsafe` MIPS32/64, and AVR (`yaxpeax-avr`) + pure-Rust instruction encoder.
- [x] **Upgrade Binary Loaders & Debug Info (`zeus-formats`)**:
  - Add pure-Rust DWARF (`gimli`) and PDB (`pdb`) symbol/line/type loaders.
  - Add C++, Rust, and MSVC demanglers (`cpp_demangle`, `rustc-demangle`, `msvc-demangler`).
  - Parse ELF `.eh_frame` FDEs + embedded DWARF, PE `.pdata` runtime functions + TLS callbacks + exports/imports.
- [x] **IDA-Grade Static Analysis (`zeus-analysis`)**:
  - Upgrade to parallel `rayon` multi-section decoding (byte-proportional 4M instruction ceiling), switch jump-table discovery (`discover_jump_tables`), and non-returning function detection.
  - Build pure-Rust **Signature Matching (`.zsig`)** masked byte-pattern scanner + **Compiler/Packer/Mitigation Fingerprinting**.
  - Integrate pure-Rust **`yara-x`** scanning with bundled crypto-constant (AES/SHA/ChaCha/CRC) and security/PEM rule packs.

### Phase 2 — Zeus IR (ZIR), Type System & Real SSA Decompiler (Weeks 7–12)
- [x] **Design & Implement `zeus-ir` (ZIR)**:
  - Fixed-width bitvector operations (`Op::Select` conditional selects, structured indexed & writeback addressing), explicit memory spaces (`ram`, `stack`, `reg`, `const`, `temp`), canonical sub-register aliasing, calls, indirect transfers, and source-instruction address provenance.
  - Pure-Rust lifters from `zeus-arch` → ZIR for ARM64, x86-64, x86, ARM/Thumb, RISC-V 32/64.
- [x] **Type System (`zeus-types`)**:
  - Primitives, pointers, arrays, structs, unions, enums, typedefs, and function prototypes with platform ABI calling conventions (`SysVAmd64`, `Win64`, `Aapcs64`, `Aapcs32`, `RiscVLp64`, `Cdecl`, `Stdcall`, `Fastcall`).
  - Pure-Rust C declaration/header parser + ABI struct/union layout calculator + DWARF/PDB type importer.
- [x] **Multi-Stage Decompiler (`zeus-decompiler`)**:
  - Cooper–Harvey–Kennedy Dominator Tree + Cytron et al. Minimal SSA ($\phi$-nodes) construction.
  - Fixed-point optimization passes: dead code elimination, constant folding, algebraic simplification, copy/constant propagation, same-block pure expression folding, ABI call-argument recovery, and `TypeLibrary` struct field dereferences (`->`).
  - Dominator-based structured control-flow recovery (`if/else`, `if`, `while`, `switch/case`) with clean `goto` fallback for irreducible graphs and full line ↔ instruction address mapping.

### Phase 3 — Binwalk++ Firmware & Binary Forensics Suite (Weeks 13–16)
- [x] **Deep Signature & Recursive Extraction Engine (`zeus-firmware`)**:
  - Expanded validated signature scanner (U-Boot, UEFI FV, SquashFS, DTB, gzip, XZ, Zstd, BZip2, LZ4, CPIO newc, RomFS, Android Boot/Sparse, embedded ELF/PE/Mach-O, Cortex-M) with SHA-256 cycle & zip-bomb guards.
  - Pure-Rust decompressors: gzip, zlib, XZ/LZMA (`lzma-rs`), Zstd (`ruzstd`), BZip2 (`bzip2-rs`), LZ4 (`lz4_flex`).
  - Pure-Rust filesystem & partition parsers: **SquashFS** (`backhand` + pure-Rust gzip/lz4/xz/lzma/zstd `CompressionAction`), CPIO `newc`, POSIX `ustar` TAR, **FAT12/16/32**, **EXT2/3/4**, **UEFI PI FFS (`_FVH`)**, and GPT & MBR partition tables.
  - **UEFI & Embedded**: Spec-exact pure-Rust **DTB → DTS decompiler** and **ARM CMSIS-SVD** XML peripheral register mapper (`roxmltree`).
- [x] **Virtual Extraction Tree & Firmware Triage**:
  - Recursive Matryoshka `extract_recursive` producing an in-memory `ExtractionTree` with SHA-256 provenance and depth/budget protection.
  - Built-in firmware triage scanner (`triage_bytes`): PEM private keys/certs, `/etc/shadow` hashes, AWS keys, hardcoded secrets, URLs, and insecure services.
- [x] **Visual Forensics**:
  - Shannon entropy, Chi-square byte uniformity statistic, and **2D Hilbert space-filling curve binary map** (`hilbert_map`).

### Phase 4 — Patching, Binary Diffing & Power-User Workstation UI (Weeks 17–20)
- [x] **Non-Destructive Patching & Assembly**:
  - Assemble instructions in place (`x86`/`x86-64` via `iced-x86`, ARM64 `add`/`sub`/`cmp`/`b.<cond>`/`cbz`/`cbnz`, ARM/Thumb/RISC-V encoders), NOP selected instruction, edit & toggle patches non-destructively via CoW `PatchLayer` + full `.zeusdb` persistence and Undo/Redo history.
  - Patch Manager & Assembler dialog + Export Patched Binary (`zeus-formats::patch_export` with Windows PE Optional Header CheckSum and Mach-O SHA-256 `CS_CodeDirectory` ad-hoc re-signing).
- [x] **Structural Binary Diffing (BinDiff-class)**:
  - Multi-pass structural function & instruction matcher (`zeus-analysis::bindiff::diff_analyses`) matching by symbol name, exact mnemonic hash, and CFG/callee/mnemonic similarity score with line-level instruction diffing.
- [x] **Multi-Pane Workstation UI (`zeus-ui`)**:
  - Synchronized side-by-side Split Assembly/CFG + Pseudocode workspace mode (`split_view`) plus interactive workstation panels (Patch Manager & Assembler, Emulation & Taint, Script Console, BinDiff, Firmware & Forensics, Security/YARA-X, C Header / Type Library Editor).
  - Toggleable ZIR SSA Decompiler mode (`use_ssa_decompiler`) with live `TypeLibrary` signature application, CFG Zoom (`0.4x`–`2.0x`), and runtime `TraceOverlay` hit badges.
  - IDA-style top horizontal **Navigation Band** (`nav_bar.rs`), **dynamic Dark/Light theme Palette**, and **Keymap Presets** (HoZ, IDA, Ghidra).

### Phase 5 — Pure-Rust Emulation, Taint & Live Debugging (Weeks 21–26)
- [x] **Pure-Rust ZIR Emulator (`zeus-dynamic::emu`)**:
  - `ZirEmulator` executes any lifted function over ZIR + CoW memory overlay backed by `AddressSpace` (any ISA on any host), with sub-register-correct writes, endian-aware loads/stores, step budgets, breakpoints, call stubs, indirect-target observation, and deterministic `snapshot()`/`restore()` time-travel.
  - **Emulate-to-Decrypt**: `emulate_analysis_function` runs a routine with seeded registers/buffers and recovers decrypted strings from emulator-written memory (verified on a real x86-64 XOR decoder loop).
- [x] **Taint Analysis & Bounded Interval Reasoning (`zeus-dynamic::taint`)**:
  - Fixed-point forward ZIR taint propagation from register/stack sources to sinks (memory write address/value, call arguments, indirect call/branch targets, branch conditions, return values).
  - Unsigned bitvector interval analyzer resolving opaque predicates and value ranges.
- [x] **Pure-Rust Live Debugging (`zeus-dynamic::gdb_rsp`, `zeus-dynamic::native`)**:
  - **GDB Remote Serial Protocol** client in pure Rust (framing, checksums, escaping, RLE, ACK/NoAck, `qSupported`, `qXfer:features:read:target.xml` + `decode_g_packet`, `g`/`G`, `m`/`M`, `Z`/`z` breakpoints & watchpoints, `s`, `c`, `D`, stop-reply parsing).
  - `EmulatedDebugSession` (step, continue, breakpoints, checkpoints & rewind) + **Trace Overlay** + consent-gated `NativeProcessHandle` (`mach2` on macOS, `nix` ptrace on Linux).

### Phase 6 — Embedded Scripting, Plugin Sandbox & Autonomous MCP Suite (Weeks 27–30)
- [x] **Zero-Dependency Scripting (`zeus-script`)**:
  - Embedded pure-Rust **Rhai** engine (`ZeusScript`) and **WebAssembly (`wasmi`)** plugin host (`WasmPlugin`) with fuel/memory bounds and headless `zeus run` execution.
- [x] **Expanded MCP & Headless Automation (`zeus-agent`)**:
  - 21 MCP tools plus **SARIF v2.1.0** (`zeus report --format sarif`) and **Markdown** (`zeus report --format markdown`) triage report generation.
- [x] **Hardening & Continuous Verification (P0–P3)**:
  - Adversarial `fuzz_resilience` suites (`zeus-formats`, `zeus-arch`, `zeus-firmware`) + `fuzz/` libFuzzer target, CI `-D warnings` clippy enforcement, and dynamic dark mode.

---

## 5. Pure-Rust Crate Selection Matrix

| Subsystem | Candidate Pure-Rust Crates / Approach | Notes |
| --- | --- | --- |
| Embedded DB | `redb` | Pure Rust, ACID, zero C/SQLite build issues |
| Parallelism | `rayon` | Work-stealing analysis & scanning |
| Binary Formats | Custom pure-Rust parsers, `gimli` (DWARF), `pdb` (PDB), `sha2` | Strict bounds checks, Mach-O CodeDirectory & PE CheckSum fixup |
| Demangling | `cpp_demangle`, `rustc-demangle`, `msvc-demangler`, custom Swift | Zero C++ ABI dependency |
| Disasm / Asm | Pure-Rust: `iced-x86`, `disarm64`, `yaxpeax-arm`, `yaxpeax-avr`, `raki`, safe `decode_mips`, `encode.rs` | Zero external `libcapstone.a` |
| Pattern / YARA | `yara-x` (pure Rust), masked `.zsig`, `aho-corasick`, `memchr` | Crypto/PEM rules + BinDiff |
| Firmware / FS | `backhand` (pure-Rust SquashFS `CompressionAction`), `lzma-rs`, `ruzstd`, `flate2`, `bzip2-rs`, `lz4_flex`, FAT/EXT/UEFI FFS/DTB/CPIO/TAR/GPT/MBR, `roxmltree` SVD | Recursive extraction + 2D Hilbert map |
| UI & Workstation | `eframe`, `egui`, split view, navigation band, dynamic `Palette` dark/light themes, HoZ/IDA/Ghidra keymaps, Emulation/Script/BinDiff/Firmware/Patch/YARA/Types panels, CFG zoom | Pure-Rust GUI |
| Scripting / Plugins | `rhai` (`ZeusScript`), `wasmi` + `wat` (`WasmPlugin`) | Bounded & fuel-metered, zero external interpreter |
| Native & Dynamic | ZIR VM (`ZirEmulator`), ZIR Taint & Intervals, Pure-Rust TCP GDB RSP client (`GdbRspClient`), `NativeProcessHandle` (`mach2`/`nix`), Trace Overlay | Consent-gated live attach |

---

## 6. Verification & Quality Gates (Every Phase)

1. **Hermetic Build Gate:** `cargo build --release` and `cargo test` must succeed with **zero** system C libraries (after Phase 1 removes Capstone) and **zero** external runtime binaries on macOS (arm64), Linux (x86_64/arm64), and Windows (x86_64).
2. **Corpus & Differential Test Suite:** Maintain self-authored multi-architecture fixture binaries (ELF, Mach-O, PE, Cortex-M, mixed firmware, SquashFS/UEFI, obfuscated/packed samples) verifying disassembly accuracy, decompiler output quality, extraction hashes, emulation outputs, and MCP schema contracts.
3. **Fuzzing & Safety Gate:** Fuzz every parser (`zeus-formats`, `zeus-firmware`, `zeus-arch`) with `cargo-fuzz` to guarantee untrusted/malicious binaries never panic or OOM.
4. **Performance Benchmarks:** Track startup time, full analysis time on 10 MB+ real binaries, decompilation latency (<100 ms median per function), and UI frame times (60 FPS).
