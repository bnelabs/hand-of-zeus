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
- [ ] Split monolithic `src/` into the Cargo workspace (`zeus-core`, `zeus-formats`, `zeus-arch`, `zeus-analysis`, `zeus-decompiler`, `zeus-firmware`, `zeus-agent`, `zeus-ui`) with **zero regressions** on the existing 33 tests.
- [ ] Add CI workflow (`.github/workflows/ci.yml`: `cargo test`, `cargo clippy`, `cargo fmt --check`, cross-platform builds) and release-mode packaging in `package-macos.sh` (`--release`).
- [ ] Introduce `zeus-core` memory map (`AddressSpace` + `Segment` permissions/overlays) and copy-on-write `PatchLayer`.
- [ ] Implement `.zeusdb` transactional persistence using pure-Rust `redb` (preserving backward-compatible `.zeus.json` import/export) + command undo/redo stack.

### Phase 1 — Pure-Rust Disassembly, Formats & Deep Static Analysis (Weeks 3–6)
- [ ] **Remove external Capstone C dependency (`build.rs`)**:
  - Integrate pure-Rust `iced-x86` (x86/x86-64 decode + encode).
  - Build/integrate pure-Rust decoders for ARM64, ARM/Thumb2, and RISC-V 32/64 (plus MIPS, AVR, Xtensa, eBPF in follow-on passes).
- [ ] **Upgrade Binary Loaders & Debug Info (`zeus-formats`)**:
  - Add pure-Rust DWARF (`gimli`) and PDB (`pdb`) symbol/line/type loaders.
  - Add C++, Rust, Swift, MSVC, and Objective-C demanglers.
  - Parse ELF `.eh_frame`/PLT/GOT/relocations, PE `.pdata`/exports/imports/TLS/Rich header, Mach-O `LC_DYLD_CHAINED_FIXUPS`, exports trie, Objective-C classes/selectors, Go `pclntab` / Rust panic metadata.
- [ ] **IDA-Grade Static Analysis (`zeus-analysis`)**:
  - Replace eager linear sweep with **parallel recursive-descent + unwind-guided disassembly** (eliminate the 550k instruction limit).
  - Implement jump-table / switch recovery, thunk & tail-call resolution, non-returning function propagation, and data/pointer xref discovery.
  - Build pure-Rust **Signature Matching (`.zsig`)** (masked byte-pattern trie for standard library / compiler identification) + **Compiler/Packer Fingerprinting** (UPX, Go, Rust, PyInstaller, .NET, Swift).
  - Integrate pure-Rust **`yara-x`** scanning with bundled crypto-constant (AES/SHA/ChaCha/RSA/CRC) and capability rule packs.

### Phase 2 — Zeus IR (ZIR), Type System & Real SSA Decompiler (Weeks 7–12)
- [ ] **Design & Implement `zeus-ir` (ZIR)**:
  - Fixed-width bitvector operations, explicit memory spaces (`ram`, `stack`, `reg`, `const`), flags, calls, indirect transfers, and source-instruction address provenance.
  - Lifters from `zeus-arch` → ZIR for ARM64, x86-64, x86, ARM/Thumb, RISC-V 32/64 (plus optional pure-Rust SLEIGH `.sla` table loader for long-tail ISAs).
- [ ] **Type System (`zeus-types`)**:
  - Primitives, pointers, arrays, structs, unions, enums, bitfields, typedefs, and function prototypes with platform ABI calling conventions.
  - Pure-Rust C declaration/header parser + DWARF/PDB type importer + interactive struct/stack-frame layout editor.
- [ ] **Multi-Stage Decompiler (`zeus-decompiler`)**:
  - CFG + Dominator Tree + SSA ($\phi$-nodes) construction.
  - Optimization passes: dead code elimination, constant/copy propagation, expression simplification, condition/flag folding, stack-slot & register promotion to typed local variables, calling-convention argument/return recovery.
  - Type inference & user override propagation (rename variable `N`, retype `Y`, split/merge vars).
  - Control-flow structuring (`if/else`, `while`, `for`, `do-while`, `switch/case`, `&&`/`||`, `break`/`continue`) with clean fallback only for truly irreducible graphs.
  - Full AST-token ↔ assembly ↔ file-offset bidirectional mapping.

### Phase 3 — Binwalk++ Firmware & Binary Forensics Suite (Weeks 13–16)
- [ ] **Deep Signature & Recursive Extraction Engine (`zeus-firmware`)**:
  - Expand signature engine to 100+ validated formats (zero false-positive magic-only matches) with cycle/zip-bomb protection.
  - Pure-Rust decompressors: gzip, zlib, raw deflate, LZMA/XZ (`lzma-rs`), Zstd (`ruzstd`), BZip2 (`bzip2-rs`), LZ4 (`lz4_flex`), Brotli.
  - Pure-Rust filesystem parsers & extractors: **SquashFS** (`backhand`), CPIO, TAR, FAT12/16/32 (`fatfs`), EXT2/3/4, CramFS, RomFS, JFFS2, UBI/UBIFS, Android Sparse/Boot, ISO9660, Apple IMG4/ASN.1.
  - **UEFI & Embedded**: Full PI Firmware Volume/FFS/GUID-section recursive unpacking, DTB → human-readable **DTS decompiler**, GPT/MBR partition parser, **ARM CMSIS-SVD** peripheral register annotation for Cortex-M / MCU firmware.
- [ ] **Virtual Extraction Tree & Firmware Triage**:
  - Browse extracted filesystems in-app without dumping clutter to disk; double-click any embedded ELF/Mach-O/PE/script/config to open it directly in the workspace.
  - Built-in firmware triage scanner: hardcoded credentials/keys/certificates, URLs/IPs, insecure service configs, known vulnerable binaries.
- [ ] **Visual Forensics**:
  - Interactive Shannon entropy + chi-square curves + **2D Hilbert binary visualization** to spot encrypted blobs, compressed regions, code, padding, and tables at a glance.

### Phase 4 — Patching, Binary Diffing & Power-User Workstation UI (Weeks 17–20)
- [ ] **Non-Destructive Patching & Assembly**:
  - Assemble instructions in place (x86/x86-64 via `iced-x86`, ARM64/ARM/Thumb/RISC-V pure-Rust encoders), NOP ranges, invert branches, edit hex bytes.
  - Patch Manager dialog (review/toggle/revert individual patches) + Export Patched Binary (with PE checksum recalculation and Mach-O ad-hoc signature refresh).
- [ ] **Structural Binary Diffing (BinDiff-class)**:
  - Match functions across two binaries using callgraph topology, CFG hashes, constant/string fingerprints, and normalized ZIR hashes.
  - Side-by-side synchronized Diff View for matched/changed functions (CFG, Assembly, and Pseudocode diff) — critical for patch-diffing & CVE analysis.
- [ ] **Multi-Pane Docking UI (`zeus-ui`)**:
  - Migrate to `egui_dock` supporting arbitrary split panes, floating windows, and saved workspace layouts.
  - Synchronized cursor groups (clicking a line in Pseudocode moves Linear, CFG Graph, Hex, and Inspector together).
  - Upgrade CFG Graph: Sugiyama layered layout, edge routing, zoom/pan, minimap, basic-block coloring.
  - Add IDA-style top **Navigation Band**, **Types/Structs pane**, **Strings/Xrefs/Imports/Exports/YARA** filterable tables, **Dark & Light themes**, and **Keymap Presets** (HoZ, IDA, Ghidra).

### Phase 5 — Pure-Rust Emulation, Taint & Live Debugging (Weeks 21–26)
- [ ] **Pure-Rust ZIR Emulator (`zeus-dynamic::emu`)**:
  - Execute any function or address range directly over ZIR + CoW virtual memory without Unicorn or host CPU constraints (emulate ARM64/Thumb/RISC-V/MIPS on any host!).
  - Hooks (per-instruction, memory read/write/exec, unmapped access, syscall/API stubbing), deterministic snapshots & time-travel rewind.
  - Built-in **"Emulate to Decrypt / Resolve"** workflow: select a string-decryption routine or obfuscated jump target, run in sandbox, and automatically annotate recovered strings/targets back into `.zeusdb`.
- [ ] **Taint Analysis & Bounded Symbolic Execution**:
  - Forward/backward ZIR taint propagation (e.g., trace network/file input to `memcpy`/`system`/format-string sinks).
  - Pure-Rust bitvector interval/constraint solver for resolving opaque predicates, switch bounds, and dead branches.
- [ ] **Pure-Rust Live Debugger (`zeus-dynamic::dbg`)**:
  - **GDB Remote Serial Protocol (RSP)** client in pure Rust — connects directly to QEMU, OpenOCD/JTAG/SWD hardware probes, `gdbserver`, and kernel debuggers.
  - **Native OS Backends** via direct OS APIs (no external `lldb`/`gdb` binary): Mach exception ports (`mach2`) on macOS, `ptrace` on Linux, Win32 Debug API on Windows.
  - Breakpoints, watchpoints, single-step, register/stack/memory views, dynamic module rebasing, and **Trace Overlay** (paint executed basic blocks & captured runtime register/pointer values right onto the static CFG and decompiler!).

### Phase 6 — Embedded Scripting, Plugin Sandbox & Autonomous MCP Suite (Weeks 27–30)
- [ ] **Zero-Dependency Scripting (`zeus-script`)**:
  - Embed pure-Rust **Rhai** (fast native automation) and **RustPython** (pure-Rust Python 3 compatibility — no system Python needed!) with a clean `zeus` RE API.
  - Embed pure-Rust **Wasm (`wasmi`)** plugin host for safe, portable community loaders, architectures, and analysis passes.
  - In-app interactive REPL/Script Editor + headless `zeus run <script>` batch execution.
- [ ] **Expanded MCP & Headless Automation (`zeus-agent`)**:
  - Expand MCP tools to cover the full suite: `zeus_types`, `zeus_retype`, `zeus_yara`, `zeus_signatures`, `zeus_diff`, `zeus_firmware_extract`, `zeus_emulate`, `zeus_taint`, `zeus_patch`, `zeus_script`, and `zeus_debug_*` (with explicit user-gated safety controls for live process attachment and binary export).
  - Add batch SARIF / JSON / Markdown report generation for automated triage pipelines.

---

## 5. Pure-Rust Crate Selection Matrix

| Subsystem | Candidate Pure-Rust Crates / Approach | Notes |
| --- | --- | --- |
| Embedded DB | `redb` | Pure Rust, ACID, zero C/SQLite build issues |
| Parallelism | `rayon` | Work-stealing analysis & scanning |
| Binary Formats | Custom + `goblin` / `object`, `gimli` (DWARF), `pdb` (PDB) | Retain strict bounds checks & exact file-offset maps |
| Demangling | `cpp_demangle`, `rustc-demangle`, `msvc-demangler`, custom Swift | Zero C++ ABI dependency |
| Disasm / Asm | `iced-x86` (x86/64); pure-Rust ARM64/ARM/Thumb/RISC-V/MIPS/WASM/Dalvik | Replaces external `libcapstone.a` |
| Pattern / YARA | `yara-x` (pure Rust), `aho-corasick`, `memchr` | Fast multi-pattern + YARA compatibility |
| Firmware / FS | `backhand` (SquashFS), `lzma-rs`, `ruzstd`, `flate2`, `bzip2-rs`, `lz4_flex`, `fatfs`, `fdt` | Pure Rust recursive unpacking |
| UI & Docking | `eframe`, `egui`, `egui_dock`, `egui_extras` | Builds on existing HoZ UI investment |
| Scripting / Plugins | `rhai`, `rustpython-vm`, `wasmi` | 100% pure Rust, no external runtime |
| Native Debug | Pure-Rust GDB RSP + OS crates (`mach2` / `nix` / `windows-sys`) | Zero external `gdb`/`lldb` binary |

---

## 6. Verification & Quality Gates (Every Phase)

1. **Hermetic Build Gate:** `cargo build --release` and `cargo test` must succeed with **zero** system C libraries (after Phase 1 removes Capstone) and **zero** external runtime binaries on macOS (arm64), Linux (x86_64/arm64), and Windows (x86_64).
2. **Corpus & Differential Test Suite:** Maintain self-authored multi-architecture fixture binaries (ELF, Mach-O, PE, Cortex-M, mixed firmware, SquashFS/UEFI, obfuscated/packed samples) verifying disassembly accuracy, decompiler output quality, extraction hashes, emulation outputs, and MCP schema contracts.
3. **Fuzzing & Safety Gate:** Fuzz every parser (`zeus-formats`, `zeus-firmware`, `zeus-arch`) with `cargo-fuzz` to guarantee untrusted/malicious binaries never panic or OOM.
4. **Performance Benchmarks:** Track startup time, full analysis time on 10 MB+ real binaries, decompilation latency (<100 ms median per function), and UI frame times (60 FPS).
