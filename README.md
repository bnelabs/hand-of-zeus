<div align="center">

# Hand of Zeus (HoZ)

**Self-contained, pure-Rust reverse-engineering workstation, SSA decompiler, firmware forensics suite, dynamic VM, and 39-tool MCP server.**

[![Rust Edition 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Workspace Crates](https://img.shields.io/badge/workspace-16%20crates-2ea44f.svg)](Cargo.toml)
[![MCP Server](https://img.shields.io/badge/MCP%20tools-39%20agent--ready-6f42c1.svg)](docs/wiki/MCP-and-AI-Agents.md)
[![Host Suites](https://img.shields.io/badge/verified%20suites-81%20%2F%2081-brightgreen.svg)](docs/N10_COMPARISON.md)

[Wiki](docs/wiki/Home.md) · [MCP & AI Agents](docs/wiki/MCP-and-AI-Agents.md) · [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [Architecture](docs/wiki/Architecture.md) · [Phase N10 Benchmarks](docs/N10_COMPARISON.md)

</div>

---

**Hand of Zeus (HoZ)** combines static disassembly, a typed Value + Memory SSA decompiler, a pure-Rust SLEIGH compiler, Swift/ObjC/`dyld_shared_cache` analysis, Android/IL2CPP/Wasm support, recursive firmware extraction, symbolic MBA/SMT deobfuscation, ZIR emulation & time-travel debugging, multiplayer CRDT sync, 1-click compilable-C11 project recompilation (`zeus export-c`), and an autonomous **39-tool MCP server** in a zero-C-dependency Rust codebase (`#![forbid(unsafe_code)]` across formats, SLEIGH, managed parsers, and safe core engines).

## Contents

- [Quick Start (GUI, CLI & AI Agents)](#quick-start-gui-cli--ai-agents)
- [Capabilities Overview](#capabilities-overview)
- [Documentation & Wiki](#documentation--wiki)
- [Build & Packaging](#build--packaging)
- [Verification & Engineering Reports](#verification--engineering-reports)

---

## Quick Start (GUI, CLI & AI Agents)

### 1. Connect an AI Agent via MCP (`zeus-headless --mcp`)

Every capability in Hand of Zeus is exposed over newline-delimited JSON-RPC stdio (`38` core tools + `zeus_save_findings` when `--output-dir` is set). Drop this into Claude Desktop, Cursor, or any MCP client, or copy it directly from the GUI under **Help → AI access settings… → Copy MCP settings**:

```json
{
  "mcpServers": {
    "hand-of-zeus": {
      "command": "/path/to/zeus-headless",
      "args": ["--mcp", "--output-dir", "/path/to/findings", "--", "/path/to/target-or-project"]
    }
  }
}
```

> [!TIP]
> **Agents:** Start with [AGENTS.md](AGENTS.md), [llms.txt](llms.txt), and [Wiki → MCP & AI Agents](docs/wiki/MCP-and-AI-Agents.md) for exact schemas, `limit <= 64` cursor pagination, revision-guarded mutations, and playbooks.

### 2. Run from the Command Line

```sh
# Overview, runtime metadata (Swift/ObjC/Go/C++), binary diffing & SARIF/Markdown reports
zeus inspect "/path/to/binary"
zeus metadata "/path/to/macho"
zeus compare "/path/to/v1" "/path/to/v2"
zeus report --format sarif "/path/to/firmware.bin" --firmware

# Build an ACID redb project index (.zeusdb), then reopen and query
zeus index --output "/path/to/project.zeusdb" "/path/to/binary"
zeus inspect --project "/path/to/project.zeusdb"

# Export an entire binary or .zeusdb project into a standalone compilable C11 project
zeus export-c "/path/to/binary" --out "/tmp/rebuilt-c" --verify-compile

# Call any of the 39 MCP tools directly as JSON from shell scripts
zeus-headless tools
zeus-headless tool zeus_decompile_ssa --args '{"location":"_main","fold_arc":true}' "/path/to/binary"
zeus-headless tool zeus_dsc --args '{"action":"index_build","images":["CoreFoundation","Foundation"],"output":"/tmp/dsc.zeusdb"}' "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"

# Execute sandboxed Rhai/Wasm scripts or P-256-signed registry plugins
zeus run script.rhai "/path/to/binary"
zeus plugin verify plugins/capa-attck --trusted-keys plugins/TRUSTED_KEYS.toml
zeus plugin run capa-attck --registry plugins --trusted-keys plugins/TRUSTED_KEYS.toml -- "/path/to/binary"
```

### 3. Desktop Workstation (`zeus`)

Launch `zeus` and drop any native binary, `dyld_shared_cache`, firmware dump, APK/DEX/.NET/Wasm package, or `.zeusdb` project into the window:

- `⌘K` / `Ctrl+K` scored fuzzy Command, Symbol, String, Plugin & Layout Palette (`offset 0x...`, layout presets, signed plugins)
- Span-tagged clickable AST pseudocode (`Var`, `Func`, `Field`, `Type`, `Const`, `Addr`) with multi-occurrence highlighting & synchronized Disassembly/CFG/Hex panes
- Analyst muscle-memory hotkeys (`G` jump w/ `func+0x10`/`file:0x...`, `Tab` Pseudocode/Disasm, `Space` CFG/Linear, `N` inline var/symbol rename, `Y` inline retype/prototype, `;` inline comment, `X` Xrefs w/ live preview, `Shift+E` byte export/XOR/AES-128 preview)
- Serializable dockable split-tree layouts (`Static Triage`, `Decompiler Focus`, `Live Debug + TTD`, `Multiplayer Review`), Inline Struct/Enum offset-ruler Editor, Visual 3-way CRDT Conflict Diff & Structural BinDiff + Pseudocode Diff, TLS/OIDC `zeus-sync` settings, Symbol Server / `.dSYM` cache, and Live Debugger panel (`⌘Z`/`⌘⇧Z` Undo/Redo)

---

## Capabilities Overview

| Domain | Highlights | Wiki Deep Dive |
|---|---|---|
| **Static & Typed SSA Decompiler** | Parallel + on-demand decoding (`redb` working set), Value + Memory SSA, HIR typed expressions, inter-procedural arity & range inference, C++ RTTI/vtable dispatch, WARP v2 & FLIRT `.pat`, offline `.pdb`/`.dSYM`/`.debug`, **YARA-X**, structural **BinDiff** | [Architecture](docs/wiki/Architecture.md) |
| **Apple Swift 5/6, ObjC & DSC** | `__swift5_types`/`_fieldmd`/`_protos`/`_proto`/`_assocty`/`_async`, `*WP`/`*WV`/`*Ma`/`*Tu`/`TY0_`/`TQ0_` recovery, VWT & witness-table call/tail resolution, `x20`/`x21`/`x22` ABI, `fold_arc` toggle, global/stack/`__block` reconstruction, **bounded streaming cross-image DSC `redb` graph (`191.73 MiB` RSS for 10 frameworks / `604,872` edges)** | [Apple Swift, ObjC & DSC](docs/wiki/Apple-Swift-ObjC-and-DSC.md) |
| **Multi-ISA & SLEIGH Engine** | Native decoders & ZIR lifters for **x86/x64** (AVX-512/FMA), **ARM64/`arm64e`/SVE**, **ARM/Thumb-2** (`$a`/`$t`/`$d` + `blx`), **RISC-V 32/64 + RVV 1.0**, **PPC32/PPC64 VSX/AltiVec**, **MIPS32/64**, **AVR**, **eBPF**, **SH4/TriCore/Xtensa**, **Wasm 2.0** (all 236 `0xFD` SIMD128 + `"linking"`), plus `#![forbid(unsafe_code)]` `.slaspec` compiler & `.zsla` v2 bitmask decision tree (`1.180 ms` warm) | [Architectures & SLEIGH](docs/wiki/Architectures-and-SLEIGH.md) |
| **Deobfuscation, VM & Debugging** | Multi-var (9–16) **MBA**, **GF(2) ANF**, **S-box** reduction & bounded **CEGIS**, optional **Z3 SMT** proofs, **OLLVM** CFF/BCF unflattening, multi-layer nested & rolling-key **VM devirtualizer**, **exception-driven CFG** (`lift_exceptions`), **shadow-clean-read** anti-tamper defeat & **W^X unpacker** + PE64 (`.idata2`/`.pdata2`/RIP IAT), ELF & Mach-O rebuilder, **ZIR VM**, forward & backward **taint backslice**, **ARM64 + x86_64 JIT `@stalk_ttd`**, **disk-backed LZ4 `redb` 2M-step streaming TTD (`26.0 MiB` RSS)**, live **ObjC/Swift/C probe templates**, offline `.dSYM`/`.pdb`/Build-ID symbolication, **`zeus-stub`** GDB RSP, Windows `.dmp`/`PAGEDU64` kernel dumps, Apple Hypervisor (`EL2`) | [Deobfuscation & Debugging](docs/wiki/Deobfuscation-Dynamic-and-Debugging.md) |
| **Android, .NET/NativeAOT & IL2CPP** | `#![forbid(unsafe_code)]` fuzz-hardened **Android** multi-DEX/AXML/ARSC + `@kotlin.Metadata` + coroutine/`String`-`switch`/R8 recovery + JNI `RegisterNatives`; modern **C#** (`async`/`await`, `yield`, LINQ closures, `using`/`foreach`/`lock`, `switch` expr, `record`s) + **.NET NativeAOT** (`RTR\0`/`DehydratedData`/`MethodTable`) & R2R; hardened **Unity IL2CPP** (stripped headers, `.init_array` ZIR probing, Wasm/IPC decryptors); plus **Binwalk++** recursive firmware extraction | [Managed, Mobile & Firmware](docs/wiki/Managed-Mobile-and-Firmware.md) |
| **Plugins, Collab & Proof Chains** | Sandboxed **Rhai**, **Wasm (`wasmi`)**, and **IPC JSON-RPC** (`sdk/python`, `sdk/rust`) plugins; **P-256 + SHA-256 signed plugin registry** (`zeus-plugin.toml`, `plugins/TRUSTED_KEYS.toml`), **`ida_compat.py`** (IDAPython) & **`binja_compat.py`** (Binary Ninja) shims, **11 signed first-party plugins** (`capa-attck`, `crypto-hunter`, `go-rust-meta`, `syscall-annotator`, `coverage-import`, `vtable-rebuilder`, `anti-debug-hunter`, `gadget-finder`, `c2-config-extractor`, `sigpack-bridge`, `quick-export`); CRDT `.zeuslog` Git 3-way merges + **`zeus-sync`** server; closed-loop `zeus_verify` hypotheses + **ECDSA P-256** evidence chains | [Plugins, Collab & Verify](docs/wiki/Plugins-Collaboration-and-Verification.md) |

---

## Documentation & Wiki

| Document | Purpose |
|---|---|
| **[Wiki Home](docs/wiki/Home.md)** | Top-level Wiki index organized by persona (Analyst, AI Agent, Contributor) |
| **[MCP & AI Agents](docs/wiki/MCP-and-AI-Agents.md)** | All **39 MCP tools**, stdio JSON configs, pagination rules, and playbooks |
| **[AGENTS.md](AGENTS.md)** | Contributor & autonomous agent rules (workspace crates, Cargo env/flags, safety invariants) |
| **[llms.txt](llms.txt)** | Standard LLM index of all Markdown entry points, Wiki pages, and benchmarks |
| **[Architecture](docs/wiki/Architecture.md)** & **[MECHANICS.md](MECHANICS.md)** | 16-crate workspace diagram, `.zeusdb` `redb` tables, zero-`unsafe` boundaries |

---

## Build & Packaging

Requires only a modern **Rust** toolchain — **zero external C disassembly libraries or runtime dependencies**:

```sh
# Check formatting, lint (0 warnings), and run full workspace tests
cargo fmt --check
YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings
YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2

# Build release desktop app (with GUI)
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus -j 2

# Build lightweight headless MCP / CLI / stub / sync binaries (no GUI deps)
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus \
  --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2

# Optional macOS Finder .app bundle (includes bundled headless binary)
./package-macos.sh
```

> [!NOTE]
> Prefix Cargo commands with `YRX_REGENERATE_MODULES_RS=false` so `yara-x` skips build-time module regeneration, and use `-j 2` on memory-constrained (`16 GiB`) hosts.

---

## Verification & Engineering Reports

Hand of Zeus is verified across **81 host end-to-end verification suites** (`benchmarks/`) against real Clang (`-O0`–`-O3`), Swift 6.4, Rust, .NET 10 (managed & NativeAOT), Android, WebAssembly, RISC-V, PowerPC, ARM/Thumb binaries, Rosetta 2 `x86_64`, the live macOS `dyld_shared_cache` & `/System/Applications/Calculator.app`, signed first-party + IDAPython/Binary Ninja plugins, 1-click compilable-C11 recompilation, and deterministic headless `egui` UI workstation flows:

- Latest Milestone: **[Phase N10 1-Click Compilable-C11 Recompilation Engine (`zeus export-c` / `zeus_export_c`)](docs/N10_COMPARISON.md)** — `81` cumulative host suites (`4 / 4` Phase N10 suites passing at `42.3–45.38 MiB < 200 MiB` Peak RSS: zero-pseudo-intrinsic C11 lowering across ARM64/x86-64/Wasm, Darwin ARM64 & SysV x86-64 ABI-exact variadic recovery, Mach-O chained fixup & ELF relocation table synthesis, 100%-untouched `make` builds across the stripped `-O2` Scientific Calculator `60/60 + 4/4`, 3-binary algorithmic C gauntlet `60/60`, Rust `#![no_std]` `20/20` + Wasm `18/18`, and cross-ISA `x86_64` `26/26` + `.zeusdb` MCP `zeus_export_c` `10/10`).
- Full Milestone History:
  [ROADMAP](docs/ROADMAP_M9_M16.md) · [M10](docs/M10_COMPARISON.md) · [M11](docs/M11_COMPARISON.md) · [M12](docs/M12_COMPARISON.md) · [M13](docs/M13_COMPARISON.md) · [M14](docs/M14_COMPARISON.md) · [M15](docs/M15_COMPARISON.md) · [M16](docs/M16_COMPARISON.md) · [N1](docs/N1_COMPARISON.md) · [N2](docs/N2_COMPARISON.md) · [N2.5](docs/N2_5_COMPARISON.md) · [N3](docs/N3_COMPARISON.md) · [N4](docs/N4_COMPARISON.md) · [N5](docs/N5_COMPARISON.md) · [N5.5](docs/N5_5_COMPARISON.md) · [N6](docs/N6_COMPARISON.md) · [N7](docs/N7_COMPARISON.md) · [N7.5](docs/N7_5_COMPARISON.md) · [N8](docs/N8_COMPARISON.md) · [N9](docs/N9_COMPARISON.md) · [N10](docs/N10_COMPARISON.md)
- Dependencies & Attribution: [CREDITS.md](CREDITS.md) · [LICENSE](LICENSE) (`MIT`)
