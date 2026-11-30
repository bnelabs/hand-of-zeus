# Architecture

Hand of Zeus (`HoZ`) is a **16-crate Rust Workspace (`edition = "2024"`, resolver `3`)** designed so the exact same loader, IR, SSA decompiler, dynamic VM, and `redb` project store power the **desktop GUI (`zeus`)**, **headless CLI (`zeus-headless`)**, **remote debug stub (`zeus-stub`)**, **multiplayer server (`zeus-sync`)**, and **MCP stdio agent server**.

---

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    Bin["Input Binary / Firmware / Package / DSC"] --> ByteSrc["zeus-core::ByteSource\n(Immutable mmap > 32 MiB)"]
    ByteSrc --> Formats["zeus-formats\nMach-O / ELF / PE / Wasm / Minidump\n#![forbid(unsafe_code)]"]
    ByteSrc --> Firmware["zeus-firmware\nBinwalk++ / SquashFS / UEFI / DTB"]
    ByteSrc --> Managed["zeus-android / zeus-dotnet\nDEX / OAT / CLR / IL2CPP"]
    Formats --> Arch["zeus-arch + zeus-sleigh\nNative Decoders & Compiled .zsla v2"]
    Arch --> Analysis["zeus-analysis\nCFGs, Xrefs, WARP/FLIRT, YARA-X, BinDiff"]
    Analysis --> IR["zeus-ir (ZIR)\nDominators, Value + Memory SSA"]
    IR --> Decomp["zeus-decompiler\nHIR, Types, Witness/ARC/Block Recovery"]
    Decomp --> DB[(".zeusdb (redb)\nInstructions, Xrefs, Patches, DSC Graph")]
    Analysis --> Agent["zeus-agent\n38-Tool MCP Stdio Server + zeus_verify"]
    Analysis --> Dynamic["zeus-dynamic\nZIR VM, Taint, TTD, GDB RSP, Probe"]
    Analysis --> UI["zeus-ui (egui Desktop)"]
```

---

## 2. Workspace Crates (`16` Members)

| Crate / Binary | Path | Role & Key Guarantees |
|---|---|---|
| `zeus-core` | `crates/zeus-core` | Read-only `ByteSource`, `AddressSpace`/`Layout`, CoW `PatchLayer`, SHA-256 digests, `redb` `.zeusdb`, `dsc_*_v1` cross-index & LZ4 `ttd_*_v1` (`ttd_store.rs` `#![forbid(unsafe_code)]`), CRDT log (`collab.rs` `#![forbid(unsafe_code)]`), ECDSA P-256 `evidence_chain.rs` (`#![forbid(unsafe_code)]`) |
| `zeus-sleigh` | `crates/zeus-sleigh` | Pure-Rust `#![forbid(unsafe_code)]` SLEIGH `.slaspec`/`.sla` compiler, preprocessor, `TableDecisionTree` bitmask trie, and `.zsla` v2 LZ4+SHA-256 binary cache |
| `zeus-formats` | `crates/zeus-formats` | `#![forbid(unsafe_code)]` crate for Mach-O, ELF, PE, `dsc`, Swift 5/6 (`metadata/swift.rs`), ObjC blocks (`metadata/objc_blocks.rs`), DWARF, PDB, `minidump`, `wasm` (`"linking"`), `rebuild`, ZIP/APK/IPA/ASAR |
| `zeus-android` | `crates/zeus-android` | `#![forbid(unsafe_code)]` DEX/ODEX/VDEX/OAT/AXML/ARSC parser, Smali disassembler, SSA Java/Kotlin decompiler, JNI `RegisterNatives` & taint bridge |
| `zeus-dotnet` | `crates/zeus-dotnet` | `#![forbid(unsafe_code)]` ECMA-335 CLI metadata, CIL disassembler, SSA C# decompiler, .NET ReadyToRun (R2R), Unity IL2CPP (`global-metadata.dat`) |
| `zeus-arch` | `crates/zeus-arch` | Pure-Rust instruction decoders, encoders & embedded `.slaspec` specs (`ppc32`, `ppc64`, `sh4`, `tricore`, `xtensa`, `wasm.rs` `#![forbid(unsafe_code)]`) |
| `zeus-ir` | `crates/zeus-ir` | Zeus IR (ZIR) lifters, IEEE-754 float/SIMD, frame tracker, Value & Memory SSA, dense 9–16 var ANF/S-box MBA & CEGIS/SMT (Z3), magic-div, OLLVM & exception CFG/junk deobfuscation |
| `zeus-types` | `crates/zeus-types` | C declaration parser, ABI layout engine, `STDLIB_DECLS`, ObjC type/block encodings, DWARF/PDB type import, `.zeusdb` type packs |
| `zeus-firmware` | `crates/zeus-firmware` | Recursive pure-Rust Matryoshka firmware extraction (SquashFS, CramFS, JFFS2, U-Boot, UEFI, DTB→DTS, SVD, secrets, Hilbert entropy) |
| `zeus-analysis` | `crates/zeus-analysis` | Parallel section analysis, on-demand decode windows, multi-image `Workspace`, WARP v2 / FLIRT signatures, YARA-X, BinDiff, ObjC stack/`__block` scanner, streaming DSC index |
| `zeus-decompiler` | `crates/zeus-decompiler` | Structured HIR + SSA pseudocode emitter, Apple runtime (`apple_runtime.rs` `#![forbid(unsafe_code)]` ARC/witness/VWT/block/async folding), C++ vtables & EH |
| `zeus-dynamic` | `crates/zeus-dynamic` | `ZirEmulator` CoW VM + shadow-clean-read anti-tamper, forward & backward taint backslice, interval opaque predicates, GDB RSP (`zeus-stub`), ARM64 + x86_64 JIT `@stalk_ttd` & ObjC/Swift/C probe templates, streaming LZ4+`redb` 2M-step TTD, nested VM devirtualizer, exception CFG (`exception_cfg.rs`), W^X unpacker, KDNET, Hypervisor.framework |
| `zeus-script` | `crates/zeus-script` | Sandboxed mutable Rhai scripting, `wasmi` Wasm/WAT host, out-of-process JSON-RPC plugins (`sdk/`, `ida_compat.py`, `binja_compat.py`), P-256 signed `PluginRegistry` (`registry.rs`), capability enforcement |
| `zeus-agent` | `crates/zeus-agent` | MCP JSON-RPC stdio server (`38` tools), CLI `zeus tools` / `zeus tool` handlers, and closed-loop `zeus_verify` engine |
| `zeus-ui` | `crates/zeus-ui` | Native `egui`/`eframe` pro workstation UI with AST-provenance clickable/hoverable/right-click pseudocode, Multi-IL switcher, drag-drop 5-zone dockable `SyncGroup` layouts, 100k trigram palette, production C/C++ struct/vtable editor, async CRDT/HTTP symbol & structural CFG BinDiff viewers, firmware Hilbert viewer, debugger, and pointer-driven `--ui-script` headless driver |
| `zeus` (bin) | `binaries/zeus` | Ships `zeus` (GUI+CLI+MCP), `zeus-headless` (`--no-default-features` headless CLI+MCP), `zeus-stub` (remote debug agent), and `zeus-sync` (CRDT server) |

---

## 3. Zero-`unsafe` Safety & Bounded-Footprint Guarantees

- **Strict memory safety at attack surfaces**: `#![forbid(unsafe_code)]` is enforced on `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, and every newly added core analysis/decompiler/crypto module (`mba.rs`, `smt.rs`, `deobf.rs`, `devirt.rs`, `unpack.rs`, `trace.rs`, `exception_cfg.rs`, `probe.rs`, `ttd.rs`, `remote_stub.rs`, `ttd_store.rs`, `plugin_api.rs`, `wasm_host.rs`, `ipc_plugin.rs`, `registry.rs`, `rebuild.rs`, `warp.rs`, `symbol_resolver.rs`, `dsc_index.rs`, `objc_blocks.rs`, `apple_runtime.rs`, `verify.rs`, `collab.rs`, `evidence_chain.rs`).
- **Large-file scaling (`redb` + `ByteSource`)**:
  - Files `> 32 MiB` use immutable file-backed memory mapping (`ByteSource`) rather than copying multi-GB images into heap vectors.
  - Files `> 64 MiB` or executable sections `> 16 MiB` activate on-demand decoding (`demand.rs`) backed by a 16-window `redb` cache.
  - Streaming multi-framework `dyld_shared_cache` indexing scopes `DscSession`'s LRU subcache cache to 2 entries during indexing and flushes in 16,384-row `redb` batches, holding 10-framework host DSC indexing (`604,872` edges) to **191.73 MiB Peak RSS** (`verify_n3_dsc_cross_image_graph.py`).
- **`.zeusdb` Persistence**: Every project database uses ACID `redb` tables storing metadata, annotations (`zeus_note`), patches (`PatchLayer`), `TypeLibrary`, CRDT op logs, evidence chains, compiled `.zsla` caches, recovered `objc_blocks`, and optional `dsc_index_meta_v1` / `dsc_xref_symbols_v1` / `dsc_xref_selectors_v1` / `dsc_xref_edges_v1` cross-image graph tables.

---

[← Wiki Home](Home.md) · [Next: MCP & AI Agents →](MCP-and-AI-Agents.md)
