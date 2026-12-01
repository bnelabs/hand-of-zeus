# Hand of Zeus (`HoZ`) — Agent Operational Guide

This file provides high-signal instructions for **autonomous AI coding agents** working in this repository and **MCP / tool-using reverse-engineering agents** running `zeus-headless`.

---

## 1. Repository Map (`16` Workspace Members, Rust Edition `2024`, Resolver `3`)

| Path | Purpose |
|---|---|
| `crates/zeus-core` | Read-only `ByteSource`, `AddressSpace`/`Layout`, CoW `PatchLayer`, `redb` project DB (`db/dsc_index.rs` cross-DSC graph, `db/ttd_store.rs` LZ4 streaming TTD), CRDT (`collab.rs`), P-256 attestations (`evidence_chain.rs`) |
| `crates/zeus-sleigh` | Pure-Rust (`#![forbid(unsafe_code)]`) SLEIGH `.slaspec`/`.sla` compiler, `TableDecisionTree`, `.zsla` v2 cache |
| `crates/zeus-formats` | `#![forbid(unsafe_code)]` loaders: Mach-O, ELF, PE, `dsc`, Swift (`metadata/swift.rs`), ObjC blocks (`metadata/objc_blocks.rs`), DWARF, PDB, `minidump`, `wasm`, `rebuild`, `ecu_flash.rs` (VBF/SGO/ODX-F/BMHD/TriCore mirror) |
| `crates/zeus-android` | `#![forbid(unsafe_code)]` APK/DEX/ODEX/VDEX/OAT/AXML/ARSC, Smali, SSA Java/Kotlin decompiler |
| `crates/zeus-dotnet` | `#![forbid(unsafe_code)]` ECMA-335 CLR, CIL, modern SSA C# decompiler, R2R, NativeAOT (`native_aot.rs`), hardened IL2CPP |
| `crates/zeus-arch` | Pure-Rust disassemblers, inline assemblers, embedded `.slaspec` specs (`tricore`, `ppc32`+VLE, `rh850`, ...), `wasm.rs` (`#![forbid(unsafe_code)]`) |
| `crates/zeus-ir` | ZIR lifters (`lift/`, `wasm_lift.rs`), Value & Memory SSA, `mba.rs`, `smt.rs`, `deobf.rs`, `magic_div.rs` |
| `crates/zeus-types` | C declaration parser, ABI layouts, `STDLIB_DECLS`, ObjC method/block type encodings, type packs |
| `crates/zeus-firmware` | Recursive pure-Rust firmware forensics (SquashFS, CramFS, JFFS2, U-Boot, UEFI, DTB→DTS, SVD, secrets, Hilbert entropy) & `automotive/` (`#![forbid(unsafe_code)]` DBC/ARXML/ODX/PDX/CDD/A2L/ASC/BLF/MF4/PCAPNG/ISO-TP/UDS/Frame-RE) |
| `crates/zeus-analysis` | Analysis orchestrator, `Workspace`, `DscSession` (`dsc_loader.rs`), streaming DSC index (`dsc_index.rs`), `objc_blocks.rs`, `ecu.rs` (`#![forbid(unsafe_code)]`), WARP v2, FLIRT, YARA-X, BinDiff |
| `crates/zeus-decompiler` | HIR + SSA C emitter (`ssa_decompile.rs`), compilable-C11 project exporter (`export_c.rs`, `#![forbid(unsafe_code)]`), span-tagged AST `tokens.rs` (`#![forbid(unsafe_code)]`), `apple_runtime.rs` (`#![forbid(unsafe_code)]`), `dispatch.rs`, `native_abi.rs` |
| `crates/zeus-dynamic` | `ZirEmulator`, taint, GDB RSP, Mach/`ptrace` probes, `ttd`, `devirt`, `exception_cfg`, `unpack`, `dump_session`, `kdnet`, `hypervisor`, `il2cpp_probe.rs` |
| `crates/zeus-script` | Sandboxed Rhai scripting, `wasmi` Wasm host, JSON-RPC IPC plugins, P-256 signed `PluginRegistry` (`registry.rs`), `sdk/` (`ida_compat.py`, `binja_compat.py`), `plugins/` |
| `crates/zeus-agent` | 40-tool MCP stdio server (`lib.rs`, `session.rs`, `suite_tools.rs`, `evidence.rs`), `verify.rs` & `ecu_tools.rs` (`#![forbid(unsafe_code)]`) |
| `crates/zeus-ui` | Native `egui`/`eframe` desktop GUI (`{tokens,palette,dock,struct_editor,diff_view,headless_driver,m16_panel}.rs` `#![forbid(unsafe_code)]`) |
| `binaries/zeus` | Executables: `zeus` (desktop+CLI+MCP), `zeus-headless`, `zeus-stub`, `zeus-sync` |
| `docs/wiki/` | Full modular Wiki (`Home.md`, `Architecture.md`, `MCP-and-AI-Agents.md`, etc.) |
| `benchmarks/` | `84` end-to-end verification suites (`m10`–`m16`, `n1`, `n2`, `n2_5`, `n3`, `n4`, `n5`, `n5_5`, `n6`, `n7`, `n8`, `n9`, `n10`, `n11`) |

---

## 2. Mandatory Coding & Build Rules

1. **Cargo environment & parallelism (CRITICAL on 16 GiB hosts)**:
   ```sh
   YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings
   YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2
   YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2
   ```
   Always set `YRX_REGENERATE_MODULES_RS=false` and `-j 2` on every `cargo` invocation.
2. **Formatting**: `cargo fmt --check` must report 0 diffs before committing.
3. **Zero-`unsafe` policy**: Preserve `#![forbid(unsafe_code)]` across `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, and all safe analysis/crypto/IR/UI modules (`crates/zeus-core/src/{collab,evidence_chain,db/dsc_index,db/ttd_store}.rs`, `crates/zeus-firmware/src/automotive/{mod,databases,captures,frame_re}.rs`, `crates/zeus-script/src/{plugin_api,wasm_host,ipc_plugin,registry}.rs`, `crates/zeus-analysis/src/{warp,symbol_resolver,dsc_index,objc_blocks,ecu}.rs`, `crates/zeus-decompiler/src/{apple_runtime,export_c,tokens}.rs`, `crates/zeus-dynamic/src/{devirt,unpack,trace,exception_cfg,probe,ttd,remote_stub}.rs`, `crates/zeus-ir/src/{mba,smt,deobf}.rs`, `crates/zeus-agent/src/{verify,ecu_tools}.rs`, `crates/zeus-ui/src/{tokens,palette,dock,struct_editor,diff_view,headless_driver,m16_panel}.rs`).
4. **No new third-party dependencies**: Reuse existing workspace crates (`redb`, `serde`, `serde_json`, `sha2`, `lz4_flex`, etc.).
5. **No test/workspace clutter**: Compile/run temporary fixtures strictly inside `tempfile.TemporaryDirectory()` (`benchmarks/` pattern) and run `rm -rf target .local && find . -name __pycache__ -type d -exec rm -rf {} +` before pushing if cleaning build artifacts.

---

## 3. MCP Usage Contract (For Reverse-Engineering Agents)

Launch headless MCP over stdio:
```sh
zeus-headless --mcp --output-dir "/tmp/hoz-findings" -- "/path/to/binary-or-dsc"
# Or reopen saved / indexed projects (including standalone DSC cross-index .zeusdb):
zeus-headless --mcp --project "/path/to/project.zeusdb"
```

- **Pagination**: List and page sub-views (`zeus_list`, `zeus_references`, `zeus_call_path`, `zeus_artifact`, and `zeus_decompile_ssa`'s `*_page` fields) enforce `1 <= limit <= 64` and iterate via `offset` ← `next_offset`.
- **Revisions**: Pass `"revision"` from the most recent response (`artifact.mapping_revision`) to state-mutating calls (`zeus_note`, `zeus_remap`).
- **Batching**: Prefer `zeus_decompile_ssa_batch` (`1..=16` locations) when scanning multiple functions; use `zeus_decompile_ssa` (`fold_arc: true/false`, `deobfuscate: true`, `hir_page`, `memory_page`, `expression_page`) when drilling into a single function.
- **Live DSC Efficiency**: Use `zeus_dsc action="index_build"` on target frameworks first (`< 200 MiB` Peak RSS for 10 frameworks), query via `query_symbol`/`query_selector`/`query_protocol`, and only `mount` the specific frameworks you need to decompile.
- **Full Tool Reference**: See [docs/wiki/MCP-and-AI-Agents.md](docs/wiki/MCP-and-AI-Agents.md) for all **40 MCP tools** (`zeus export-c` / `zeus_export_c` and `zeus ecu` / `zeus_ecu` included) and playbooks.
