# Plugins, Collaboration, Verification & Benchmark Matrix

---

## 1. Polyglot Plugin & Scripting SDK (`crates/zeus-script`, `sdk/`)

Hand of Zeus supports three capability-gated extensibility tiers (all persisted safely across `.zeusdb`):

| Runtime | Use Case | Capabilities & Sandboxing |
|---|---|---|
| **Embedded Rhai** (`zeus_script` / UI Console) | Rapid interactive triage scripts | Stateful `ScriptMutation` (`rename`, `set_comment`, `set_bookmark`, `patch_bytes`, `patch_asm`, `define_types`, `create_function`) + bounded operation count |
| **WebAssembly (`wasmi` / `.wat` / `.wasm`)** (`zeus_plugin run_wasm`) | Deterministic custom analyzers, decoders & custom binary loaders (`register_loader`) | Fuel-metered + memory-capped (`max_fuel`, `max_memory_bytes`, `max_output_bytes`) with explicit capability ACL (`read_memory`, `read_disasm`, `read_ssa`, `write_annotations`, `write_patches`, `register_loader`, `deobfuscate_ir`, `render_ui_panel`) |
| **Out-of-Process JSON-RPC IPC** (`zeus_plugin run_ipc`) | External Python/Z3/ML analyzers, compatibility bridges & declarative UI panels (`sdk/python`, `sdk/rust`) | Subprocess timeout guard + strict JSON-RPC ABI (`abi_version`, `role`, `capabilities`), expanded hostcalls (`get_binary_info`, `list_segments`, `list_strings`, `list_symbols`, `list_xrefs`, `vaddr_to_offset`, persisted `.zeusdb` `get_comment`, `emit_evidence` -> `EvidenceChain`, `emulate_snippet`), **`ida_compat.py`** (IDAPython + `ida_hexrays` / `patch_bytes`) & **`binja_compat.py`** (Binary Ninja `Function.hlil` / `BinaryView.write`) shims |
| **P-256 Signed Plugin Registry** (`zeus plugin`, `zeus_plugin registry_*`) | Installable & signed first-party/third-party plugins (`plugins/`, `plugins/TRUSTED_KEYS.toml`, Desktop UI Inspector) | Pure-Rust `zeus-plugin-v2` `zeus-plugin.toml` (`registry.rs` `#![forbid(unsafe_code)]`), recursive `package_sha256` tree + `[limits]`/`interpreter`/`capabilities` ECDSA P-256 verification on install, verify & run, path-traversal & interpreter validation, `.zeusdb` enable/disable persistence, **11 signed first-party plugins** (`capa-attck`, `crypto-hunter`, `go-rust-meta`, `syscall-annotator`, `coverage-import`, `vtable-rebuilder`, `anti-debug-hunter`, `gadget-finder`, `c2-config-extractor`, `sigpack-bridge`, `quick-export`) |

---

## 2. Multiplayer CRDT & Live Collaboration (`zeus-core::collab`, `zeus-sync`, `zeus_collab`)

- **Conflict-Free Replicated Log**: Causal CRDT operations for labels, comments, types, patches, and analysis bookmarks (`#![forbid(unsafe_code)]`).
- **Git-Friendly `.zeuslog` JSONL & 3-Way Merge**: Export/import line-oriented JSONL logs and run deterministic `git_merge3` + interactive conflict resolution directly inside `.zeusdb`.
- **`zeus-sync` Realtime Server**: Standalone HTTP/SSE sync daemon (`zeus-sync`) supporting token authentication, conflict `409` guards, delta sync, presence tracking, and audit logs (`sync_push`, `sync_pull`, `sync_bidirectional`, `subscribe_sse`).

---

## 3. Formal Hypothesis Verification & Attestation (`zeus_verify`)

`crates/zeus-agent/src/verify.rs` (`#![forbid(unsafe_code)]`) provides a closed-loop self-verification engine so neither human analysts nor AI agents rely on unverified hallucinations:

- **Hypothesis Kinds**: `decrypt_buffer`, `opaque_predicate`, `mba_equivalence`, `function_prototype`, and `vm_semantic_equivalence`.
- **Autonomous `auto_analyze`**: Discovers candidate functions, proves properties with ZIR VM / SMT / type checks, commits verified annotations atomically (`auto_commit`), and exports SARIF or Markdown audit reports (`export_report`).
- **ECDSA P-256 Evidence Chains** (`crates/zeus-core/src/evidence_chain.rs`, `#![forbid(unsafe_code)]`): Generates signing keypairs (`generate_keypair`), attaches tamper-evident SHA-256 + ECDSA P-256 attestations bound to `sample_sha256` and `mapping_revision`, and cryptographically validates chains (`verify_chain`).

---

## 4. Verification Matrix (`81` Host Suites Across `M10`–`N10`)

All suites compile real C, C++, Objective-C, Swift, Rust, Android, .NET, NativeAOT, WebAssembly, or RISC-V/PowerPC/ARM/Thumb targets or query live OS caches inside isolated temporary directories:

| Phase | Suites | Focus Areas Verified | Detailed Report |
|---|---:|---|---|
| **M10** | `4` | ARM64 & x86-64 semantics (`libzstd`/`liblz4`), ABI, C++ EH, POSIX dispatch, Win64 extreme | [M10_COMPARISON.md](../M10_COMPARISON.md) |
| **M11** | `2` | Compiler gauntlet (`-O0`–`-O3`, clang/rustc/lld), extreme edge cases | [M11_COMPARISON.md](../M11_COMPARISON.md) |
| **M12** | `4` | Multi-image workspaces, live macOS `dyld_shared_cache` (`4,115` images), hard cases, ObjC/Swift basics | [M12_COMPARISON.md](../M12_COMPARISON.md) |
| **M13** | `4` | .NET CLR, Android APK/DEX/OAT/JNI, Unity IL2CPP/R2R, SOTA cross-boundary | [M13_COMPARISON.md](../M13_COMPARISON.md) |
| **M14** | `6` | MBA/SMT (Z3), OLLVM unflattening, VM devirtualization, W^X unpacker, domination | [M14_COMPARISON.md](../M14_COMPARISON.md) |
| **M15** | `6` | Stealth probes, kernel dumps & TTD (`perf.data`/PT/ETM), `zeus-stub` multi-thread, Win/macOS native | [M15_COMPARISON.md](../M15_COMPARISON.md) |
| **M16** | `6` | Wasm/IPC plugins, IR transforms, closed-loop `zeus_verify`, CRDT `.zeuslog` & `zeus-sync` | [M16_COMPARISON.md](../M16_COMPARISON.md) |
| **N1** | `4` | Compiler idioms, AVX-512 & ARM64 SVE (`sve_vl_bytes`), WARP v2 & `.dSYM`, stripped extreme (`13.5 MiB` RSS) | [N1_COMPARISON.md](../N1_COMPARISON.md) |
| **N2 + N2.5** | `8` | Upstream SLEIGH `.slaspec` + `TableDecisionTree` (`.zsla` v2 `1.18 ms`), ARM/Thumb interworking, RV64GCV/PPC64 VSX `-O2`, Wasm 2.0 SIMD128 + `"linking"` | [N2](../N2_COMPARISON.md) · [N2.5](../N2_5_COMPARISON.md) |
| **N3** | `4` | Deep Swift 6.4 reflection & async (`__swift5_*`), ObjC ARC folding + stack/`__block`, 10-framework live DSC redb graph (`191.73 MiB` RSS), `< 512 MiB` stress | [N3_COMPARISON.md](../N3_COMPARISON.md) |
| **N4** | `4` | Fuzz-hardened Android multi-DEX/Kotlin/R8/JNI, `.NET 10` C# sugar + static NativeAOT (`RTR\0`/`DehydratedData`), hardened IL2CPP (`.init_array`/Wasm/IPC), combined `< 150 MiB` RSS | [N4_COMPARISON.md](../N4_COMPARISON.md) |
| **N5** | `4` | Multi-layer nested VM & rolling keys, exception-driven CFG + shadow-clean-read anti-tamper, dense 9–16 var ANF/S-box MBA + CEGIS (`max 3ms < 2000ms`), `rip`-relative IAT + Win64 `.pdata2` rebuild (`17.4 MiB < 512 MiB` RSS) | [N5_COMPARISON.md](../N5_COMPARISON.md) |
| **N5.5** | `4` | Computed-goto threaded VM (`sites=15`, `vcfg_blocks=3`), IR exception-handler inlining + RDTSC/CNTVCT/TF anti-debug virt, permutation-poly MBA + auto `.rodata` S-box (`auto_sboxes=2`), XOR IAT thunks + Win64 `UNWIND_INFO` + `.reloc2` (`17.5 MiB < 512 MiB` RSS) | [N5_5_COMPARISON.md](../N5_5_COMPARISON.md) |
| **N6** | `4` | `x86_64` JIT basic-block stalker + Rosetta 2 `@stalk_ttd`, disk-backed LZ4 `redb` 2M-step streaming TTD + `taint_backslice` (`26.0 MiB` Peak RSS), live ObjC/Swift/C templates + `.dSYM`/`.build-id` symbolication, live `zeus-stub` + 3-OS CI matrix | [N6_COMPARISON.md](../N6_COMPARISON.md) |
| **N7** | `4` | P-256 + SHA-256 signed plugin registry (`zeus plugin`, `registry_*`), tamper/forged/untrusted/disabled/traversal/cap/timeout rejection + `.zeusdb` persistence, 11 signed first-party plugins, unmodified IDAPython (`ida_compat.py`) + Binary Ninja (`binja_compat.py`) shims (`17.6 MiB` Peak RSS) | [N7_COMPARISON.md](../N7_COMPARISON.md) |
| **N7.5** | `1` | `zeus-plugin-v2` full-package tree + `[limits]`/`interpreter` P-256 signing, persisted `.zeusdb` `get_comment` + `EvidenceChain` integration, `ida_hexrays`/`patch_bytes` & `BinaryView.hlil`/`write` shims, `zeus_ttd action="register_history"`, `zeus-stub` `mode: "native"`, Desktop UI Signed Plugin Registry panel (`16.5 MiB` Peak RSS) | [N7_5_COMPARISON.md](../N7_5_COMPARISON.md) |
| **N8** | `4` | Pro-grade `zeus-ui` workstation: span-tagged AST pseudocode tokens + multi-pane sync, `N`/`Y`/`;`/`X`/`G`/`Tab`/`Space`/`Shift+E` + `Ctrl/Cmd+K` fuzzy palette, dockable split-tree presets + Inline Struct/Enum Editor + 3-way CRDT Conflict Diff + Structural BinDiff + `--ui-script` headless `egui` driver (`26.06–29.34 MiB < 200 MiB` Peak RSS) | [N8_COMPARISON.md](../N8_COMPARISON.md) |
| **N9** | `4` | `zeus-ui` 9.0+ Pro Workstation: AST provenance + hover/context-menu + `H`/`R`/`M`/`T`/`\` + 5-stage Multi-IL, structural CFG block matcher + Patience/Hirschberg + CFG Graph Diff, bitfields/fn-ptrs/nested-structs/`@0xOff`/Vtables, drag-drop 5-zone docking + `SyncGroup`s + async HTTP Symbol Server/CRDT + 100k trigram palette (`0.929 ms`), Apple `Calculator.app` audit & stripped `-O2` calculator decompile→recompile equivalence (`60/60` + `4/4`, `19.17–109.94 MiB < 200 MiB` Peak RSS) | [N9_COMPARISON.md](../N9_COMPARISON.md) |
| **N10** | `4` | 1-click compilable-C11 recompilation engine (`zeus export-c` / `zeus_export_c`): zero-pseudo-intrinsic C11 lowering, Darwin ARM64 & SysV x86-64 ABI-exact variadic recovery, AAPCS64 `sret` (`x8`), ARM64 NEON & `extr`/`ror` lifting, Mach-O chained fixup / ELF `.rela` / Wasm globals export, 100%-untouched `make` builds across Calculator (`60/60 + 4/4`), 3-binary C gauntlet (`60/60`), Rust `#![no_std]` (`20/20`) + Wasm (`18/18`), and cross-ISA `x86_64` (`26/26`) + `.zeusdb` MCP (`10/10`) (`42.3–45.38 MiB < 200 MiB` Peak RSS) | [N10_COMPARISON.md](../N10_COMPARISON.md) |

---

[← Managed, Mobile & Firmware](Managed-Mobile-and-Firmware.md) · [Wiki Home](Home.md)
