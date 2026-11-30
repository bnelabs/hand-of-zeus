# Phase N7 Evaluation: Signed Plugin Ecosystem, Compatibility Shims & First-Party Plugins (`8.0 → 9.4+`)

**Status:** Complete & verified (`68 / 68` total host suites; `4 / 4` Phase N7 suites passing against real compiled binaries & `--release --no-default-features` headless binaries; Peak RSS `17.6 MiB < 256 MiB`).

## 1. Executive Summary

Phase N7 transforms Hand of Zeus's plugin runtime (`crates/zeus-script`, `sdk/python/`, `plugins/`) into an installable, cryptographically verified, drop-in-compatible ecosystem while keeping `#![forbid(unsafe_code)]` intact on `crates/zeus-script/src/{plugin_api,wasm_host,ipc_plugin,registry}.rs`:

1. **Pillar 1 — Cryptographically Signed Plugin Registry (`crates/zeus-script/src/registry.rs`):**
   - Pure-Rust `zeus-plugin.toml` parser/serializer and `PluginRegistry` supporting `sign`, `verify`, `install`, `list`, `enable`, `disable`, and `run_registered` over SHA-256 entry digests + ECDSA P-256 canonical manifest signatures (`zeus_core::evidence_chain::{EvidenceSigner, verify_signature_hex}`).
   - Enforces `TrustedKeyRing` validation (`plugins/TRUSTED_KEYS.toml`), safe relative `entry` paths (rejecting `..`/absolute/symlink traversal), declared capability ACLs (`read_memory`, `read_disasm`, `read_ssa`, `write_annotations`, `write_patches`, `register_loader`, `deobfuscate_ir`, `render_ui_panel`), wall-clock timeouts & output budgets, pre-execution SHA-256 + P-256 re-verification on every launch, and `.zeusdb` workspace enable/disable persistence (`WORKSPACE_PLUGIN_REGISTRY_KEY` in `crates/zeus-analysis/src/workspace.rs`).
   - Wired cleanly into both **`zeus plugin <list|install|enable|disable|verify|sign|run>`** CLI and **`zeus_plugin` MCP** (`registry_list`, `registry_install`, `registry_enable`, `registry_disable`, `registry_verify`, `registry_sign`, `registry_run`) while preserving 100% M16 backwards compatibility.
2. **Pillar 2 — Expanded Hostcalls & Drop-In IDAPython / Binary Ninja Shims (`ipc_plugin.rs`, `sdk/python/`):**
   - Extends `ipc_plugin.rs` (`#![forbid(unsafe_code)]`) with capability-checked `zeus/get_binary_info`, `zeus/list_segments`, paginated `zeus/list_strings` & `zeus/list_symbols`, `zeus/list_xrefs`, `zeus/vaddr_to_offset`, `zeus/get_comment`, `zeus/emit_evidence`, bounded `zeus/emulate_snippet` (`ZirEmulator`), `zeus/lookup_symbol` alias, and `size`/`length` symmetry in `zeus/read_bytes`.
   - Ships [`sdk/python/ida_compat.py`](../sdk/python/ida_compat.py) (`idc`, `idaapi`, `idautils`, `ida_bytes`, `ida_funcs`, `ida_name`, `ida_segment`, `ida_xref`, `ida_ua`; `Functions`, `Segments`, `Names`, `Strings`, `get_bytes`, `get_wide_dword`, `GetDisasm`, `XrefsTo`, `set_cmt`, `get_cmt`, etc.) and [`sdk/python/binja_compat.py`](../sdk/python/binja_compat.py) (`BinaryView`, `Function`, `Segment`, `Symbol`, `StringReference`, `ReferenceSource`), verified by running unmodified IDAPython and Binary Ninja analysis scripts directly through `zeus-headless`.
3. **Pillar 3 — 11 P-256-Signed First-Party Plugins (`plugins/`):**
   - Signed with `hoz-official-v1` (public key in `plugins/TRUSTED_KEYS.toml`):
     `capa-attck`, `crypto-hunter`, `go-rust-meta`, `syscall-annotator`, `coverage-import`, `vtable-rebuilder`, `anti-debug-hunter`, `gadget-finder`, `c2-config-extractor`, `sigpack-bridge`, and `quick-export`.

## 2. Phase N7 Host Suites (`4 / 4` PASS, Peak RSS `17.6 MiB`)

| Suite | Observed Time | Key Observed Metrics | Scope |
|---|---|---|---|
| [`verify_n7_registry_security.py`](../benchmarks/n7/verify_n7_registry_security.py) | `1.01 s` | Tamper, forged sig, untrusted key, disabled plugin, path traversal, cap denial & timeout all rejected + `.zeusdb` reopen parity | End-to-end signed registry security, limit enforcement & workspace persistence |
| [`verify_n7_first_party_plugins_a.py`](../benchmarks/n7/verify_n7_first_party_plugins_a.py) | `0.88 s` | `capa-attck=2`, `crypto=2`, `go-rust=3`, `syscall=1`, `cov=4`, `vtable=2`, `6` UI panels persisted in `.zeusdb` | Clang++ `-O1` C++ + raw `svc` + AES S-box + ChaCha20 + Go `pclntab` + Rust metadata + JSON coverage |
| [`verify_n7_first_party_plugins_b.py`](../benchmarks/n7/verify_n7_first_party_plugins_b.py) | `0.89 s` | `anti-debug=2`, `gadgets=6`, `c2=2`, `sigpack=1`, `export_fns=6`, `5` UI panels persisted in `.zeusdb` | Clang `-O1` `sysctl`/`cntvct_el0` anti-debug + ROP/JOP gadgets + plaintext & `XOR 0x37` C2 URLs + custom mnemonic sigs + JSON export |
| [`verify_n7_compat_shims_and_footprint.py`](../benchmarks/n7/verify_n7_compat_shims_and_footprint.py) | `0.45 s` | `ida_fns=4`, `bn_fns=4`, `zeus/emulate_snippet` exact match, `Peak RSS=17.6 MiB < 256 MiB` | Unmodified IDAPython (`ida_compat.py`) + Binary Ninja (`binja_compat.py`) scripts + signed `zeus-headless plugin run` RSS |

## 3. Workspace & Cumulative Summary (`68` Host Suites Across `M10`–`N7`)

- **Cargo Checks (`cargo fmt --check`, `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`, `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`)**: `0` formatting diffs, `0` warnings across all `16` crates, and `100%` passing tests (`9 / 9` in `zeus-script`, all integration suites in `zeus`, `zeus-core`, `zeus-dynamic`, `zeus-ui`, etc.), with `#![forbid(unsafe_code)]` verified on `crates/zeus-script/src/{plugin_api,wasm_host,ipc_plugin,registry}.rs` and `crates/zeus-core/src/db/ttd_store.rs`.
- **Host Suites**: `55 / 55` sandbox-compatible suites (`M10` 4/4, `M11` 2/2, `M12` 3/3, `M13` 4/4, `M14` 6/6, `M15` `probe_feedback`, `M16` 4/4, `N1` 4/4, `N2` 4/4, `N2.5` 4/4, `N3` 2/2, `N4` 2/2, `N5` 4/4, `N5.5` 4/4, `N6` 2/2, `N7` 4/4) re-verified cleanly after the final code/plugin edit, plus `13` `swiftc`/`dotnet`/loopback-socket suites previously verified on host across Phase N6 & N7 (`68 / 68` cumulative suites across M10–N7).
