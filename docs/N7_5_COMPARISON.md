# Phase N7.5 Hardening & Ecosystem Polish Evaluation Report

**Date**: 2026-11-30
**Headless Release Binaries**: `zeus-headless`, `zeus-stub`, `zeus-sync` (`--no-default-features`)
**Cumulative Host Verification**: **69 / 69 suites** (`benchmarks/m10` – `benchmarks/n7`)

---

## 1. Summary of Upgrades Implemented

Phase N7.5 closes the remaining security, compatibility, persistence, dynamic telemetry, CI, and desktop UI gaps identified after Phases N6 (`470a74d`) and N7 (`ae8f08c`):

1. **Upgrade 1 — `zeus-plugin-v2` Full-Package Signing & Interpreter Hardening (`crates/zeus-script/src/registry.rs`, `#![forbid(unsafe_code)]`)**:
   - Upgraded canonical ECDSA P-256 + SHA-256 signing domain to `zeus-plugin-v2`.
   - Added recursive package tree hashing (`package_sha256` and `package_file_count`, excluding `zeus-plugin.toml`) so tampering with sidecar scripts, data files, or dropping injected sibling files inside a plugin folder is rejected on install, verify, and run.
   - Included `interpreter`, `interpreter_args`, all seven `[limits]` fields, `capabilities`, `role`, `version`, and `entry` in the canonical P-256 signing digest, preventing post-signing limit escalation or interpreter swapping.
   - Added `validate_interpreter` to reject shell metacharacters, whitespace, and path traversal in manifest interpreters.
   - Re-signed all **11** built-in plugins in `plugins/` under `zeus-plugin-v2` and verified all **11 / 11** against `plugins/TRUSTED_KEYS.toml`.

2. **Upgrade 2 — Persisted `.zeusdb` Comments & `EvidenceChain` Integration (`crates/zeus-script/src/{plugin_api,ipc_plugin,registry,wasm_host}.rs`, `crates/zeus-agent/src/suite_tools.rs`)**:
   - Threaded saved project annotations (`existing_notes: &BTreeMap<u64, Annotation>`) into `run_ipc_plugin_with_context` and `PluginRegistry::run_registered_with_notes`, so `zeus/get_comment` returns both in-session plugin comments and pre-existing persisted `.zeusdb` notes/labels.
   - Added `PluginEvidenceItem` on `PluginRunResult`; `zeus/emit_evidence` calls record structured evidence entries directly into `Workspace.m16_evidence_chain` (`zeus_verify verify_chain` / `list_evidence`) and survive `.zeusdb` save/reopen cycles.

3. **Upgrade 3 — Extended IDAPython & Binary Ninja Shims (`sdk/python/ida_compat.py`, `sdk/python/binja_compat.py`)**:
   - Added `ida_hexrays` module (`init_hexrays_plugin`, `cfunc_t`, `decompile`) backed by `zeus/read_ssa`, plus `ida_bytes.patch_bytes` / `patch_byte`, `get_segm_qty`, `getnseg`, `get_func_off_str`, `get_entry_qty`, `get_entry_ordinal`, and `get_entry` in `sdk/python/ida_compat.py`.
   - Added `HighLevelILFunction`, `HighLevelILInstruction`, `Function.hlil` (backed by `zeus/read_ssa`), `BinaryView.write` (`vaddr_to_offset` + `apply_patch`), `BinaryView.get_functions_by_name`, and `BinaryView.get_strings` in `sdk/python/binja_compat.py`.

4. **Upgrade 4 — Live `zeus-stub` Mode Reporting, Streaming `register_history` & CI Hardening (`remote_stub.rs`, `ttd.rs`, `zeus-agent`, `.github/workflows/ci.yml`)**:
   - `handle_live_stub_packet` (`qZeus.Info`) now reports `"mode": "native"` and the attached target `"pid"`.
   - Added `RegisterHistoryEntry`, `TimeTravelSession::register_history`, and bounded single-chunk-scan `StreamingTtdSession::register_history`, wired into `zeus_ttd action="register_history"` (`register`, `limit`).
   - Extended `.github/workflows/ci.yml` on Linux, macOS, and Windows to verify all `plugins/*/zeus-plugin.toml` manifests against `plugins/TRUSTED_KEYS.toml` and execute `benchmarks/n7/verify_n7_registry_security.py`.

5. **Upgrade 5 — Desktop UI Signed Plugin Registry Panel (`crates/zeus-ui/src/{workstation,m16_panel}.rs`, `#![forbid(unsafe_code)]`)**:
   - Added section `4. Signed Plugin Registry (P-256)` to the Collaboration, Plugins & Evidence panel with configurable Registry/Trusted-Keys paths, `Refresh & Verify`, trust badges (`TRUSTED` / `SIGNED` / `UNVERIFIED`), and per-plugin `Enable` / `Disable` controls, covered by unit test `m16_panel_lists_signed_registry_plugins`.

---

## 2. Observed Verification & Resource Results

All checks ran cleanly on macOS `arm64` (M1 Air, 16 GiB RAM) after all final edits:

| Verification Gate / Suite | Result | Observed Details / Peak RSS |
|---|---|---|
| `cargo fmt --check` | **PASS** | `0` formatting diffs across all crates |
| `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings` | **PASS** | `0` warnings across all `16` crates |
| `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2` | **PASS** | `100%` pass across all `16` workspace crates (`9/9` `zeus-script`, `16/16` `zeus-ui`, updated `zeus-dynamic` TTD `register_history` tests) |
| `plugins/*` (`zeus-headless plugin verify --trusted-keys plugins/TRUSTED_KEYS.toml`) | **11 / 11 PASS** | Every built-in plugin signed under `zeus-plugin-v2` with `"verified": true`, `"trusted_signer": true`, `package_sha256` |
| `benchmarks/n7/verify_n7_5_hardening.py` | **PASS (`1.40s`)** | Full-package tamper / injected file / limit & interpreter escalation rejected; persisted `.zeusdb` `get_comment` + `EvidenceChain` reopen verified; `ida_hexrays` / `patch_bytes` & `BinaryView.hlil` / `write` verified; 50k-step streaming `register_history` at **`16.5 MiB` Peak RSS** |
| `benchmarks/n7/verify_n7_registry_security.py` | **PASS (`0.99s`)** | Registry sign/verify/install/disable/.zeusdb persistence & tamper/cap/timeout rejection |
| `benchmarks/n7/verify_n7_first_party_plugins_a.py` | **PASS (`1.07s`)** | Built-in plugins 1–6 (`capa-attck=2, crypto=2, go-rust=3, syscall=1, cov=4, vtable=2`) |
| `benchmarks/n7/verify_n7_first_party_plugins_b.py` | **PASS (`0.85s`)** | Built-in plugins 7–11 (`anti-debug=2, gadgets=6, c2=2, sigpack=1, export_fns=6`) |
| `benchmarks/n7/verify_n7_compat_shims_and_footprint.py` | **PASS (`0.41s`)** | `ida_fns=4, bn_fns=4`, Peak RSS **`17.6 MiB`** (`< 256 MiB`) |
| `benchmarks/n6/verify_n6_streaming_2m_ttd.py --steps 200000` | **PASS (`1.31s`)** | `chunks=49`, ingest RSS **`23.7 MiB`**, reopen RSS **`19.6 MiB`** (`< 256 MiB`) |
| `benchmarks/n6/verify_n6_cross_os_ci_audit.py` | **PASS (`0.86s`)** | Zero-unsafe audit, 3-OS CI workflow audit, dual-arch probe & `zeus-stub` verified, Peak RSS **`11.5 MiB`** |
