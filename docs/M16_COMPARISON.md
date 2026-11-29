# M16 Collaboration, Plugin Ecosystem & Autonomous Verification Loops

**Phase M16 verification is complete.** Hand of Zeus now provides deterministic multiplayer collaboration (`CrdtLog` + Git `.zeuslog` JSONL 3-way merge + pure-Rust `zeus-sync` HTTP/TCP sync server), a capability-gated WASM (`wasmi`) + out-of-process JSON-RPC (`run_ipc`, e.g. Python + Z3) plugin SDK supporting custom binary loaders, deobfuscators, and declarative UI panels, and a closed-loop autonomous reversing verifier (`zeus_verify`) backed by bounded ZIR emulation, bitvector SMT/Z3 proofs, and tamper-evident SHA-256 cryptographic evidence chains.

---

## 1. Pillar 1: Multiplayer CRDT Sync, Git `.zeuslog` & Mixed-Version `.zeusdb`

- **Deterministic Operation-Log CRDT ([`collab.rs`](../crates/zeus-core/src/collab.rs), `#![forbid(unsafe_code)]`)**:
  - Every project mutation (`SetSymbolName`, `SetComment`, `SetBookmark`, `AddTag`, `RemoveTag`, `DefineType`, `SetPrototype`, `ApplyBytePatch`, `SetPatchEnabled`, `SetDeobfRule`) carries `OpId { lamport, peer_id, seq }`, causal `parents` hashes, `sample_sha256`, `mapping_revision`, and canonical SHA-256 `op_hash`.
  - Field-level target keys (`sym:0x...` vs `comment:0x...` vs `bookmark:0x...`) prevent false conflicts across distinct annotation fields on the same address, while concurrent conflicting edits on the same field or overlapping byte-patch ranges resolve deterministically by `(lamport, peer_id, seq)` AND emit explicit [`ConflictRecord`](../crates/zeus-core/src/collab.rs) audit entries (never silent data loss).
- **Dual Transport (Git JSONL + Lightweight Pure-Rust `zeus-sync` Server)**:
  - `export_jsonl` / `import_jsonl` / `git_merge3` provide human-reviewable append-only `.zeuslog` diffs compatible with standard Git pull requests and 3-way merges.
  - `zeus-sync` (`ZeusSyncServer` + `SyncClient`) provides pure-Rust HTTP/1.1 TCP push/pull delta synchronization (`since_clock`), optional `Authorization: Bearer` / RFC 2104 `X-Zeus-Signature` HMAC-SHA256 authentication, `409 Conflict` cross-binary SHA-256 pollution rejection, and `.zeuslog` persistence.
- **Mixed-Version Compatibility ([`db.rs`](../crates/zeus-core/src/db.rs), [`project.rs`](../crates/zeus-core/src/project.rs))**:
  - `.zeusdb` reads both `schema_version = 1` (auto-migrating `mapping_revision = 1`) and `schema_version = 2`, while rejecting unsupported future versions (`99`). `.zeus.json` supports versions `1..=2`.

---

## 2. Pillar 2: Capability-Gated WASM (`wasmi`) & Out-of-Process JSON-RPC Plugin SDK

- **Versioned ABI v2 & Narrow Capabilities ([`plugin_api.rs`](../crates/zeus-script/src/plugin_api.rs), [`wasm_host.rs`](../crates/zeus-script/src/wasm_host.rs), `#![forbid(unsafe_code)]`)**:
  - Plugins declare explicit capabilities (`ReadMemory`, `ReadDisasm`, `ReadSsa`, `WriteAnnotations`, `WritePatches`, `RegisterLoader`, `DeobfuscateIr`, `RenderUiPanel`) and resource limits (`max_fuel`, `max_memory_bytes` via `wasmi::StoreLimitsBuilder`, `max_output_bytes`, `max_mutations`, `timeout_ms`, `max_ipc_requests`) with zero ambient filesystem/network/clock/WASI access.
  - Supports **Custom Binary Loaders** (`zeus_register_loader` -> `build_analysis_from_loader_image` -> live `Workspace` mount & SSA decompilation), **Deobfuscators** (`zeus_emit_deobf_rule`, annotations, patches), and **Declarative UI Panels** (`Metric`, `Badge`, `Markdown`, `Table`, `Tree` rendered in [`m16_panel.rs`](../crates/zeus-ui/src/m16_panel.rs) and persisted in `.zeusdb`).
- **Out-of-Process JSON-RPC Stdio Bridge ([`ipc_plugin.rs`](../crates/zeus-script/src/ipc_plugin.rs), `#![forbid(unsafe_code)]`)**:
  - Runs third-party tools (e.g., Python + `/opt/homebrew/bin/z3`) over bounded newline-delimited JSON-RPC stdio with per-callback capability enforcement (`-32003` on denial), strict wall-clock timeouts (killing runaway subprocesses), and crash isolation.

---

## 3. Pillar 3: Closed-Loop Autonomous Verification & SHA-256 Evidence Chains

- **Hypothesis -> Experiment -> Proof -> Atomic Commit ([`verify.rs`](../crates/zeus-agent/src/verify.rs), [`evidence_chain.rs`](../crates/zeus-core/src/evidence_chain.rs), `#![forbid(unsafe_code)]`)**:
  - `zeus_verify` (`hypothesize`, `verify_chain`, `list_evidence`, `export_report`) tests 5 typed hypotheses (`decrypt_buffer`, `opaque_predicate`, `mba_equivalence`, `function_prototype`, `vm_semantic_equivalence`) using bounded ZIR emulation (`unlifted_steps == 0`), bitvector SMT / external Z3 + algebraic MBA equivalence, and verified VM devirtualization.
  - **Fail-Closed Guarantee**: Refuted or inconclusive hypotheses commit **zero** workspace/symbol/type/CFG mutations. Verified hypotheses commit atomically to `Document`, `Workspace`, `TypeLibrary`, `CrdtLog`, and [`apply_m16_verified_overlays_to_decompile`](../crates/zeus-agent/src/suite_tools.rs) so `zeus_decompile_ssa` immediately updates and persists identically across `.zeusdb` reopen.
  - Every test appends an immutable SHA-256 hash-chained `EvidenceEntry` (`prev_hash`, `entry_hash`, `sample_sha256`, `mapping_revision`, `bounds`, `witness`, `committed_op_ids`), exportable via [`report.rs`](../crates/zeus-agent/src/report.rs) (SARIF v2.1.0 & Markdown) and independently verifiable against tampering, sample mismatch, and stale mapping revisions.

---

## 4. Measured Verification Timings (Apple Silicon M1 Air, `release` `--no-default-features`)

| Suite | Elapsed | Key Verified Scenarios |
|---|---:|---|
| [`verify_m16_collab.py`](../benchmarks/m16/verify_m16_collab.py) | `1.409 s` | 3-peer CRDT convergence across all 6 merge permutations + idempotency + conflict audit; Git `.zeuslog` 3-way merge; live `zeus-sync` (`401` auth, `409` cross-binary guard, delta pull/push); `.zeusdb` reopen parity; mixed-version v1/v2/v99 checks |
| [`verify_m16_plugins.py`](../benchmarks/m16/verify_m16_plugins.py) | `1.006 s` | Wasm custom `ZBIN` loader mounted into `Workspace` & SSA-decompiled; Wasm deobfuscator + denied `write_patches` + fuel/memory/ABI v1 rejection; live Python + Z3 JSON-RPC plugin (`-32003` denial, timeout kill, crash isolation); `.zeusdb` panel & decompile parity |
| [`verify_m16_verify.py`](../benchmarks/m16/verify_m16_verify.py) | `0.480 s` | Real Clang `-O1` ARM64 Mach-O (`sub_decrypt`, `sub_opaque_mba`, `sub_packet_sum`): closed-loop ZIR string decryption, SMT/Z3 opaque predicate + MBA proof, C prototype + test-input emulation, fail-closed negative tests, `.zeusdb` reopen parity, SARIF/Markdown export, bit-flip tamper & stale revision detection |
| **Total M16 Suite** | **`2.895 s`** | **All 3 M16 pillars verified end-to-end with zero stubs** |

---

## 5. Honest Comparison Against Industry Collaboration, Plugins & AI Wrappers

| Dimension | Hand of Zeus (M16) | IDA Teams + IDAPython | Ghidra Server + Java / PyGhidra | Binary Ninja Collab + Python API | Unverified LLM-over-MCP Wrappers |
|---|---|---|---|---|---|
| **Collaboration Model** | Pure-Rust op-log CRDT (`(lamport, peer_id, seq)`) + Git `.zeuslog` JSONL 3-way merge + `zeus-sync` TCP/HTTP | Central Vault server + manual merge UI; binary `.i64` requires Teams license | Central RMI/TLS checkout server; binary `.gpr` requires lock/checkout or manual merge | Central server sync; proprietary cloud/enterprise license | No multi-user CRDT or conflict audit |
| **Plugin Sandboxing** | Capability-gated `wasmi` (fuel, linear-memory cap, zero ambient fs/net/clock) + timeout/cap-isolated JSON-RPC IPC | Unsandboxed native C++ / IDAPython in-process (full OS access, crashes take down IDA) | Unsandboxed JVM / PyGhidra in-process | Unsandboxed C++ / Python in-process | No plugin ABI / arbitrary host execution |
| **Autonomous Analysis Grounding** | Closed-loop hypothesis -> bounded ZIR emu / SMT / Z3 proof -> fail-closed rollback -> SHA-256 hash-chained evidence ledger | Manual script execution; no proof-gated rollback or cryptographic evidence chain | Manual script execution; no proof-gated rollback or evidence chain | Manual script execution; no proof-gated rollback or evidence chain | Unchecked LLM guesses written directly into DB annotations without proof or tamper-evident audit |
| **Auditability & Reproducibility** | Every entry anchored to `sample_sha256` + `mapping_revision`, exported to SARIF/Markdown, tamper-checked via `verify_chain` | Undo history only | Local transaction history | Local undo stack | Non-reproducible chat transcripts |

---

## 6. Workspace Quality, Zero-`unsafe` Audit & Regression Sweep

- `cargo fmt --check`: **0 diffs**.
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**.
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates**.
- **Zero-`unsafe` audit**: Verified `#![forbid(unsafe_code)]` across all existing zero-`unsafe` crates/modules and all new M16 modules (`crates/zeus-core/src/{collab,evidence_chain}.rs`, `crates/zeus-script/src/{plugin_api,wasm_host,ipc_plugin}.rs`, `crates/zeus-agent/src/verify.rs`, `crates/zeus-ui/src/m16_panel.rs`, `binaries/zeus/src/bin/zeus-sync.rs`).
- **M10–M15.10 Host Regression Sweep**: All 26 suites across M10 (`4`), M11 (`2`), M12 (`4`), M13 (`4`), M14 (`6`), and M15–M15.10 (`6`) passed 100% against the final release binaries.
