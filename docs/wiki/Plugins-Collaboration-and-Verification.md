# Plugins, Collaboration & Verification

---

## 1. Plugins & Scripting (`crates/zeus-script`, `sdk/`)

| Runtime | Use Case | Sandboxing & Capabilities |
|---|---|---|
| **Embedded Rhai** (`zeus_script`) | Interactive triage scripts | Stateful annotations/patches with bounded operation counts |
| **WebAssembly (`wasmi`)** (`zeus_plugin run_wasm`) | Deterministic analyzers, decoders, custom loaders | Fuel-metered and memory-capped with explicit capability ACLs (`sdk/rust/zeus_wasm_sdk.rs`) |
| **JSON-RPC IPC** (`zeus_plugin run_ipc`) | External Python/solver/ML analyzers and UI panels | Subprocess timeout guard, strict JSON-RPC ABI, hostcalls (`get_comment`, `emit_evidence`, `emulate_snippet`, etc.), SDK in `sdk/python/zeus_plugin_sdk.py` |
| **Signed Plugin Registry** (`zeus plugin`) | Installable first-party and third-party plugins | `zeus-plugin-v2` manifests verified with SHA-256 package digests and ECDSA P-256 signatures against `plugins/TRUSTED_KEYS.toml`, persisted enable/disable state in `.zeusdb` |

---

## 2. CRDT Collaboration & `zeus-sync`

- **Causal CRDT log:** Tracks labels, comments, types, patches, and bookmarks.
- **`.zeuslog` JSONL & 3-way merge:** Export/import line-oriented logs with deterministic `git_merge3` and conflict resolution inside `.zeusdb`.
- **`zeus-sync` daemon:** HTTP/SSE sync server using encrypted `ZENC` transport by default (ephemeral P-256 ECDH + AES-256-GCM without X.509 CA pinning; terminate TLS via a reverse proxy on untrusted networks; `--insecure-plaintext` is opt-in), token auth, conflict `409` guards, delta sync, and presence tracking.

---

## 3. Hypothesis Verification & Attestation (`zeus_verify`)

- **Hypothesis kinds:** `decrypt_buffer`, `opaque_predicate`, `mba_equivalence`, `function_prototype`, and `vm_semantic_equivalence`.
- **`auto_analyze`:** Proves candidate properties with ZIR VM / SMT / type checks, commits verified annotations atomically, and exports SARIF or Markdown reports.
- **ECDSA P-256 evidence chains:** Generates keypairs, binds tamper-evident SHA-256 + P-256 attestations to `sample_sha256` and `mapping_revision`, and validates chains.

---

## 4. External Runtime Packs & `zeus certify`

- **External `.ztil` / `.zsigpack` packs:** Runtime type libraries and signature packs live outside `zeus-headless` in `~/.local/share/zeus/packs/` (generated with `scripts/generate_packs.py`, override via `--packs DIR`).
- **Differential verification (`zeus certify`):**
  - **Linux `ET_DYN` / PIE (`--unsafe-host-exec`):** Sandboxed native execution (`RLIMIT_*` + `seccomp-bpf`) with deterministic bump-arena libc interposition and global-buffer seeding.
  - **Cross-ISA QEMU user-mode:** Independent oracles for `ARM32`/`Thumb-2`, Linux static-PIE, and `MIPS` when QEMU user-mode binaries are installed.
  - **WebAssembly (`wasmi`):** Sandboxed oracle with a `4 MiB` sparse linear-memory snapshot cap, 2-value multivalue tuple lowering, and pure internal callee linking.
  - **Honest grading:** Built-in ZIR emulator results (`self_referential_oracle: true`) are graded `tentative_zir_agrees`, separate from independent `agrees`. Pure PLT trampolines and zero-effect void CRT stubs remain `unchecked`. Windows PE DLLs currently use `ZirEmulator` only.

---

[← Managed, Mobile & Firmware](Managed-Mobile-and-Firmware.md) · [Wiki Home](Home.md)
