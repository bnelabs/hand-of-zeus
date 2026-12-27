# Hand of Zeus (`HoZ`) — Agent Operational Guide

Concise map and usage rules for AI coding agents working in this repository and MCP clients running `zeus-headless`.

---

## 1. Workspace Layout (`17` Crates, Rust Edition `2024`)

| Path | Role |
|---|---|
| `crates/zeus-core` | Read-only `ByteSource`, `AddressSpace`, CoW `PatchLayer`, `redb` `.zeusdb` store, DSC/TTD tables, CRDT collaboration, encrypted sync, P-256 evidence chains |
| `crates/zeus-sleigh` | SLEIGH `.slaspec` compiler, external `.sla` v3/v4 loader, decision trees, `.zsla` cache |
| `crates/zeus-formats` | Mach-O, ELF, PE, `dyld_shared_cache`, Swift/ObjC metadata, DWARF, PDB, minidump, Wasm, PE/Mach-O rebuild, ECU flash containers |
| `crates/zeus-android` | APK/DEX/ODEX/VDEX/OAT/AXML/ARSC parsing, Smali, Java/Kotlin decompiler, JNI bridge |
| `crates/zeus-dotnet` | ECMA-335 CLR, CIL, C# decompiler, ReadyToRun, NativeAOT, Unity IL2CPP |
| `crates/zeus-arch` | Native decoders, structured operands, inline assemblers, embedded `.slaspec` definitions |
| `crates/zeus-ir` | ZIR lifters, SSA, SCCP, Memory SSA, e-graph MBA, bounded CDCL SMT, deobfuscation |
| `crates/zeus-types` | C declaration parser, ABI layouts, type constraints, ObjC encodings, type packs |
| `crates/zeus-firmware` | Recursive firmware unpacking, stream carving, IoT/ICS/automotive/telecom/TEE dissectors |
| `crates/zeus-analysis` | Orchestration, `Workspace`, DSC index, signature packs, FLIRT, YARA, BinDiff, ECU/RTOS analysis |
| `crates/zeus-decompiler` | HIR/SAILR structuring, provenance, struct synthesis, SSA-to-C11 emitter, `export-c` |
| `crates/zeus-dynamic` | `ZirEmulator`, taint, GDB RSP, probes, TTD, VM devirtualization, W^X unpacker, KDNet framing |
| `crates/zeus-stub` | Standalone remote GDB RSP + live user-mode debug stub (`~705 KiB` release) |
| `crates/zeus-script` | Rhai scripting, `wasmi` Wasm host, JSON-RPC IPC plugins, P-256 signed plugin registry |
| `crates/zeus-agent` | `43`-tool MCP stdio/HTTP server (`44` with `--output-dir`), `certify`, `sweep`, `triage`, `verify`, ECU CLI |
| `crates/zeus-ui` | Native `egui`/`eframe` desktop workstation |
| `binaries/zeus` | Binaries: `zeus`, `zeus-headless`, `zeus-stub`, `zeus-sync` |

---

## 2. Build & Verify Rules

1. **Always set `YRX_REGENERATE_MODULES_RS=false`** and size `-j N` from available RAM (`RAM_GIB / 3`, clamped to `[1, nproc]`):
   ```sh
   RAM_GIB=$(awk '/MemTotal/{printf "%d", $2/1048576}' /proc/meminfo)
   J=$(( RAM_GIB / 3 )); [ "$J" -lt 1 ] && J=1
   [ "$J" -gt "$(nproc 2>/dev/null || sysctl -n hw.ncpu)" ] && J=$(nproc 2>/dev/null || sysctl -n hw.ncpu)
   cargo fmt --all -- --check
   YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j "$J" -- -D warnings
   YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets --features zeus/yara -j "$J" -- -D warnings
   YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j "$J"
   ```
2. **Code hygiene:** Preserve `#![forbid(unsafe_code)]` on safe modules, avoid adding third-party dependencies when workspace crates suffice, and keep runtime packs external (`~/.local/share/zeus/packs/`).
3. **Release settings:** Do not set `panic = "abort"` in `[profile.release]`. Keep `zeus-headless` (`--no-default-features`) compact (`<= 55 MiB`).
4. **Tests & docs:** Keep temporary test artifacts inside `tempfile::TempDir` / `tempfile.TemporaryDirectory()`. Run `python3 scripts/check-doc-sync.py` after changing MCP tools.

---

## 3. MCP Usage Contract

Default `--tools core` exposes `18` tools; pass `--tools all` (or `ZEUS_MCP_TOOLS=all`) for all **43 MCP tools** (`44` with `--output-dir`, which enables `zeus_save_findings`):

```sh
zeus-headless --mcp --output-dir "/tmp/hoz-findings" -- "/path/to/binary-or-dsc"
zeus-headless --mcp --tools all --output-dir "/tmp/hoz-findings" -- "/path/to/binary-or-dsc"
zeus-headless --mcp-http 127.0.0.1:23458 --output-dir "/tmp/hoz-findings" -- "/path/to/binary-or-dsc"
zeus-headless --mcp --project "/path/to/project.zeusdb"
```

- **Pagination:** List and page views enforce `1 <= limit <= 64`, iterate via `offset` ← `next_offset`, and include `next_call` hints.
- **Provenance & revisions:** Responses tag `origin` and per-instruction `Fate` (`zeus_decompile_ssa` defaults to `provenance_mode="compact"`). Mutating calls (`zeus_note`, `zeus_remap`) require the latest `artifact.mapping_revision`.
- **Batching:** Prefer `zeus_decompile_ssa_batch` (`1..=16` locations) for scans, and `zeus_dsc action="index_build"` before mounting `dyld_shared_cache` frameworks.
- **References:** See [docs/wiki/MCP-and-AI-Agents.md](docs/wiki/MCP-and-AI-Agents.md) for all **43 MCP tools** and [docs/LIMITS.md](docs/LIMITS.md) for known boundaries.
