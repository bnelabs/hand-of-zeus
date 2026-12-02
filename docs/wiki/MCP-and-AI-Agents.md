# MCP Server & AI Agents Guide

Hand of Zeus is built **MCP-native**: AI agents get the exact same typed AST, Value/Memory SSA, emulation, taint, deobfuscation, and cross-framework graph APIs as the desktop UI over newline-delimited JSON-RPC stdio (`zeus-headless --mcp` or `zeus --mcp`).

> [!IMPORTANT]
> For coding agents modifying this repository or autonomous triage agents running `zeus-headless`, keep [AGENTS.md](../../AGENTS.md) in context for build constraints (`YRX_REGENERATE_MODULES_RS=false`, `-j 2`) and evidence rules.

---

## 1. Launching & Configuring MCP

### MCP Client Stdio Configuration

Add Hand of Zeus to Claude Desktop, Cursor, Antigravity, or any MCP-compatible client:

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

### Launch Modes

| Target Type | Command Flags | Notes |
|---|---|---|
| **Native binary** (ELF/PE/Mach-O/Wasm/APK) | `zeus-headless --mcp "/path/to/bin"` | Auto-detects format, loads companion `.pdb` if beside PE |
| **Saved `.zeusdb` / `.zeus.json`** | `zeus-headless --mcp --project "/path/to/proj.zeusdb"` | Also opens standalone DSC cross-index `.zeusdb` databases |
| **Apple `dyld_shared_cache`** | `zeus-headless --mcp "/System/.../dyld_shared_cache_arm64e"` | Opens 4,000+ image cache in milliseconds; mount frameworks on demand |
| **Firmware / Raw image** | `zeus-headless --mcp --firmware "/path/to/fw.bin"` | Scans regions, entropy, DTB/UEFI/SquashFS/JFFS2 recursively |
| **Force binary on `.json`** | `zeus-headless --mcp --file "/path/to/raw.json"` | Prevents treating JSON input as a `.zeus.json` project |
| **One-shot CLI tool call** | `zeus-headless tool <tool_name> --args '<json>' "<input>"` | Invokes any of the 40 MCP tools directly from shell/scripts |
| **Compilable-C11 project export** | `zeus export-c "<input>" --out "<dir>" [--verify-compile]` | Exports standalone buildable C11 project + `Makefile` + `manifest.json` |
| **Automotive ECU & Bus RE** | `zeus ecu <triage\|sda-resolve\|maps\|autosar\|parse-bus\|frame-re\|correlate> ...` | Offline TriCore/PPC-VLE/RH850 ECU triage, DBC/ARXML/ODX/A2L/BLF/MF4/PCAPNG, frame RE & bus-to-firmware correlation |

---

## 2. Core Agent Rules & Pagination

1. **Page limits (`1..=64`)**: `zeus_list`, `zeus_references`, `zeus_call_path`, `zeus_artifact`, and `zeus_decompile_ssa` page fields (`memory_page`, `hir_page`, `expression_page`, `exception_page`, `range_page`, `virtual_page`) use `{"offset": 0, "limit": 64}` and return `next_offset` (`null` when exhausted).
2. **Exact hex locations**: Pass exact symbols (e.g. `_main`), labels, or `0x`-prefixed virtual addresses. Every listing row returns both virtual `address` and raw `file_offset`.
3. **Revision-guarded mutations**: Write tools (`zeus_note`, `zeus_remap`) require `"revision"` matching the latest `mapping.mapping_revision` returned by prior calls to prevent stale writes after a remap.
4. **Structured outputs**: Every MCP tool returns both human-readable text JSON (`content[0].text`) and machine-parsed `structuredContent` with artifact SHA-256 identity.
5. **Non-destructive by default**: `zeus_patch` operates in memory over copy-on-write overlays; binary exports only happen on explicit save (`zeus_workspace save_project` / `zeus_save_findings`).

---

## 3. Complete MCP Tool Catalog (`40` Tools)

All tool schemas are introspectable via MCP `tools/list` or `zeus-headless tools`.

### A. Discovery, Navigation, Remapping & Evidence (`11` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_overview` | Yes | `{}` | Mapping identity, SHA-256, language/compiler/mitigations, totals |
| `zeus_status` | Yes | `{}` | Active mapping, recent tool stages, timings, and errors |
| `zeus_list` | Yes | `kind` (`functions`, `instructions`, `sections`, `symbols`, `strings`, `types`, `regions`, `entropy`, `notes`), `query`, `page` | Paginated search & browsing with raw `file_offset` |
| `zeus_artifact` | Yes | `query`, `page` | Browse ZIP/APK/AAB/IPA/ASAR/DEX/.NET/Wasm contents |
| `zeus_function` | Yes | `location`, `view` (`pseudocode`, `review`, `assembly`, `blocks`), `page` | Read function views row-by-row |
| `zeus_bytes` | Yes | `file_offset` or `address`, `length` (`1..=512`) | Bounded hex/raw byte inspection |
| `zeus_references` | Yes | `location`, `direction` (`incoming`/`outgoing`), `page` | Static xrefs + live `dsc_index_xrefs` when a DSC index is attached |
| `zeus_call_path` | Yes | `from`, `to`, `page` | Shortest direct or cross-image DSC call path |
| `zeus_remap` | No | `revision`, `mapping` (`mode`: `reset`/`image`/`native`/`slice`/`region`/`raw`, ...) | Re-interpret bytes (Mach-O slice, firmware region, raw ISA/base) |
| `zeus_note` | No | `revision`, `location`, `label`, `note`, `bookmarked` | Annotate symbols, comments, and bookmarks |
| `zeus_save_findings` | No | `{}` *(only exposed when `--output-dir` is set)* | Persist current mapping & draft notes to `.zeusdb` |

### B. SSA Decompilation, Types, Signatures, Diff & Metadata (`7` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_decompile_ssa` | Yes | `location`, `fold_arc` (default `true`), `deobfuscate`, `smt_solver`, `type_pack`, `hir_page`, `expression_page`, `memory_page`, `exception_page`, `range_page`, `virtual_page` | Value + Memory SSA decompilation, ARC folding, Swift witness/async views, HIR/expr AST |
| `zeus_decompile_ssa_batch` | Yes | `locations` (`1..=16`) | Parallel batch decompilation preserving identical summary fields |
| `zeus_types` | No | `action` (`load`, `list`, `layout`, `save_pack`, `load_pack`, `save_project`, `reload_project`), `header`, `type_name`, `path` | C headers, ABI layouts, versioned `.zeusdb` type packs |
| `zeus_metadata` | Yes | `image` | ObjC classes/blocks (`__block`), Swift types/protocols/conformances/assocty/VWT/async, Go, C++ RTTI |
| `zeus_signatures` | No | `action` (`scan`, `warp_build`, `warp_match`, `resolve_symbols`), `flirt`, `pack_path`, `symbol_dirs` | `.zsig`, FLIRT `.pat`, WARP v2 structural matching, offline `.dSYM`/`.debug`/`.pdb` |
| `zeus_yara` | Yes | `rule` | Built-in or custom YARA-X rules (crypto, PEM, patterns) |
| `zeus_diff` | Yes | `other_path`, `max_functions` | Structural BinDiff across two binaries |

### C. Apple `dyld_shared_cache`, Multi-Image Workspaces & Managed Code (`3` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_workspace` | No | `action` (`list`, `mount`, `mount_apk`, `unmount`, `xrefs`, `resolve`, `recover_jni`, `save_project`), ... | Multi-module mounting, dependency linking, cross-image xrefs & save |
| `zeus_dsc` | No | `action` (`info`, `list`, `mount`, `symbols`, `resolve_pointer`, `resolve_stub`, `index_build`, `index_open`, `index_stats`, `query_symbol`, `query_selector`, `query_protocol`), ... | Selective dylib mount + bounded streaming cross-framework graph |
| `zeus_managed` | No | `action` (`info`, `manifest`, `resources`, `classes`, `methods`, `disassemble`, `decompile`, `bridges`, `apply_il2cpp`, `mount`, `call_path`, `taint`), ... | Android APK/DEX/OAT/JNI & .NET/R2R/Unity IL2CPP analysis |

### D. Emulation, Taint, Deobfuscation, Debugging & TTD (`8` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_emulate` | Yes | `location`, `registers`, `memory`, `max_steps`, `sve_vl_bytes`/`vlen_bytes`, `modules`, `load_dependencies`, `write_page`, `exception_page` | Bounded ZIR VM execution + Win64 DLL loader & SEH |
| `zeus_taint` | Yes | `location`, `sources` (`[{location, label}]`) | Forward taint tracking & interval opaque-predicate detection |
| `zeus_deobf` | No | `action` (`mba_simplify`, `prove`, `deobfuscate`, `trace_record`, `trace_import`, `trace_list`, `devirt`, `unpack`), `expr`, `sbox_tables`, `enable_cegis`, `timeout_ms`, `smt_solver`, `location`, `lift_exceptions`, `max_layers`, `shadow_clean_read`, `code_patches`, `trace_iat_thunks`, `stolen_oep_prefix_hex`, `relocate_iat`, `rebuild_pdata`, `rebuild_reloc`, `commit`, ... | Z3/CEGIS bitvector proofs, permutation-poly/auto `.rodata` S-box MBA, OLLVM + IR exception-handler inlining & anti-debug virt, threaded/nested VM devirt, IAT-thunk W^X unpacker + `UNWIND_INFO`/`.reloc2` rebuild |
| `zeus_debug_info` | Yes | `{}` | Host live-debugging capability check (Mach / `ptrace` / GDB RSP) |
| `zeus_debug_gdb` | No | `host_port`, `endian`, `step`, `memory_address`, `memory_length` | GDB RSP stub inspection, registers, memory & stepping |
| `zeus_debug_dump` | No | `action` (`inspect`, `mount`, `read_memory`, `threads`, `backtrace`, `peb_teb`, `kdbg_deobfuscate`, `kernel_objects`), `path`, `pdb_path`, `cr3`, ... | Windows Minidump (`.dmp`) & Kernel Dump (`PAGEDU64`) offline forensics |
| `zeus_probe` | No | `action` (`compile_plan`, `compile_template`, `ingest_ring`, `apply_feedback`, `feedback_status`, `live_attach_check`, `stub_query`, `export_runtime_c`), ... | Stealth hooks, ARM64/`x86_64` `@stalk_ttd`, ObjC/Swift/C templates, `ZEUSPRB1` ring ingest & remote `zeus-stub` |
| `zeus_ttd` | No | `action` (`decode_pt`, `decode_coresight`, `decode_perf_data`, `from_probe_ring`, `stream_ingest`, `stream_open`, `taint_backslice`, `symbolicate`, `hv_run`, `load`, `step`, `reverse_step`, `continue`, `reverse_continue`, `seek`, `watch_history`, `reverse_watchpoint`, `register_history`, `query_state`, `hypervisor_qmp`, `kdnet_probe`), ... | Intel PT / ARM ETMv4 / `perf.data` / LZ4 streaming 2M-step TTD, `taint_backslice`, `register_history`, `.dSYM`/Build-ID symbolication, Hypervisor & KDNet |

### E. Firmware, Automotive ECU, Banks, SLEIGH, Patching, Scripting, Collab & Proof (`11` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_firmware_extract` | Yes | `max_depth`, `max_bytes`, `dtb_offset` | Bounded Matryoshka firmware extraction, secret triage & DTB→DTS |
| `zeus_banks` | Yes | `{}` | Inspect banked/overlay memory regions (e.g. GBA/NES/banked ROMs) |
| `zeus_map_bank` | No | `action` (`add`, `switch`), `id`, `virtual_base`, `size`, `file_offset`, ... | Register or activate banked memory windows |
| `zeus_sleigh_compile` | Yes | `path` / `source`, `format`, `include_dirs`, `save_zsla`, `zsla_path`, `db_path`, `hex`, `address`, `endian` | Pure-Rust SLEIGH `.slaspec`/`.sla` compiler, `.zsla` cache & ZIR lift |
| `zeus_patch` | No | `action` (`list`, `assemble`, `nop`, `hex`, `toggle`, `remove`, `preview`), ... | Copy-on-write inline assembly & hex patching |
| `zeus_script` | No | `language` (`rhai`/`wat`), `source`, `func`, `max_operations` | Run stateful Rhai scripts or Wasm analysis plugins |
| `zeus_collab` | No | `action` (`status`, `record`, `apply_ops`, `export_jsonl`, `import_jsonl`, `git_merge3`, `conflicts`, `sync_push`, `sync_pull`, `sync_bidirectional`, ...), ... | CRDT collaboration, `.zeuslog` Git merges, `zeus-sync` live sync |
| `zeus_plugin` | No | `action` (`run_wasm`, `run_ipc`, `list_panels`, `registry_list`, `registry_install`, `registry_enable`, `registry_disable`, `registry_verify`, `registry_sign`, `registry_run`), `capabilities`, ... | Capability-gated Wasm (`wasmi`), IPC JSON-RPC (`ida_compat.py`/`binja_compat.py`) & P-256-signed registry plugins |
| `zeus_verify` | No | `action` (`hypothesize`, `auto_analyze`, `generate_keypair`, `verify_chain`, `list_evidence`, `export_report`), `kind`, ... | Closed-loop hypothesis proving, ECDSA P-256 attestation & SARIF/Markdown reports |
| `zeus_export_c` | Yes | `out_dir`, `verify_compile`, `binary_name` | Export opened binary or `.zeusdb` project into buildable C11 project (`Makefile`, globals/relocs, `funcs.c`, `main.c`, `manifest.json`) |
| `zeus_ecu` | No | `action` (`triage`, `sda_resolve`, `maps`, `autosar`, `parse_bus`, `frame_re`, `correlate`, `verify_handler`, `assemble_flash`, `ovc_overlay`, `soc_ipc_graph`, `ipcf_snapshot`, `android_ota`, `android_super`, `android_avb`, `ivi_services`) | Offline ECU and Android Automotive analysis, flash assembly, TC3xx calibration overlays and cross-core IPC |

### ECU SoC projects

1. Create a JSON manifest with cores, partition paths and optional shared-region views. Paths are relative to the manifest directory. See the [O1 verification report](../O1_COMPARISON.md) for the manifest fields and supported mappings.
2. Call `zeus_ecu` with `action: "assemble_flash"`, `manifest_path` and a new `project_path` ending in `.zeusdb`. Reopen that project with `zeus-headless --mcp --project PATH`. The assembly response reports gaps and physical overlaps. VBF imports validate each block CRC-16 and the header's CRC-32 when it is present.
3. Call `soc_ipc_graph` with `view: "edges"` for directed links or `"accesses"` for individual reads and writes. Pass the returned `next_offset` and use a `limit` from 1 to 64. Edges carry `declared_region_static_access` evidence and require shared-region views declared in the manifest. The `"regions"` view also lists candidate shared RAM where writable extents coincide. The other views are `"cores"` and `"diagnostics"`.
4. Call `ovc_overlay` with a core name and address to read its active memory view. To switch a block, pass `block`, `enabled` and the current `artifact.mapping_revision` as `revision`. A successful switch applies to subsequent reads and emulation in that session.
5. Use `core!symbol` or `core!0xADDRESS` with `zeus_function`, `zeus_decompile_ssa` or `zeus_emulate` to select a core when its virtual addresses overlap another core's.

### Calibration maps, AUTOSAR tables and bus captures

Use `zeus_ecu` with the actions below. Each list view accepts a `limit` from 1 to 64 and continues at the returned `next_offset`. Aggregate responses include separate pagination metadata for each new list.

| Action | Options and results |
|---|---|
| `maps` | Recover inline curves, surfaces and cuboids, or join separately stored axes and values at interpolation calls. Supply optional `interp_helpers` addresses or symbols and an `a2l_path` for module-scoped names, physical previews and units. Select `view: "annotations"` or `"interp_helpers"` to page those records. `export_a2l_path` writes representable raw calibrations with typed layouts and axis references. |
| `autosar` | Use `view: "nvm_blocks"` or `"dem_dtcs"` for descriptor records. A Dem record includes a SID 0x19 handler when a firmware reference supports the link. |
| `parse_bus` | Import a capture from disk and page `xcp_events`, `xcp_daq_samples`, `ccp_events` or `ccp_daq_samples`. CAN sessions are recognized through a CONNECT exchange. Supply `xcp_can_ids` or `ccp_can_ids` as a master/slave pair and optionally set `can_channel`. Use `ccp_byte_order` to select the CCP parameter order, which defaults to big-endian. |
| `correlate` | Supply `capture_path` and optionally `a2l_path`. Use `view: "calibration_correlations"` for sample values, map cell indices and firmware cross-references. Use `view: "dtc_correlations"` for DTCs reported by UDS SID 0x19. |

Map and correlation reads use the active TC3xx OVC view when the project supplies one. Address extensions are retained. A nonzero extension is matched only to an explicitly described A2L object with the same extension. Captured downloads report the command result and affect only the decoder's reconstruction of the transfer pointer.

`discovery_source` identifies the evidence behind each map. A2L fixed axes have values and no memory address. For descending index layouts, previews and correlation indices use logical order, and `values_va` and cell addresses still refer to storage. The maps response reports shared definition addresses in `ambiguous_a2l_addresses` and lists any omitted raw export addresses in `unexported_a2l_map_addresses`. XCP block downloads preserve the individual request counters and byte ranges in `download_fragments`.

Set `apply_annotations: true` on `maps` with the current `artifact.mapping_revision` as `revision` to save generated comments at map addresses and cross-references. Reapplying updates the generated comments for the current memory view. The comments appear in the assembly view of `zeus_function` and in `zeus_decompile_ssa`, and can be saved through `zeus_save_findings`.

The CLI equivalents use hyphenated action and option names. Supported options include `--view`, `--offset`, `--limit`, `--interp-helpers VA,VA`, `--xcp-can MASTER,SLAVE`, `--ccp-can MASTER,SLAVE`, `--can-channel` and `--ccp-byte-order`.

The O3 reports record fixture coverage, independent ASAM value checks and comparisons on real firmware. [O3 verification](../O3_COMPARISON.md) · [O3 qualification](../O3_QUALIFICATION.md)

### Android Automotive firmware and IPC evidence

The `soc_ipc_graph` action accepts `sources` for input hashes, `extents` for byte provenance and `observations` for paired accesses from an imported capture. Pass both `core` and `partition` for flash source extents. Static `accesses` can include a `last_possible_address` where an index is bounded. Exact static edges and paired capture observations have separate views.

| `zeus_ecu` action | Inputs and output |
|---|---|
| `android_ota` | `image_path` points to an Android `payload.bin`. Use `view: "extents"` and `partition` for provenance, or add a new `output_path` to reconstruct it. Supply `base_path` for a delta with a declared base. |
| `android_super` | `image_path` points to a raw or sparse `super` image. Select `slot` for multiple metadata slots. Use `view: "extents"` and `partition` for the selected map, or pass `output_path` to extract it. |
| `android_avb` | `image_path` points to `vbmeta` or a partition with an AVB footer. `trusted_key_sha256` verifies the metadata signature against a pinned key. Use `partition` and optional `base_path` to verify the partition hash. |
| `ivi_services` | `manifest_path` describes the selected VINTF, init, APK or DEX, and Perfetto evidence for each domain. Use `view: "services"`, `"clients"` or `"observations"`. |
| `ipcf_snapshot` | `manifest_path` describes two NXP IPCF ring snapshots and their element geometry. Pending elements include direction, snapshot digest and the element's file offset. |

List views accept `limit` from 1 to 64 and continue at `next_offset`. The [O1.6 report](../O1_6_COMPARISON.md) describes the capture and infotainment manifests and the supported reconstruction operations.

---

## 4. Recommended Agent Playbooks

1. **Rapid Stripped Binary Triage**:
   `zeus_overview` → `zeus_yara` → `zeus_signatures` (`flirt: true` or `action: "warp_match"`) → `zeus_list` (`kind: "strings"`) → `zeus_decompile_ssa_batch` → `zeus_verify` (`action: "hypothesize"`).
2. **Apple Swift / ObjC Analysis**:
   `zeus_metadata` (inspect `objc_blocks`, `swift_nominal_types`, `swift_protocols`, `swift_conformances`, `swift_async_functions`) → `zeus_decompile_ssa` (default `fold_arc: true`, toggle `fold_arc: false` if auditing retain/release bugs).
3. **macOS `dyld_shared_cache` Cross-Framework Investigation (`< 512 MiB` RSS)**:
   Open DSC → `zeus_dsc` (`action: "index_build"`, `images: [...]`, `output: "idx.zeusdb"`) → query via `query_symbol`, `query_selector`, `query_protocol` → selectively `mount` only the exact framework containing an interesting VA, then inspect with `zeus_decompile_ssa` and cross-image `zeus_call_path`.
4. **Obfuscated / Packed Sample Recovery**:
   `zeus_deobf` (`action: "unpack"`, optionally `shadow_clean_read: true`, `relocate_iat: true`, `rebuild_pdata: true`) → `zeus_deobf` (`action: "devirt"` with `max_layers`, or `action: "deobfuscate"` with `lift_exceptions: true`, `commit: true`, or `zeus_decompile_ssa` with `deobfuscate: true`, optionally `smt_solver: "/opt/homebrew/bin/z3"`) → confirm behavior via `zeus_emulate` + `zeus_verify` (`vm_semantic_equivalence` / `decrypt_buffer`).

---

[← Architecture](Architecture.md) · [Next: Apple Swift, ObjC & DSC →](Apple-Swift-ObjC-and-DSC.md)
