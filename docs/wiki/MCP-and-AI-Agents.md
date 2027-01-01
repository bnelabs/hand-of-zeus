# MCP Server & AI Agents Guide

Hand of Zeus is built **MCP-native**: AI agents get the exact same typed AST, Value/Memory SSA, emulation, taint, deobfuscation, and cross-framework graph APIs as the desktop UI over newline-delimited JSON-RPC stdio (`zeus-headless --mcp` or `zeus --mcp`) or concurrent loopback Streamable HTTP (`zeus-headless --mcp-http 127.0.0.1:<port>`).

> [!IMPORTANT]
> For coding agents modifying this repository or autonomous triage agents running `zeus-headless`, keep [AGENTS.md](../../AGENTS.md) in context for build constraints (`YRX_REGENERATE_MODULES_RS=false`, host-adaptive `-j N`) and evidence rules.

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
| **Loopback Streamable HTTP** | `zeus-headless --mcp-http 127.0.0.1:23458 -- "/path/to/bin"` | Shares one loaded workspace/DSC index across concurrent agents (`RwLock::read` for queries, exclusive `RwLock::write` for mutations; `POST /mcp`, `GET /health`, `DELETE /mcp`, JSON or `Accept: text/event-stream` SSE; pass `--allow-non-loopback` to bind outside loopback) |
| **Tool Profiles (`--tools`)** | `zeus-headless --mcp --tools core\|all -- "/path/to/bin"` | Defaults to `core` (`18` tools, `~14.9 KB` / `14,894 B`, `0` bare `object` schemas); pass `--tools all` (or `ZEUS_MCP_TOOLS=all`, or `--tools core,ecu,dynamic,...`) for all `43` tools (`44` with `--output-dir`) |
| **Client Setup / Status** | `zeus-headless mcp setup\|status [--client all]` | Configures or inspects Claude Code, Cursor, Claude Desktop, and OpenCode MCP configs (`--dry-run` supported) |
| **Fast Triage / Sweep / Certify / Packs** | `zeus-headless triage\|sweep\|certify\|pack ...` | Lazy triage (`triage --json`, incl. fat Mach-O `slices`/`selected_slice`), host-adaptive sweep (`sweep --workers auto`), differential C11 verification (`certify <BIN> <VA\|all> --max-functions N --unsafe-host-exec`), and external `.ztil`/`.zsigpack` runtime packs (`pack list\|apply\|build-til`, `--packs DIR`, `packs_dir`) |
| **Saved `.zeusdb` / `--store`** | `zeus-headless --mcp --project "/path/to/proj.zeusdb"` | Also opens standalone DSC cross-index `.zeusdb` databases; pass `--store DIR` or `--cache` for first-class `redb` `ZeusStore` caching |
| **Apple `dyld_shared_cache`** | `zeus-headless --mcp "/System/.../dyld_shared_cache_arm64e"` | Opens 4,000+ image cache in milliseconds; mount frameworks on demand |
| **Firmware / Raw image** | `zeus-headless --mcp --firmware "/path/to/fw.bin"` | Scans regions, entropy, DTB/UEFI/SquashFS/JFFS2 recursively |
| **Force binary on `.json`** | `zeus-headless --mcp --file "/path/to/raw.json"` | Prevents treating JSON input as a `.zeus.json` project |
| **One-shot CLI tool call** | `zeus-headless tool <tool_name> --args '<json>' "<input>"` | Invokes any of the 43 MCP tools directly from shell/scripts |
| **Compilable-C11 project export** | `zeus export-c "<input>" --out "<dir>" [--verify-compile]` | Exports standalone buildable C11 project + `Makefile` + `manifest.json` |
| **Automotive ECU & Bus RE** | `zeus ecu <triage\|sda-resolve\|maps\|autosar\|parse-bus\|mdf4-channels\|frame-re\|correlate> ...` | Offline TriCore/PPC-VLE/RH850 ECU triage, MDF4 measurement channels, CAN and LIN captures, J1939, CANopen, gPTP/AVTP, and bus-to-firmware correlation |

---

## 2. Core Agent Rules & Pagination

1. **Page limits (`1..=64`) & `next_call`**: `zeus_list`, `zeus_references`, `zeus_call_path`, `zeus_artifact`, and `zeus_decompile_ssa` page fields (`memory_page`, `hir_page`, `expression_page`, `exception_page`, `range_page`, `virtual_page`, `provenance_page`) use `{"offset": 0, "limit": 64}`, return `next_offset` (`null` when exhausted), and emit a ready-to-invoke `next_call` (`{"tool": ..., "arguments": ...}`) whenever `next_offset` is present.
2. **`origin` & `Fate` Provenance**: Responses distinguish ground-truth bytes from inferred facts with canonical `origin` tags (`direct_bytes`, `symbol_table`, `dwarf`, `warp`, `flirt`, `inferred`, `user_annotation`). `zeus_decompile_ssa` and `zeus_decompile_ssa_batch` include `function_origin`, `prototype_origin`, `provenance.summary` (instruction `Fate` counts: `lowered`, `no_effect`, `opaque`, `unreachable`, `eliminated_*`), `provenance.opaque_addresses`, and page-by-page instruction fates via `provenance_page`.
3. **Exact hex locations**: Pass exact symbols (e.g. `_main`), labels, or `0x`-prefixed virtual addresses. Every listing row returns both virtual `address` and raw `file_offset`.
4. **Revision-guarded mutations**: Write tools (`zeus_note`, `zeus_remap`) require `"revision"` matching the latest `mapping.mapping_revision` returned by prior calls to prevent stale writes after a remap (enforced across concurrent HTTP sessions).
5. **Structured outputs**: Every MCP tool returns both human-readable text JSON (`content[0].text`) and machine-parsed `structuredContent` with artifact SHA-256 identity.
6. **Non-destructive by default**: `zeus_patch` operates in memory over copy-on-write overlays; binary exports only happen on explicit save (`zeus_workspace save_project` / `zeus_save_findings`).

---

## 3. Complete MCP Tool Catalog (`44` Tools Total: `43` Base + `zeus_save_findings` with `--output-dir`)

All tool schemas are introspectable via MCP `tools/list` or `zeus-headless tools [--tools core|all]`. Default `--tools core` exposes `18` high-frequency tools (`zeus_open`, `zeus_overview`, `zeus_status`, `zeus_list`, `zeus_function`, `zeus_bytes`, `zeus_references`, `zeus_call_path`, `zeus_remap`, `zeus_note`, `zeus_gui_session`, `zeus_signatures`, `zeus_types`, `zeus_decompile_ssa`, `zeus_decompile_ssa_batch`, `zeus_patch`, `zeus_triage`, `zeus_certify`, plus `zeus_save_findings` when `--output-dir` is set).

### A. Discovery, Navigation, Multi-Target, GUI Bridge, Remapping & Evidence (`13` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_open` | No | `action` (`open`, `switch`, `list`, `close`), `path`, `kind`, `raw`, `target_id` | Open, switch, list, or close up to `16` concurrent binary/project targets |
| `zeus_overview` | Yes | `{}` | Mapping identity, SHA-256, language/compiler/mitigations, totals |
| `zeus_status` | Yes | `{}` | Active mapping, recent tool stages, timings, and errors |
| `zeus_list` | Yes | `kind` (`functions`, `instructions`, `sections`, `symbols`, `strings`, `types`, `regions`, `entropy`, `notes`), `query`, `page` | Paginated search & browsing with raw `file_offset` and `has_user_note` |
| `zeus_artifact` | Yes | `query`, `page` | Browse ZIP/APK/AAB/IPA/ASAR/DEX/.NET/Wasm contents |
| `zeus_function` | Yes | `location`, `view` (`pseudocode`, `review`, `assembly`, `blocks`), `page`, `svd_path` | Read function rows and annotate proven peripheral references |
| `zeus_bytes` | Yes | `file_offset` or `address`, `length` (`1..=512`) | Bounded hex/raw byte inspection |
| `zeus_references` | Yes | `location`, `direction` (`incoming`/`outgoing`), `page` | Static xrefs + live `dsc_index_xrefs` when a DSC index is attached |
| `zeus_call_path` | Yes | `from`, `to`, `page` | Shortest direct or cross-image DSC call path |
| `zeus_remap` | No | `revision`, `mapping` (`mode`: `reset`/`image`/`native`/`slice`/`region`/`raw`, ...) | Re-interpret bytes (Mach-O slice, firmware region, raw ISA/base) |
| `zeus_note` | No | `revision`, `location`, `label`, `note`, `bookmarked` | Annotate symbols, comments, and bookmarks |
| `zeus_gui_session` | No | `action`, `location`, `view`, `label`, `note`, `bookmarked`, `author` | Live Unix-socket bridge with `zeus` GUI (inspect cursor/selection, jump GUI, sync renames/comments) |
| `zeus_save_findings` | No | `{}` *(only exposed when `--output-dir` is set)* | Persist current mapping & draft notes to `.zeusdb` |

### B. SSA Decompilation, Types, Signatures, Diff & Metadata (`7` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_decompile_ssa` | Yes | `location`, `provenance_mode` (`compact` default, `full`, `summary`, `none`), `fold_arc` (default `true`), `deobfuscate`, `smt_solver`, `type_pack`, `svd_path`, `a2l_path`, `autosar_types`, `hir_page`, `expression_page`, `memory_page`, `exception_page`, `range_page`, `virtual_page`, `provenance_page` | Value + Memory SSA, HIR, source-mapped peripheral references, ARC folding, Swift views, `Fate` provenance & `origin` tags |
| `zeus_decompile_ssa_batch` | Yes | `locations` (`1..=16`) | Parallel batch decompilation preserving identical summary fields |
| `zeus_types` | No | `action` (`load`, `list`, `layout`, `save_pack`, `load_pack`, `save_project`, `reload_project`), `header`, `type_name`, `path` | C headers, ABI layouts, versioned `.zeusdb` type packs |
| `zeus_metadata` | Yes | `image` | ObjC classes/blocks (`__block`), Swift types/protocols/conformances/assocty/VWT/async, Go, C++ RTTI |
| `zeus_signatures` | No | `action` (`scan`, `warp_build`, `warp_match`, `resolve_symbols`), `flirt`, `pack_path`, `symbol_dirs` | `.zsig`, FLIRT `.pat`, WARP v2 structural matching, hardware crypto instructions (`AES-NI`/`SHA-NI`/`ARMv8`), offline `.dSYM`/`.debug`/`.pdb` |
| `zeus_yara` | Yes | `rule` | Built-in `memchr::memmem` rules by default; custom rules require `--features yara` (`yara-x`) |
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
| `zeus_deobf` | No | `action` (`mba_simplify`, `prove`, `solve`, `deobfuscate`, `decrypt_strings`, `trace_record`, `trace_import`, `trace_list`, `devirt`, `unpack`), `expr`, `target_address`, `expected_return`, `max_depth`, `max_candidates`, `max_callsites`, `sbox_tables`, `enable_cegis`, `timeout_ms`, `smt_solver`, `location`, `lift_exceptions`, `max_layers`, `shadow_clean_read`, `code_patches`, `trace_iat_thunks`, `stolen_oep_prefix_hex`, `relocate_iat`, `rebuild_pdata`, `rebuild_reloc`, `commit`, ... | Z3/CEGIS bitvector proofs, bounded symbolic input solving (original-ZIR verified), permutation-poly/auto `.rodata` S-box MBA, automated string decryptor emulation & runtime crypto table detection, OLLVM-style CFF/BCF/MBA + IR exception-handler inlining & anti-debug virt, threaded/nested/looping VM devirt (`training_checks`/`held_out_checks`), IAT-thunk W^X unpacker + `UNWIND_INFO`/`.reloc2` rebuild |
| `zeus_debug_info` | Yes | `{}` | Host live-debugging capability check (Mach / `ptrace` / GDB RSP) |
| `zeus_debug_gdb` | No | `host_port`, `endian`, `step`, `memory_address`, `memory_length` | GDB RSP stub inspection, registers, memory & stepping |
| `zeus_debug_dump` | No | `action` (`inspect`, `mount`, `read_memory`, `threads`, `backtrace`, `peb_teb`, `kdbg_deobfuscate`, `kernel_objects`), `path`, `pdb_path`, `cr3`, ... | Windows Minidump (`.dmp`) & Kernel Dump (`PAGEDU64`) offline forensics |
| `zeus_probe` | No | `action` (`compile_plan`, `compile_template`, `ingest_ring`, `apply_feedback`, `feedback_status`, `live_attach_check`, `stub_query`, `export_runtime_c`), ... | Stealth hooks, ARM64/`x86_64` `@stalk_ttd`, ObjC/Swift/C templates, `ZEUSPRB1` ring ingest & remote `zeus-stub` |
| `zeus_ttd` | No | `action` (`decode_pt`, `decode_coresight`, `decode_perf_data`, `from_probe_ring`, `stream_ingest`, `stream_open`, `taint_backslice`, `symbolicate`, `hv_run`, `load`, `step`, `reverse_step`, `continue`, `reverse_continue`, `seek`, `watch_history`, `reverse_watchpoint`, `register_history`, `query_state`, `hypervisor_qmp`, `kdnet_probe`), ... | Intel PT / ARM ETMv4 / `perf.data` / LZ4 streaming 2M-step TTD, `taint_backslice`, `register_history`, `.dSYM`/Build-ID symbolication, Hypervisor & KDNet |

### E. Firmware, Automotive ECU, Triage, Certify, Banks, SLEIGH, Patching, Scripting, Collab & Proof (`13` Tools)

| Tool | Read-Only | Key Parameters | Purpose |
|---|---:|---|---|
| `zeus_triage` | Yes | `{}` | Fast lazy-open binary triage: format, mitigations, capabilities, blind spots, top functions |
| `zeus_certify` | Yes | `location`, `count`, `steps`, `workers`, `max_functions`, `timeout_ms`, `oracle`, `unsafe_host_exec` | Compile emitted C11 and differentially verify against `ZirEmulator` (`tentative_zir_agrees`), sandboxed native Linux `ET_DYN`/PIE (`--unsafe-host-exec`), QEMU user-mode (`ARM32`/`Thumb-2`, static-PIE, `MIPS`), or sandboxed `wasmi` |
| `zeus_firmware_extract` | Yes | `max_depth`, `max_bytes`, `dtb_offset` | Bounded recursive firmware extraction & carving (`carve.rs`), secret triage & DTB→DTS |
| `zeus_banks` | Yes | `{}` | Inspect banked/overlay memory regions (e.g. GBA/NES/banked ROMs) |
| `zeus_map_bank` | No | `action` (`add`, `switch`), `id`, `virtual_base`, `size`, `file_offset`, ... | Register or activate banked memory windows |
| `zeus_sleigh_compile` | Yes | `path` / `source`, `format`, `include_dirs`, `save_zsla`, `zsla_path`, `db_path`, `hex`, `address`, `endian` | Pure-Rust SLEIGH `.slaspec`/`.sla` compiler, `.zsla` cache & ZIR lift |
| `zeus_patch` | No | `action` (`list`, `assemble`, `nop`, `hex`, `toggle`, `remove`, `preview`, `export`), `output_path`, ... | Copy-on-write inline assembly, hex patching & patched binary export (PE checksum / Mach-O ad-hoc signature refresh) |
| `zeus_script` | No | `language` (`rhai`/`wat`), `source`, `func`, `max_operations` | Run stateful Rhai scripts or Wasm analysis plugins |
| `zeus_collab` | No | `action` (`status`, `record`, `apply_ops`, `export_jsonl`, `import_jsonl`, `git_merge3`, `conflicts`, `sync_push`, `sync_pull`, `sync_bidirectional`, ...), ... | CRDT collaboration, `.zeuslog` Git merges, `zeus-sync` live sync |
| `zeus_plugin` | No | `action` (`run_wasm`, `run_ipc`, `list_panels`, `registry_list`, `registry_install`, `registry_enable`, `registry_disable`, `registry_verify`, `registry_sign`, `registry_run`), `capabilities`, ... | Capability-gated Wasm (`wasmi`), IPC JSON-RPC (`sdk/` plugin SDKs) & P-256-signed registry plugins |
| `zeus_verify` | No | `action` (`hypothesize`, `auto_analyze`, `generate_keypair`, `verify_chain`, `list_evidence`, `export_report`), `kind`, ... | Closed-loop hypothesis proving, ECDSA P-256 attestation & SARIF/Markdown reports |
| `zeus_export_c` | Yes | `out_dir`, `verify_compile`, `binary_name`, `function_filter`, `differential_vectors`, `emulate_vectors` | Export a buildable C11 project. Bare-metal imports support register and memory vectors with host verification. |
| `zeus_ecu` | No | `action` (`triage`, `sda_resolve`, `maps`, `autosar`, `parse_bus`, `mdf4_channels`, `frame_re`, `correlate`, `svd_mmio`, `verify_handler`, `export_harness`, `assemble_flash`, `ovc_overlay`, `soc_ipc_graph`, `ipcf_snapshot`, `android_ota`, `android_super`, `android_avb`, `ivi_services`) | Offline ECU and Android Automotive analysis, flash assembly, peripheral analysis, calibration overlays and cross-core IPC |

### ECU SoC projects

1. Create a JSON manifest with cores, partition paths and optional shared-region views. Paths are relative to the manifest directory.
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
| `parse_bus` | Supply `capture_path` to page `frames`, `uds`, `lin`, `lin_uds`, `j1939`, `canopen`, `gptp`, `avtp`, `mdf4_groups` or `mdf4_samples`. Use `ldf_path` for LIN names and signal encodings, `dbc_path` for J1939 PGN definitions, and `eds_path` for CANopen EDS or DCF object names. |
| `mdf4_channels` | Supply `capture_path`. Filter by a zero-based `group` and an exact `channel` name or a decimal channel index supplied as a string. The page reports byte and bit offsets, signal type, unit, invalidation and conversion metadata. |
| `frame_re` | Supply `capture_path` and optionally `baseline_capture_path`, `dbc_path`, `ldf_path` or `eds_path`. In addition to CAN frame statistics, the report groups J1939 PGNs by bus and source, LIN health by frame ID and diagnostic NAD, and CANopen PDO and SDO activity by node. An object with `documented: false` had no matching EDS or DCF entry. |
| `correlate` | Supply `capture_path` and optionally `a2l_path`. Use `view: "calibration_correlations"` for sample values, map cell indices and firmware cross-references. Use `view: "dtc_correlations"` for DTCs reported by UDS SID 0x19. |

For `mdf4_samples`, select one channel using `channel` and supply `group` when the selection is ambiguous. The page includes `index`, `timestamp_s`, `valid`, `raw` and converted `value`. Invalid samples keep their position and have null values. Use `mdf4_groups` to see the file version, unfinalized flags, channel-group IDs and record layouts. These actions run against a capture path directly and work in an MCP session with no opened firmware or project.

Recovered lengths and counts from unfinalized MDF4 files appear in the sample and frame page totals. A large MDF4 summary includes a `frames_page` envelope for its bounded frame preview. Use the explicit `frames` view to page through the full count.

The `gptp` and `avtp` pages retain capture timestamps as integer seconds and nanoseconds. gPTP exposes two-step Sync/Follow_Up pairing, sequence gaps, jitter and capture-based peer delay estimates. AVTP reports sequence gaps and reordering per stream and checks its declared payload length. LIN parity and checksum fields are null when the capture supplies no corresponding wire byte. TECMP LIN events retain the capture-module clock, interface and response flags. The LIN database reader accepts UTF-8 and Windows-1252 LDF files. CANopen uses acknowledged communication parameters to resolve configured PDO identifiers, while matching pending SDOs by protocol phase and address. J1939 includes `unavailable_signals` for all-ones numerical values outside the published signal range.

XCP and CCP accept `xcp` and `ccp` as aliases for `xcp_events` and `ccp_events`. Use `xcp_daq_samples` and `ccp_daq_samples` to page samples. CAN calibration sessions are recognized through a CONNECT exchange. Supply `xcp_can_ids` or `ccp_can_ids` as a master/slave pair and optionally set `can_channel`. Use `ccp_byte_order` to select the CCP parameter order, which defaults to big-endian.

Map and correlation reads use the active TC3xx OVC view when the project supplies one. Address extensions are retained. A nonzero extension is matched only to an explicitly described A2L object with the same extension. Captured downloads report the command result and affect only the decoder's reconstruction of the transfer pointer.

`discovery_source` identifies the evidence behind each map. A2L fixed axes have values and no memory address. For descending index layouts, previews and correlation indices use logical order, and `values_va` and cell addresses still refer to storage. The maps response reports shared definition addresses in `ambiguous_a2l_addresses` and lists any omitted raw export addresses in `unexported_a2l_map_addresses`. XCP block downloads preserve the individual request counters and byte ranges in `download_fragments`.

Set `apply_annotations: true` on `maps` with the current `artifact.mapping_revision` as `revision` to save generated comments at map addresses and cross-references. Reapplying updates the generated comments for the current memory view. The comments appear in the assembly view of `zeus_function` and in `zeus_decompile_ssa`, and can be saved through `zeus_save_findings`.

The CLI equivalents use hyphenated action and option names. Supported options include `--view`, `--offset`, `--limit`, `--interp-helpers VA,VA`, `--xcp-can MASTER,SLAVE`, `--ccp-can MASTER,SLAVE`, `--can-channel` and `--ccp-byte-order`.

For example, list group 0 channels, inspect a channel by name or decode captured LIN signals.

```sh
zeus-headless ecu mdf4-channels --capture measurements.mf4 --group 0 --limit 16
zeus-headless ecu parse-bus --capture measurements.mf4 --view mdf4_samples --group 0 --channel Pressure --limit 16
zeus-headless ecu parse-bus --capture traffic.blf --view lin --ldf network.ldf
```

### Bare-metal C11 export

The exporter supports TriCore, PowerPC32 and VLE, RH850, ARM, and Thumb targets. Pass virtual addresses in `function_filter` to select roots and their statically resolved callees. An empty filter is invalid. When vectors are supplied and the filter is omitted, the vector entry addresses are the roots.

Use `differential_vectors` to supply independent results. A vector carries `function_va`, optional `initial_registers` and `initial_memory`, and at least one of `expected_return`, `expected_registers`, or `expected_memory`. A memory region has an integer `address` and a `bytes` array. Use `emulate_vectors` to obtain expected results from bounded ZIR runs. Supply the same inputs and request final registers by name in `output_registers` or bytes through `output_memory` ranges with `address` and `length`. Export stops if an automatic vector fails to return or reaches an unlifted operation. Use `a2` as an explicit register check for a TriCore pointer result.

The CLI reads these arrays from JSON files. Repeat `--function` to select more roots.

```sh
zeus export-c --out /tmp/ecu-c11 --function 0x80001000 --vectors inputs.json --project bench.zeusdb
zeus export-c --out /tmp/ecu-c11 --expected-vectors expected.json --raw thumb:0x1000:little -- routine.bin
```

Vector requests compile under `cc -std=c11 -Wall -Wextra -Werror` and run the generated `harness.c`. Check `compile_ok`, `differential_ok`, `harness_vectors_passed`, and `harness_vectors_total` separately. The standalone harness exits with status 1 if a vector differs. The generated memory runtime incorporates the active data view, including TriCore mirrors and enabled OVC blocks, and resets its state between vectors. Large images, unmodeled operations, unresolved control transfers, and incomplete hardware state can limit verification.

### Peripheral evidence and offline verification

Use `zeus_ecu` with `action: "svd_mmio"`, optional `svd_path`, and optional `location` to resolve proven scalar accesses through a vendor SVD and the built-in core register descriptions. The paged references report each instruction address, access direction, byte width, qualified register name and available bitfield masks. Supply the same `svd_path` to `zeus_function` or `zeus_decompile_ssa` for function-scoped labels.

`zeus_decompile_ssa` accepts `svd_path`, `a2l_path`, and `autosar_types` as sources for pointer parameter types. The tool requires an inferred pointer and agreement across the recovered direct call contexts. `export_harness` accepts the same metadata inputs and prints supported target parameter types alongside the generated machine-state entry points.

`verify_handler` accepts `mmio_reads` as an address-to-FIFO map. `read_returns_last_write` maps register addresses to reset values and returns the last written value on later reads. `mmio_write_addresses` adds write-only addresses to the log. `expected_mmio_writes` checks the ordered `{address, width, value}` records, where `width` is in bytes. `export_harness` accepts `harness_vectors` with the same per-vector `mmio` rules and expected writes, and generates a strict C11 check. The CLI equivalents use `--svd`, `--vectors`, `--mmio-reads`, `--read-returns-last-write`, `--mmio-write-addresses`, `--expected-mmio-writes`, and `--expected-vectors`.

### ECU & Bus workstation

Open **Layout: Automotive ECU** or **Open ECU & Bus** from the command palette. The workstation combines calibration plots and slices, AUTOSAR and IPC navigation, recorded protocol and MDF4 views, and C11 export. The **Peripherals** tab accepts an SVD file and links each access to disassembly. The headless desktop driver uses the same analysis and navigation methods. Supply `svd_path` to `ecu_analyze`, then set `tab` to `peripherals` with `ecu_select_tab`.

### Android Automotive firmware and IPC evidence

The `soc_ipc_graph` action accepts `sources` for input hashes, `extents` for byte provenance and `observations` for paired accesses from an imported capture. Pass both `core` and `partition` for flash source extents. Static `accesses` can include a `last_possible_address` where an index is bounded. Exact static edges and paired capture observations have separate views.

| `zeus_ecu` action | Inputs and output |
|---|---|
| `android_ota` | `image_path` points to an Android `payload.bin`. Use `view: "extents"` and `partition` for provenance, or add a new `output_path` to reconstruct it. Supply `base_path` for a delta with a declared base. |
| `android_super` | `image_path` points to a raw or sparse `super` image. Select `slot` for multiple metadata slots. Use `view: "extents"` and `partition` for the selected map, or pass `output_path` to extract it. |
| `android_avb` | `image_path` points to `vbmeta` or a partition with an AVB footer. `trusted_key_sha256` verifies the metadata signature against a pinned key. Use `partition` and optional `base_path` to verify the partition hash. |
| `ivi_services` | `manifest_path` describes the selected VINTF, init, APK or DEX, and Perfetto evidence for each domain. Use `view: "services"`, `"clients"` or `"observations"`. |
| `ipcf_snapshot` | `manifest_path` describes two NXP IPCF ring snapshots and their element geometry. Pending elements include direction, snapshot digest and the element's file offset. |

List views accept `limit` from 1 to 64 and continue at `next_offset`.

---

## 4. Recommended Agent Playbooks

1. **Rapid Stripped Binary Triage**:
   `zeus_overview` → `zeus_yara` → `zeus_signatures` (`flirt: true` or `action: "warp_match"`) → `zeus_list` (`kind: "strings"`) → `zeus_decompile_ssa_batch` → `zeus_verify` (`action: "hypothesize"`).
2. **Apple Swift / ObjC Analysis**:
   `zeus_metadata` (inspect `objc_blocks`, `swift_nominal_types`, `swift_protocols`, `swift_conformances`, `swift_async_functions`) → `zeus_decompile_ssa` (default `fold_arc: true`, toggle `fold_arc: false` if auditing retain/release bugs).
3. **macOS `dyld_shared_cache` Cross-Framework Investigation (`< 512 MiB` RSS)**:
   Open DSC → `zeus_dsc` (`action: "index_build"`, `images: [...]`, `output: "idx.zeusdb"`) → query via `query_symbol`, `query_selector`, `query_protocol` → selectively `mount` only the exact framework containing an interesting VA, then inspect with `zeus_decompile_ssa` and cross-image `zeus_call_path`.
4. **Obfuscated / Packed Sample Recovery**:
   `zeus_deobf` (`action: "unpack"`, optionally `shadow_clean_read: true`, `relocate_iat: true`, `rebuild_pdata: true`) → `zeus_deobf` (`action: "devirt"` with `max_layers`, or `action: "deobfuscate"` with `lift_exceptions: true`, `commit: true`, or `zeus_decompile_ssa` with `deobfuscate: true`, optionally `smt_solver: "/path/to/z3"`) → confirm behavior via `zeus_emulate` + `zeus_verify` (`vm_semantic_equivalence` / `decrypt_buffer`).

---

[← Architecture](Architecture.md) · [Next: Apple Swift, ObjC & DSC →](Apple-Swift-ObjC-and-DSC.md)
