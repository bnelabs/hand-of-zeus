# Phase O1.6 verification

**O1 remains open. O2 is pending.** O1.6 extends offline analysis of controller and Android Automotive artifacts. Its acceptance target remains a blind comparison on production images and trace-confirmed endpoints.

## Controller images and IPC

Flash assembly retains a SHA-256, format and byte length for each input. The `sources` and `extents` views show how file-backed bytes contribute to the packed image. Decoded container extents have a packed offset and refer to their hashed container. Large packed images spill into a private file-backed byte source.

IPC uses the lifted ZIR blocks and Memory SSA load, store and call effects. It tracks scalar values, immutable file-backed pointer reads, stack spills and bounded offsets. Known register arguments can reach directly resolved callees, including an AArch64 callee with a pointer above 4 GiB. Context traversal is bounded and reported. At a control-flow join a fact survives only if it agrees across the incoming paths. The `accesses` view exposes ranges that fit wholly within a declared region. Directed static edges require exact addresses on both ends. An older database recomputes its cached graph on reopen.

An assembly manifest can include an optional `ipc_trace` path that resolves relative to the manifest. The JSON trace includes a common `clock`, an `images` object mapping core names to the SHA-256 of their packed images, a `complete_regions` list and an `events` array. Every event includes `timestamp`, `core`, `instruction`, `address`, `kind` (`read` or `write`) and a `bytes` array with 1–8 values. A complete region means the capture producer recorded all writes to that region. A paired observation requires matching bytes and instruction locations on distinct cores, a strictly earlier writer, and the same last writer for every byte read. The persisted observation includes both event indexes, timestamps and the capture hash.

`ipcf_snapshot` reads complementary, initialized NXP IPCF dual-ring snapshots. A manifest supplies `local` and `remote`, each with `name`, `path` and optional byte `offset`, plus `usable_slots`, `element_size` in bytes and `endian` (`Little` or `Big`). It lists pending elements in FIFO order within each direction, with the source file hash and byte offset. The two snapshots need to come from a coherent capture. [NXP reference queue ABI](https://github.com/nxp-auto-linux/ipc-shm/blob/92c3b834f3e175cf59782099d2b2df2b63177996/ipc-queue.h)

```sh
zeus-headless ecu soc-ipc-graph --project case.zeusdb --view sources
zeus-headless ecu soc-ipc-graph --project case.zeusdb --view extents --core gateway --partition pflash0
zeus-headless ecu soc-ipc-graph --project case.zeusdb --view observations
zeus-headless ecu ipcf-snapshot --manifest queues.json --limit 16
```

## Android firmware images and infotainment

- `android_ota` inspects CrAU major-version-2 `payload.bin` manifests. It reconstructs a selected partition using raw, bzip2 and supported XZ replacements, `ZERO`, `SOURCE_COPY`, and classic BSDIFF40 `SOURCE_BSDIFF`. Reconstruction validates destination coverage, any supplied operation digest, the exact base for a delta, and the output SHA-256 before committing a new file. The `extents` view exposes payload, base and output byte ranges. [AOSP payload format](https://android.googlesource.com/platform/system/update_engine/+/refs/heads/main/update_metadata.proto)
- `android_super` inspects raw or Android sparse `super` images with one backing device. For images with multiple metadata slots, select the slot explicitly. HoZ verifies liblp geometry, header and table digests and the sparse CRC-32 when present. It can fall back to the backup metadata for the selected slot. A declared zero extent reconstructs as zero. An uncaptured sparse extent blocks extraction. [AOSP logical partition format](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fs_mgr/liblp/include/liblp/metadata_format.h)
- `android_avb` inspects a standalone `vbmeta` or a partition with an AVB footer. It bounds-checks descriptors for hashes, hash trees and chained partitions and reports rollback fields and key fingerprints. The supported SHA-256 and SHA-512 RSA variants can verify the metadata signature against an independently supplied SHA-256 of the serialized AVB public key. Selecting a partition can also check its salted hash descriptor against the image bytes. [Android Verified Boot](https://android.googlesource.com/platform/external/avb/+/refs/heads/main/README.md) · [RSA signature encoding](https://www.rfc-editor.org/rfc/rfc8017#section-9.2)
- `ivi_services` combines explicitly selected VINTF manifests with Android init service declarations for each guest or filesystem view. It identifies captured provider files by SHA-256 and ELF machine, finds APK or DEX interface call sites, and can join Perfetto Binder CSV events to a unique AIDL provider. The observations preserve unmatched rows and capture hashes. [VINTF manifests](https://source.android.com/docs/core/architecture/vintf/objects) · [Perfetto Binder table](https://perfetto.dev/docs/analysis/stdlib-docs)

```sh
zeus-headless ecu android-ota --image payload.bin --partition vendor --base old-vendor.img --output new-vendor.img
zeus-headless ecu android-ota --image payload.bin --view extents --partition vendor
zeus-headless ecu android-super --image super.img --slot 1 --view extents --partition vendor_b
zeus-headless ecu android-avb --image vbmeta.img --trusted-key-sha256 "$AVB_KEY_SHA256" --partition vendor --base vendor.img
zeus-headless ecu ivi-services --manifest cockpit.json --view clients
```

An infotainment manifest uses a `domains` array. Each domain supplies a `name`, `vintf` and `init` arrays of selected configuration paths, with optional `files_root`, `clients` and `perfetto_binder_csv`. Paths are relative to the manifest. Each Binder CSV is an export of one capture with `binder_txn_id`, `interface`, `method_name`, `client_process`, `server_process`, `client_ts` and `server_ts` columns. An exact interface and unique matching executable identify an instance for that observation. A static DEX reference identifies an interface call and its candidate instances.

## Reproduction

The O1.6 CLI and MCP paths run in Rust. Python generates fixtures and invokes the engines during testing. The benchmark uses temporary directories for all generated files, Ghidra projects and keys. Set `--legacy-zeus` to an O1.5 executable for the cached-database comparison. Use `--avbtool` with the AOSP reference script for signed-image verification and `--nxp-source-dir` with the upstream source for the C queue fixture. `--large` adds a 36 MiB packed-flash and reopen case and a 2 GiB OTA reconstruction. The observed run used the Android `android-15.0.0_r7` tag and the NXP revision linked here. [AOSP avbtool](https://android.googlesource.com/platform/external/avb/+/refs/tags/android-15.0.0_r7/avbtool.py) · [NXP reference source](https://github.com/nxp-auto-linux/ipc-shm/tree/92c3b834f3e175cf59782099d2b2df2b63177996)

```sh
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2
python3 -B benchmarks/o1_6/verify_o1_6.py \
  --ghidra-headless "$GHIDRA_HOME/support/analyzeHeadless" --java-home "$JAVA_HOME" \
  --legacy-zeus "$HOZ_O15" --avbtool "$AVBTOOL" --nxp-source-dir "$NXP_IPCF_SOURCE" --large
```

## Same-input results

The December 1, 2026 run used a 16 GiB Apple Silicon MacBook Air, Ghidra 12.2, and Java 25. Ghidra independently assembled both core images at each mailbox placement. HoZ checked the same entry instructions, return value and written memory against the Ghidra runs, with zero unlifted steps in both replays.

| Case | Observed result |
|---|---|
| AArch64 to Cortex-M IPC | On the first fixture, O1.5 recovered zero links and O1.6 recovered both by reopening the same project. O1.6 found both expected links at the second placement as well. Per-case checks covered the exact sites, a bounded access with no exact edge, two matching captured transfers, an intervening byte overwrite, and rejection of a stale image hash. |
| Packed flash | Reopened the 36 MiB project after removing both input files. Both source hashes, file and packed offsets, and mapped boundary bytes matched. |
| Android OTA | Reconstructed all four full and delta fixtures byte-for-byte. They exercise raw, bzip2 and XZ replacements, `ZERO`, `SOURCE_COPY` and classic `BSDIFF40`. A wrong base or damaged blob left no new output. The 2 GiB partition also matched an independent output SHA-256. |
| Android `super` | Extracted the intended partition from raw primary and sparse backup metadata for slot B. Verified bytes, sparse CRC-32 and true zero ranges. Rejected a missing slot selection, changed CRC and uncaptured data extent. |
| AOSP AVB | Matched `avbtool` for SHA-256 and SHA-512 signatures at 2048, 4096 and 8192 RSA bits and for the corresponding salted partition hashes. A wrong trust pin, modified partition and altered signature each failed in all six cases. |
| NXP IPCF | Matched pending bytes, FIFO positions and directions for queues produced by the pinned NXP C reference with three and five usable slots. Rejected out-of-range indexes and corrupt initialization markers. |
| Android Automotive | At both fixture placements, found the DEX call site, VINTF declaration, native provider digest and corresponding Binder observation. Preserved the unmatched observation. |

The final suite timed 80 HoZ invocations, including legacy controls, with macOS `/usr/bin/time -l`. The largest process used **166.48 MiB**. Ghidra, `avbtool` and the NXP harness ran separately from the measured HoZ processes.

| Measured HoZ case | Wall (s) | Maximum peak RSS (MiB) |
|---|---:|---:|
| IPC assembly, graph queries, replay and capture rejection | 0.00–0.15 | 14.78 |
| Assemble 36 MiB packed flash | 0.31 | 166.48 |
| Reopen 36 MiB flash without inputs | 0.27 | 112.47 |
| Small OTA inspections, rebuilds and rejections | 0.00–0.01 | 10.48 |
| Reconstruct 2 GiB OTA partition | 5.54 | 9.47 |
| Android `super` | 0.00 | 9.02 |
| AVB metadata, signatures and partition hashes | 0.00 | 9.08 |
| NXP IPCF | 0.00–0.01 | 9.14 |
| Android Automotive service evidence | 0.00 | 10.14 |

### Workspace gates and regressions

| Gate or suite | Observed result |
|---|---|
| Workspace formatting | Passed with zero diffs |
| Workspace Clippy, all targets, `-D warnings` | Passed with zero warnings |
| Workspace tests | 363 passed, zero failed and zero ignored |
| Release `zeus-headless`, `zeus-stub` and `zeus-sync` without default features | Passed with zero warnings |
| [O1 ECU SoC workspace](../benchmarks/o1/verify_o1_ecu_soc.py) | Passed, seven input formats, OVC and bidirectional IPC. 0.06–1.07 s, 16.61 MiB max |
| [O1.5 Ghidra parity and VBF](../benchmarks/o1_5/verify_o1_5_ecu_soc.py) | Passed, 63 instructions and 14 execution vectors. 0.00–0.22 s, 14.77 MiB max |
| [N11 ECU instruction sets and flash](../benchmarks/n11/verify_n11_ecu_isas_and_flash.py) | Passed, four cases. 0.013–0.016 s, 14.92 MiB max |
| [N11 bus forensics and frame recovery](../benchmarks/n11/verify_n11_bus_forensics_and_frame_re.py) | Passed, four cases. 0.012–0.021 s, 9.27 MiB max |
| [N11 bus-to-firmware correlation](../benchmarks/n11/verify_n11_bus_to_firmware_correlation.py) | Passed, 40 MCP tools, two verified ZIR vectors and compiled C export. 0.229 s, 42.69 MiB |

Cargo used `YRX_REGENERATE_MODULES_RS=false` and two build jobs. The macOS debug test link emitted a compact-unwind size warning for `__eh_frame`.

## Qualification limits

The controller targets here are independently assembled fixtures. The Android images are generated test artifacts. Production AURIX TC3xx or TC4x dumps and captures, S32G IPCF samples, and an OEM cockpit OTA and trace remain required for the blind benchmark. The IPC pass recovers bounded static memory accesses and uses already synchronized memory events. IPCF topology discovery and managed descriptors, guest MMU and address-space discovery, and a complete Binder, SOME/IP and RTOS correlation test remain open.

Full image support across vendor OTA wrappers, other Android delta codecs, active Virtual A/B snapshots, EROFS, split super devices, AVB hash-tree and chain validation, and QNX images remains open. IPC transfer accuracy, RE quality, elapsed time and peak RSS against the strongest configured competitors on the blind corpus remain unmeasured. The 9.5 rating remains pending that comparison.
