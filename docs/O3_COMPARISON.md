# Phase O3 calibration verification

The December 2, 2026 run used a 16 GiB Apple Silicon MacBook Air, Ghidra 12.2 and OpenJDK 25.0.5.1. Phase O3 starts from the frozen O2 commit `4e73039`. The SHA-256 of the measured release `zeus-headless` was `b7c2aee246bb87c82c56f64ea03d038230d07cefa52cd632245fa60e05550481`.

## Independent checks

Ghidra's GenericAssembler produced 56 TriCore and 23 Thumb instructions. The driver checked the assembly fixture hashes before importing the bytes and compared the exposed call-site disassembly with Ghidra's bytes. Python independently built the calibration records, descriptor rows and capture containers. All generated files and Ghidra projects were temporary. [O3 driver](../benchmarks/o3/verify_o3_calibration.py) · [Firmware fixtures](../benchmarks/o3/firmware_fixtures.py) · [Capture fixtures](../benchmarks/o3/capture_fixtures.py) · [Ghidra assembler](https://ghidra.re/ghidra_docs/api/ghidra/app/plugin/assembler/GenericAssembler.html)

| Firmware | Recovered records |
|---|---|
| TriCore | A separate-axis 5×4 `f32` map, a four-pointer 4×3×3 `i16` cuboid and an inline 4×3×3 `i32` cuboid |
| Thumb | A separate-axis 5×4 `i16` map and a six-point inline `i16` curve |
| AUTOSAR | Three NvM descriptors, three Dem DTCs and three Dcm SIDs on the TriCore fixture |

The TriCore callers pass addresses through an SDA base in the uncached flash window. The joined map resolves to cached addresses and uses one count-prefixed axis. Synthetic random bytes, an invalid float map and descriptor rows with unmapped pointers produced zero extra map, NvM or Dem records in the asserted report sets. The UDS capture matched the exact Dem event, status byte and Dcm SID 0x19 handler. Little- and big-endian descriptor parsing also passed in the workspace tests. [AUTOSAR NvM specification](https://www.autosar.org/fileadmin/standards/R24-11/CP/AUTOSAR_CP_SWS_NVRAMManager.pdf) · [AUTOSAR Dem specification](https://www.autosar.org/fileadmin/standards/R4.3.1/CP/AUTOSAR_SWS_DiagnosticEventManager.pdf)

The driver compared captured values to separately calculated ASAP2 expectations for identity, linear scaling, three rational cases, verbal mapping and numeric tables with and without interpolation. It exported and reparsed typed record layouts and all five separate axis records on the TriCore fixture, then reopened the maps and compared their dimensions, element types, byte addresses and raw previews. The OVC switch changed the first displayed torque value from 30 to 38 Nm and restored 30 Nm when disabled. MCP tests covered stale and missing revision rejection, pagination, idempotent comment application and inline units in assembly and SSA. [ASAM MCD-2 MC](https://www.asam.net/standards/detail/mcd-2-mc/wiki/)

Each ASC and BLF run decoded 16 XCP commands, 10 CCP commands and three DAQ samples. The UDP PCAPNG fixture decoded 10 Motorola-order XCP commands. The TCP PCAP fixture reconstructed five commands across split, reordered and repeated segments and checked a two-byte address granularity. The signed and floating samples matched the A2L values. An acknowledged XCP download resolved to cell `(3, 1, 0)` and 161 Nm. The harness checked a rejected download, truncated CTO and DAQ frames, and a CCP response with a mismatched counter. [ASAM XCP](https://www.asam.net/standards/detail/mcd-1-xcp/wiki/) · [ASAM CCP](https://www.asam.net/standards/detail/mcd-1-ccp/)

## Observed timings

Wall time and peak RSS came from macOS `/usr/bin/time -l` for the measured HoZ processes. Ghidra, Python fixture generation and vendor references ran separately.

| Suite | Timed HoZ processes | Wall (s) | Maximum peak RSS (MiB) |
|---|---:|---:|---:|
| O3 calibration, BSW and bus correlation | 17 | 0.00–1.26 | 20.78 |
| N11 ECU ISAs and flash | 4 | 0.017–0.022 | 16.41 |
| N11 bus forensics and frame recovery | 4 | 0.022–0.033 | 9.61 |
| N11 bus-to-firmware correlation | 1 | 0.334 | 42.80 |
| O1 ECU SoC workspace | 8 | 0.01–0.22 | 18.84 |
| O1.5 Ghidra parity and VBF | 43 | 0.00–0.14 | 16.97 |
| O1.6 with large flash and OTA cases | 47 | 0.00–7.75 | 166.67 |
| O1.6 AOSP AVB and NXP IPCF reference cases | 30 | 0.00 | 9.23 |
| O2 automotive ISAs | 40 | 0.00–0.02 | 18.72 |

All listed suites passed. N11 confirmed 40 MCP tools. O2 checked 40 fixtures, 334 instructions and 49 execution vectors. The O1.6 AOSP cases used the `android-15.0.0_r7` script. The NXP cases used commit `92c3b834f3e175cf59782099d2b2df2b63177996`. A separately identified O1.5 binary for the optional O1.6 historical control was unavailable. [AOSP avbtool](https://android.googlesource.com/platform/external/avb/+/refs/tags/android-15.0.0_r7/avbtool.py) · [NXP IPCF reference](https://github.com/nxp-auto-linux/ipc-shm/tree/92c3b834f3e175cf59782099d2b2df2b63177996)

| Workspace gate | Observed result |
|---|---|
| Rust formatting and Git whitespace checks | Passed |
| Clippy for all workspace targets with `-D warnings` | Passed with zero warnings |
| Workspace tests | 375 passed, zero failed and zero ignored |
| Release `zeus-headless`, `zeus-stub` and `zeus-sync` without default features | Passed with zero warnings |

Cargo used `YRX_REGENERATE_MODULES_RS=false` and two jobs. The debug test link emitted the existing macOS compact-unwind warning for `__eh_frame`.

## Evidence limits

- Calibration and BSW accuracy was measured on synthetic fixtures. The O3 assembly oracle covers TriCore and Thumb. PowerPC/VLE and RH850 call-argument paths lack dedicated O3 fixtures. Descriptor detection covers the implemented layouts and structural checks. Vendor-specific layouts and production coverage remain unmeasured.
- Blind calibration and BSW scans cover up to 4 MiB per eligible section. Signedness and dimensions inferred from raw bytes depend on the call evidence, storage layout and shape checks. Synthesized A2L describes the recovered raw data. Physical previews use the supplied A2L methods and limits.
- Ethernet capture reconstruction exercised IPv4 and observed XCP setup. The decoder supports standard transfers and XCP block upload. Block-download continuations, vendor address mappings and ODT entries absent from the capture remain outside the measured scope.

## Reproduction

```sh
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2
python3 -B benchmarks/o3/verify_o3_calibration.py \
  --ghidra-headless "$GHIDRA_HOME/support/analyzeHeadless" --java-home "$JAVA_HOME"
```
