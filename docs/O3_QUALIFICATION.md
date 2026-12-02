# O3 qualification and firmware comparison

The December 2, 2026 qualification started at the merged O3 checkpoint `6fdafd1`. The measured baseline and final `zeus-headless` SHA-256 hashes were `b7c2aee246bb87c82c56f64ea03d038230d07cefa52cd632245fa60e05550481` and `67a7dc99fcb2406b361de496ee003afffd072ffaa578c8b5e2744aa8aef131c6`. Both builds ran on the same 16 GiB Apple Silicon MacBook Air.

## Calibration and capture qualification

| Check on identical inputs | Merged O3 | Qualification build |
|---|---:|---:|
| Generated A2L conversions with reused names and mixed byte order | 0/16 | 16/16 |
| Correct A2L module provenance | 0/16 | 16/16 |
| Complete, dropped-fragment, and early-acknowledgement XCP block cases | 3/9 | 9/9 |
| Compiler-built map, NvM and Dem records beyond the older scan limit | 0/3 | 3/3 |
| ASAM scalar values compared with CDFX | 33/35 | 35/35 |
| ASAM curve dimensions, value previews and available axis previews | 0/15 | 13/15 |

The ASAM archive combines the upstream A2L, Intel HEX and CDFX. The scalar check replays bytes from the HEX through generated offline XCP captures and compares returned engineering values against the CDFX. The curve check imports the sparse HEX through ECU flash assembly and compares dimensions and up to eight physical axis and value samples. The merged O3 binary returned nine disagreeing curve previews and left six unresolved. The qualification build returned zero disagreements and left `CURVE_AXIS` and `RES_AXIS` unresolved. The archive SHA-256 is `f796077a7e7e323cd25692c41f58363d63a4071e0efa6b0145866d1eef0ce74b`. [ASAM example archive](https://www.asam.net/standards/detail/mcd-2-mc/wiki/) · [CDFX value representation](https://www.asam.net/standards/detail/cdf/wiki/)

The generated inputs cover randomized values, addresses and compiler-emitted data. Seeds `0x0c9408fd613269a0`, `0x3d089d4ddee8fb19`, `0xc14b81c40f1dd27f`, `0xfbc1e1aaa20bd1ed`, `0x87e80d549d9d84fa` and `0x486083fa64c5da74` passed during qualification. Each run constructs its input and independent expectations before invoking either executable. [Qualification driver](../benchmarks/o3/qualify_o3.py)

## Real firmware against stock Ghidra 12.2

LLVM stripped each ELF once. HoZ and Ghidra then read the same stripped bytes. The original ELF supplied function and data addresses only for scoring. LLVM disassembly independently supplied the direct `BL` and `BLX` pairs. Ghidra ran its stock analyzers with a read-only script to export the resulting references. [Comparison driver](../benchmarks/o3/compare_calibration_firmware.py) · [Read-only Ghidra script](../benchmarks/o3/ReadCalibrationEvidence.java)

| Firmware and metric | HoZ | Ghidra |
|---|---:|---:|
| rusEFI Proteus F7 interpolation entry points | 17/26 | 19/26 |
| rusEFI Proteus F7 direct calls into the selected functions | 46/46 | 46/46 |
| rusEFI Proteus F7 default tables with an instruction reference | 6/6 | 6/6 |
| Held-out rusEFI Proteus H7 LTS interpolation entry points | 12/22 | 15/22 |
| Held-out rusEFI Proteus H7 LTS direct calls into the selected functions | 34/34 | 33/34 |
| Held-out rusEFI Proteus H7 LTS calibration objects with an instruction reference | 6/6 | 6/6 |
| moteus v1.2.0 selected calibration and motor-control entry points | 6/6 | 6/6 |
| moteus direct calls into the selected functions | 7/7 | 7/7 |
| moteus embedded configuration records with an instruction reference | 10/10 | 10/10 |

The Proteus F7 artifact is CI build `15562014811` at source commit `e37551871696856172fca0b3e25ca40e1c3342fb`. Its stripped SHA-256 is `d261770dda444ddd44710bddfb08236dc9491ae4814d9b6f9896ebb225b270d6`. The Proteus H7 LTS artifact is CI build `12078932543` at source commit `fe5176dffc71590046a518af458e4cb832ecb959`. Its stripped SHA-256 is `dcdf44cd9304068867b9e1443ac91696f73158b5f74072293f9940b35a066093`. The moteus release is `firmware/v1.2.0`, with stripped SHA-256 `118f672a62afcae8e7d299c720ef61a83ee9d9e8185efe8adeccb099be2619d2`. [Proteus F7 build](https://github.com/rusefi/rusefi/actions/runs/46783389263) · [Proteus H7 LTS build](https://github.com/rusefi/rusefi/actions/runs/38973733466) · [moteus release](https://github.com/mjbots/moteus/releases/tag/firmware/v1.2.0)

The original literal handling reached zero of the six Proteus tables. Following backed ARM and Thumb literal pointers recovered all six. The moteus linker placed its descriptors inside executable storage. HoZ recovered their references by recognizing aligned backed data pointers alongside distinct Thumb-tagged callbacks. These rules operate on the mapped image and instruction bytes. The target names and addresses appear only in the benchmark oracle.

Pooling the three targets yields 35/54 function entries, 87/87 direct calls and 22/22 data references for HoZ. Ghidra reached 40/54, 86/87 and 22/22. Equal weight across those three recall measurements gives HoZ **8.83/10** and Ghidra **9.10/10** for this comparison.

HoZ proposed three automatic map candidates on the stripped Proteus F7 firmware. Their value addresses coincided with zero of the six independently identified default tables. Of the nine F7 entry-point misses, eight were `Map3D::getValue` methods. Production AUTOSAR layouts, live vendor XCP interoperability, and recovery of dimensions and axis relationships from stripped firmware remain open qualification gaps.

## Verification gates

Rust formatting, workspace Clippy with warnings denied, the three release builds, and all 378 workspace tests passed. The original O3 suite passed its 17 timed processes with a peak RSS of 20.75 MiB. N11 bus-to-firmware correlation passed and confirmed 40 MCP tools.

## Reproduction

Run the standard O3 release build, then provide the merged O3 reference binary and the upstream ASAM example archive for the calibration comparison. For the firmware comparison, pass the public unstripped ELF as the oracle input. The comparison driver creates and analyzes a separate stripped copy.

```sh
python3 -B benchmarks/o3/qualify_o3.py --baseline "$O3_BINARY" \
    --asam-archive "$ASAM_ARCHIVE" --seed 0x486083fa64c5da74
python3 -B benchmarks/o3/compare_calibration_firmware.py "$PROTEUS_ELF" \
    --hoz target/release/zeus-headless --llvm-bin "$LLVM_BIN" \
    --ghidra-headless "$GHIDRA_HOME/support/analyzeHeadless" --java-home "$JAVA_HOME"
```
