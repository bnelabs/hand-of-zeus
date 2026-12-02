# O3 calibration arithmetic on released Cortex-M7 firmware

## Case and scoring

The main target is the official ArduPilot Rover 4.6.3 CubeOrange ELF. Its symbol table contains 10,518 distinct code entry addresses. The selected workload covers an inertial-sensor temperature compensation polynomial, two stateful filters, and a shared correction body reached through compiler-generated tail branches. The vendor build identifies source revision `3fc7011a7d3dc047cbb17d8bd98ee94577d144c6`. [Official firmware and build revision](https://firmware.ardupilot.org/Rover/stable-4.6.3/CubeOrange/)

| Artifact | SHA-256 |
|---|---|
| Published ELF | `727ee51a36d5dca2f4c5f190f23731841a16e04fd558dfce31acdab6e73f08c8` |
| Shared stripped ELF | `89ee7421aba78f83ad8a9b256994b2260f2568e3839b774d444445f93a3e238d` |
| HoZ baseline at `bf2e4ff` | `1c2034ba1efff2acab80d2855acecbb0129c7e2911983603c51683830a372de1` |
| HoZ sprint release build | `29e1c8c61b3b3fe897c5b9c7b9419bd09340bcfd080c27ae741a269dd6d9a674` |

HoZ and stock Ghidra 12.2 opened the same symbol- and debug-stripped image. The scorer uses the published ELF and LLVM 23.1.4 for instruction addresses, widths and mnemonics. Ghidra's post-analysis script reads existing functions and disassembly before running independent p-code emulation. Function selectors and expected output values remain in the benchmark. The shared correction body is scored for entry recognition and decoding. The execution score covers the three leaf routines, each with 16 deterministic inputs under seed `0x4f33`.

Each numerical check requires every observed floating-point register and state byte to match. The source and linked field accesses define the formulas and storage locations. The host C math library supplies independently rounded binary32 fused operations. The vectors include filter initialization, reset, bypass and an unordered comparison. The 10-point suite score averages exact entry recall, exact VFP instruction recall, and the bit-exact execution pass rate. Ghidra's global listing includes decoded instructions inside the selected extent even when no function starts there. The HoZ benchmark reads instructions from its recovered function bodies. Pseudocode quality is evaluated separately. [Temperature compensation source](https://github.com/ArduPilot/ardupilot/blob/3fc7011a7d3dc047cbb17d8bd98ee94577d144c6/libraries/AP_InertialSensor/AP_InertialSensor_tempcal.cpp#L204-L231) · [Notch filter source](https://github.com/ArduPilot/ardupilot/blob/3fc7011a7d3dc047cbb17d8bd98ee94577d144c6/libraries/Filter/NotchFilter.cpp#L108) · [Low-pass filter source](https://github.com/ArduPilot/ardupilot/blob/3fc7011a7d3dc047cbb17d8bd98ee94577d144c6/libraries/Filter/LowPassFilter2p.cpp#L19)

## Results

| Measure | HoZ baseline | HoZ sprint | Ghidra 12.2 |
|---|---:|---:|---:|
| Exact entries and resulting decompilations | 3/4 | **4/4** | 3/4 |
| Correct VFP opcodes at exact addresses | 61/107 | **107/107** | **107/107** |
| Temperature polynomial vectors | 0/16 | **16/16** | 6/16 |
| Notch filter vectors | 0/16 | **16/16** | 11/16 |
| Low-pass filter vectors | 0/16 | **16/16** | 8/16 |
| **Bit-exact execution** | **0/48** | **48/48** | **25/48** |
| **Scoped suite score** | **4.40/10** | **10.00/10** | **7.57/10** |

The HoZ sprint release build also passed 96/96 vectors under seed `0x93a7` with 32 inputs per routine. This second seed was a HoZ-only check.

Ghidra's stock Arm p-code expands fused multiply-add and subtract into a multiply followed by another rounded operation. On the first temperature-polynomial vector, the independent expected XYZ outputs are `b5800d44`, `b487e213`, and `352f9128`. Ghidra returns `b5800d43`, `b487e212`, and `352f9127`, one representable binary32 value away on each axis. [Ghidra 12.2 Arm instruction semantics](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/ARM/data/languages/ARMneon.sinc)

### Independent firmware check

The ODrive v3.6-56V `fw-v0.5.6` image supplies a separate Cortex-M4 workload. In `ThermistorCurrentLimiter::update`, HoZ went from 9/21 to 21/21 exact VFP opcodes and from 18 explicit unlifted pseudocode lines to zero. Stock Ghidra matched 20/21 opcode mnemonics and disagreed with LLVM on one `VCMP` mnemonic. The ODrive check covers static analysis. [ODrive firmware release](https://github.com/odriverobotics/ODrive/releases/tag/fw-v0.5.6)

### Remaining gaps

Ghidra inferred float return types for both Rover filters and a void prototype for the ODrive updater. HoZ kept the float values visible and left the Rover return types unresolved. Its ODrive output still suggested an integer return and failed to bind the ADC call's float return to its downstream expression. HoZ also recovered all three polynomial outputs in the Rover routine, while Ghidra's pseudocode showed one. Recovering aggregate return types and binding VFP registers to arguments and returns across calls remain open. The emulator models the checked comparisons and default rounding behavior. Other FPSCR rounding modes and exception state remain outside this verification. Whole-image discovery remains at about 53.5% against the published function symbols. The suite score describes the selected calibration routines.

## Engine changes

- Decode the scalar Thumb VFP arithmetic, moves, compare and status transfer, and register-list transfers used by the binaries. Lift the decoded operations into ordinary ZIR, preserve the aliases between double and single registers, and represent fused arithmetic with one rounding.
- Track the FPSCR-to-APSR status transfer across control-flow edges. Use the architectural PC for short Thumb conditional branches. Rover's low-pass bypass exposed a two-byte target error in the baseline.
- Recover a shared framed function when two known Thumb wrappers reach the same backward tail target. HoZ added four whole-image entries on the Rover ELF, all confirmed by the published symbol table. Whole-image recall increased from 5,628 to 5,632 of 10,518.
- Print single-lane fused operations as `fmaf` or `fma` and retain separately defined float-register exit values where source return types are ambiguous.

The release build passed all 386 workspace tests, strict Clippy and the O3 and N11 benchmark suites. O3 qualification seed `0x542a` matched 16/16 conversions, 16/16 module provenance cases, 9/9 block cases and 3/3 deep-flash checks. Reopening the Rover index preserved the four shared tail entries and all 32 VFP instructions in the selected correction body.

## Reproduction

```sh
python3 -B benchmarks/o3/compare_firmware_float.py "$ROVER_ELF" \
  --functions '^NotchFilter<float>::apply\(|^LowPassFilter2p<float>::apply\(|^AP_InertialSensor_TCal::(polynomial_eval|correct_sensor)\(' \
  --cpu cortex-m7 --llvm-bin "$LLVM_BIN" --rover-vectors --seed 0x4f33 --samples 16 \
  --hoz "$BASELINE_HOZ" --hoz target/release/zeus-headless \
  --ghidra-headless "$GHIDRA_HEADLESS" --java-home "$JAVA_HOME"
```

For ODrive, supply its ELF as the input, select `^ThermistorCurrentLimiter::update\(` with `--functions`, use `--cpu cortex-m4`, and omit `--rover-vectors`.
