# O3 Thumb firmware recovery

This sprint adds Arm EHABI function-entry recovery and Itanium C++ virtual-table recovery to linked Thumb ELF analysis. The new decodes handle Thumb VFP loads, stores and immediate moves for single- and double-precision registers. Linker section types, runtime type information, instruction operands and mapped addresses provide the evidence.

- EHABI index rows supply entry addresses. The linker can coalesce unwind coverage, so function extents still use HoZ’s normal analysis.
- Where RTTI survives in mapped read-only data, HoZ identifies the linked C++ ABI runtime, then follows type information to primary and secondary virtual tables. Slots retain their data-reference provenance.
- For primary tables built without RTTI, HoZ checks that code materializes the address point and stores it into mapped writable memory. It drops register facts at uncertain control-flow boundaries and tracks only AAPCS32 callee-saved registers across mapped direct calls.

[Arm EHABI](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst) · [Arm procedure-call standard](https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst) · [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html#vtable)

## Inputs and scoring

The new target is the official ODrive v3.6-56V motor controller firmware at `fw-v0.5.6`. It combines optimized C++, multiple inheritance, floating-point control routines and 100 virtual-table objects. The holdover is the rusEFI F7 LTS artifact from the previous sprint. Its firmware includes null-RTTI tables and a sparse unwind index. [ODrive release](https://github.com/odriverobotics/ODrive/releases/tag/fw-v0.5.6) · [rusEFI F7 artifact](https://api.github.com/repos/rusefi/rusefi/actions/artifacts/15562014811)

| ELF SHA-256 | ODrive v3.6-56V | rusEFI F7 LTS |
|---|---|---|
| Published ELF | `1a02ec5ef8472d17a52b207f64cda804392343a7b98b9f317eb713588444d5b9` | `c8bfea6e8ed0ddbe4430b527b663a51c138a5698734b2faf3b419e8e5aa05983` |
| Shared stripped input | `4515b8103dee9ba966402cb22fb10f48421f3d54549b6d56d5f0957c824ebf4c` | `d261770dda444ddd44710bddfb08236dc9491ae4814d9b6f9896ebb225b270d6` |

LLVM 23.1.4 stripped each ELF once. HoZ and Ghidra 12.2 analyzed the same bytes. The scorer uses function symbols, table symbol extents, linked words, and LLVM’s disassembly and unwind exports from the original release. Ghidra ran its stock Cortex analyzers. A read-only post-analysis script exports the existing functions and references. An exact virtual-slot match needs both the data word’s address and its normalized Thumb destination. The calibration-object metric requires a data reference to the object’s start. The ODrive object is a set of polynomial coefficients. The six rusEFI objects are ROM default calibration tables.

The score for each firmware is ten times the mean of six recall fractions. The fractions cover selected calibration entries, direct calibration calls, referenced calibration objects, virtual method entries, exact virtual-slot references, and unwind-backed entries. Whole-image function recovery, blind geometry, and the pseudocode spot check appear as separate measures. Symbol coverage counts exact entry addresses. Entries absent from the oracle can include code without a corresponding symbol.

## Results

| Firmware and metric | HoZ baseline | HoZ after sprint | Stock Ghidra 12.2 |
|---|---:|---:|---:|
| ODrive selected calibration entries | 9/10 | **10/10** | 9/10 |
| ODrive direct calls and calibration object references | 13/13, 1/1 | 13/13, 1/1 | 13/13, 1/1 |
| ODrive virtual method entries | 15/308 | **308/308** | 87/308 |
| ODrive exact slot references | 0/332 | **332/332** | 0/332 |
| ODrive unwind-backed entries | 209/386 | **386/386** | 240/386 |
| ODrive whole-image function entries | 770/1,621 | **1,132/1,621** | 902/1,621 |
| **ODrive discovery score** | **5.82/10** | **10.00/10** | **6.34/10** |
| rusEFI selected calibration entries | 17/26 | **23/26** | 19/26 |
| rusEFI direct calls and calibration object references | 46/46, 6/6 | 46/46, 6/6 | 46/46, 6/6 |
| rusEFI virtual method entries | 125/542 | **255/542** | 177/542 |
| rusEFI exact slot references | 0/1,052 | **235/1,052** | 0/1,052 |
| rusEFI unwind-backed entries | 17/20 | **20/20** | 16/20 |
| rusEFI whole-image function entries | 1,526/4,191 | **1,659/4,191** | 1,620/4,191 |
| **rusEFI discovery score** | **6.22/10** | **7.63/10** | **6.43/10** |
| **Mean of both discovery scores** | **6.02/10** | **8.82/10** | **6.38/10** |

All 362 new ODrive entries and all 133 new rusEFI entries match function symbols in their original ELFs. HoZ retained the previously recognized entries on both images. Both primary tool runs reported zero extra destinations at the scored virtual slot addresses. HoZ reports the slot word as a data reference. Resolution of runtime virtual-call receivers remains outside this measurement.

Reopening HoZ project indexes preserved all 332 ODrive slot references and all 235 recovered rusEFI slot references, with the same 185 and 130 function entries respectively attributed specifically to virtual slots.

## Pseudocode and calibration geometry

The ODrive pseudocode spot check used the same stripped ELF and the same address, `0x0801c7c8`. Five source-checked behaviors were required from `ThermistorCurrentLimiter::update`.

| Recovered behavior | HoZ SSA | Ghidra |
|---|---|---|
| Load the channel and call the ADC voltage routine | Yes | Yes |
| Evaluate the coefficient array as a floating-point polynomial | No | Yes |
| Apply the two cascaded low-pass filter updates | No | Yes |
| Reset both filter states on NaN | No | Yes |
| Store the final filter output as the temperature | No | Yes |
| **Pseudocode spot-check score** | **2/10** | **10/10** |

Ghidra emitted the floating-point math and control flow with anonymous names. HoZ emitted the ADC call and a loop skeleton, left key floating-point operations unlifted and inferred a value return for a void function. [ODrive thermistor source at the tested tag](https://github.com/odriverobotics/ODrive/blob/fw-v0.5.6/Firmware/MotorControl/thermistor.cpp#L20-L37)

Blind map analysis located **0/6** of the rusEFI default table starts as map values. The comparison measured Ghidra’s data references to those arrays. There is no corresponding Ghidra blind-geometry score in this run. Three selected rusEFI calibration entries remained missing in HoZ, including one interpolation implementation reached only by tail branches in the checked ELF. These gaps matter for an overall O3 rating even when the ODrive discovery score is perfect.

## Verification

The release headless binaries built successfully. All 382 workspace tests passed. Workspace Clippy with warnings denied, formatting, O1, O1.5, O1.6 synthetic, O2, O3 and N11 passed. The separately seeded O3 qualification passed 16/16 scoped conversions, 16/16 module provenance checks, 9/9 capture block cases and 3/3 deep-flash checks.

## Reproduce

```sh
python3 -B benchmarks/o3/compare_calibration_firmware.py "$ODRIVE_ELF" \
  --abi-evidence --hoz "$BASELINE_HOZ" --hoz target/release/zeus-headless \
  --llvm-bin "$LLVM_BIN" --ghidra-headless "$GHIDRA_HEADLESS" --java-home "$JAVA_HOME" \
  --functions '^(Controller::(start_anticogging_calibration|anticogging_calibration)|Motor::(run_calibration|measure_phase_resistance|measure_phase_inductance)|Encoder::run_(offset_calibration|hall_phase_calibration|hall_polarity_calibration)|ThermistorCurrentLimiter::(update|do_checks))\(' \
  --tables '^fet_thermistor_poly_coeffs$'

python3 -B benchmarks/o3/compare_calibration_firmware.py "$RUSEFI_F7_ELF" \
  --abi-evidence --hoz "$BASELINE_HOZ" --hoz target/release/zeus-headless \
  --llvm-bin "$LLVM_BIN" --ghidra-headless "$GHIDRA_HEADLESS" --java-home "$JAVA_HOME"
```

The baseline is HoZ commit `e72b20f`, with headless release SHA-256 `67a7dc99fcb2406b361de496ee003afffd072ffaa578c8b5e2744aa8aef131c6`. The final sprint release binary has SHA-256 `1c2034ba1efff2acab80d2855acecbb0129c7e2911983603c51683830a372de1`. The final HoZ rerun matched the coverage, exact addresses and regression counts of the head-to-head run.

For the pseudocode spot check, import the same stripped ODrive ELF into Ghidra with its stock Cortex analyzers and open `0x0801c7c8` in the Decompiler. HoZ exposes the matching view through its headless CLI.

```sh
target/release/zeus-headless tool zeus_decompile_ssa \
  --args '{"location":"0x0801c7c8"}' -- "$ODRIVE_STRIPPED_ELF"
```
