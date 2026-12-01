# Phase O2 automotive ISA verification

## Encoding audit

Ghidra assembled synthetic programs before the new instruction families were exercised. The same-input audit corrected TriCore register and operation fields for multiply, multiply-accumulate, bit extraction, selection, and data/address register moves. It also corrected short memory, bit-branch and loop constructors and CRC32. RH850 corrections covered signed branch displacements, the distinction between an unsigned byte load and `JARL`, prepare/dispose register masks and frame order, and byte-based load/store displacements. The legacy regression vectors for RH850 frames and TriCore loops, extraction and CRC now use independently assembled encodings.

| Example decoded from Ghidra bytes | Fixture bytes |
|---|---|
| TriCore `MADD d9,d6,d4,d5` | `03 54 0a 96` |
| TriCore `EXTR.U d5,d4,#4,#8` | `37 04 68 52` |
| TriCore `CRC32 d2,d5,d4` | `4b 54 30 20` |
| TriCore `LOOP a2,PC-2` | `fc 2f` |
| RH850 `LD.BU -5[r6],r8` | `a6 47 fb ff` |
| RH850 `PREPARE {r20,r29,lp},2` | `84 07 61 08` |
| RH850 `DISPOSE 2,{r20,r29,lp}` | `44 06 60 08` |

## Verified scope

- **TriCore** exercises a saturated Q15/Q31 controller step, canonical data-register pairs, BO and ABS pair memory, signed and unsigned multiply-accumulate, divisor setup and iterative division, and a single-precision sensor conversion. The signed division tests check both words, PSW, and written bytes for each sign combination and an exact quotient. The conversion cases include a tie, infinity, negative input to an unsigned conversion, and a rounding-mode change. [Infineon TC1.6.2 Volume 2](https://www.infineon.com/assets/row/public/documents/10/44/infineon-aurix-architecture-vol2-usermanual-en.pdf), [TC1.6.2 Volume 1, chapter 9](https://www.infineon.com/assets/row/public/documents/10/44/infineon-aurix-architecture-vol1-usermanual-en.pdf?fileId=5546d46276fb756a01771bc4c2e33bdd), [TC1.8 Volume 2, DV instructions pp. 169–178, LD.D pp. 254–255, and MUL.Q pp. 414–417](https://www.infineon.com/assets/row/public/documents/10/44/infineon-tricore-tc1.8-architecture-volume2-usermanual-en.pdf)
- **RH850/V850** exercises a six-byte immediate load followed by a peripheral bit-masking and floating-point filter sequence, register masks and Z flags, signed and unsigned products and quotients, lane swaps, single- and double-precision conversions, and call and stack-frame control flow. The manual vector adds `CMPF.S` ordered and unordered comparisons and `DIVF.D`. [Renesas V850E2M pp. 78–80, 89–96, 145, 163, 175, 343–344, 364 and the floating-point opcode table](https://www.renesas.com/en/document/mas/v850e2m-users-manual-architecture)
- **HCS12** exercises canonical A:B arithmetic, `MUL`, `EMUL`, `IDIV`, `EDIV`, and signed indexed displacements. Ghidra executes a far call into fixed code and verifies PPAGE and SP after `RTC`. A sparse Intel HEX case invokes code in a different PPAGE window, reads data from both windows, and produces a PPAGE cross-reference. Ghidra assembles the `TBL` and `ETBL` instructions. The interpolation results use the NXP equations. [NXP S12CPU15UG §4.3.16 and PDF pp. 336, 362, 369, 373, 379, 461 and 486](https://www.nxp.com/docs/en/data-sheet/HCS12COREUG.pdf)
- **C166** uses vendor encodings for DPP setup, one-instruction EXTP/EXTS overrides, a word load through R1, a write through an RL alias, signed and unsigned multiply/divide, CP switching, and near, far, and interrupt returns. The S-Record case checks the actual paged write and the resolved DPP and EXTP cross-references. [Infineon C166 V2.0 pp. 59–62, 72–75, 78–83, 95–102 and 113–116](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf), [C167CR User’s Manual pp. 4-14, 4-25 and 4-30–4-32](https://www.keil.com/dd/docs/datashts/infineon/c167cr_um.pdf)
- **RX** uses vendor encodings for mixed instruction widths, stack frames, register-indirect calls, signed and unsigned arithmetic, and a single-precision sensor conversion. Separate ELF32 vectors exercise FPSW rounding, saturated float-to-integer conversion, and a denormal cause with the destination preserved. [Renesas RXv3 FPSW pp. 23–25, arithmetic pp. 93–105, conversions pp. 120–128, JSR p. 130, frames pp. 171 and 193–195, and encoding tables pp. 293, 297, 306–308, 337 and 345](https://www.renesas.com/en/document/mas/rx-family-rxv3-instruction-set-architecture-users-manual-software-rev100?r=25424951)

The architecture registry exposes `hcs12`, `c166` and `rx` for raw, Intel HEX and S-Record imports. ELF mappings use machine IDs 53, 116 and 173. The HCS12 address space presents the `0x8000–0xbfff` bank window as `(PPAGE << 16) | address`. Static PPAGE and DPP resolution uses known writes and clears its facts at dispatch boundaries. Analysis through the rest of the workspace uses the selected architecture, endianness and calling convention.

## Reproduction

The Python driver stores every fixture and Ghidra project in a temporary directory. The Java script obtains machine code through Ghidra’s assembler, then records the decoded instructions and `EmulatorHelper` state. The driver verifies the file SHA-256, compares widths, bytes, mnemonics, registers and memory, and checks SSA output and unlifted steps. For selected routines with a final return, Ghidra stops immediately before the return and HoZ completes it. The HCS12 oracle callback evaluates the `segment` expression from Ghidra’s `HCS12.pspec` and mirrors fixed-window inputs at Ghidra’s mapped addresses. [Java script](../benchmarks/o2/AssembleO2.java), [Python driver](../benchmarks/o2/verify_o2_automotive_isas.py), [Ghidra assembler API](https://ghidra.re/ghidra_docs/api/ghidra/app/plugin/assembler/GenericAssembler.html), [Ghidra EmulatorHelper API](https://ghidra.re/ghidra_docs/api/ghidra/app/emulator/EmulatorHelper.html)

```sh
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2
python3 -B benchmarks/o2/verify_o2_automotive_isas.py \
  --ghidra-headless "$GHIDRA_HOME/support/analyzeHeadless" \
  --java-home "$JAVA_HOME"
```

## Observed results

The December 1, 2026 run used a 16 GiB Apple Silicon MacBook Air, Ghidra 12.2, and OpenJDK 25.0.5.1. HoZ matched the expected SHA-256, decode, runtime and SSA checks for **40 fixtures, 334 instructions and 49 execution vectors**. All 49 vectors reported zero unlifted steps. The 30 Ghidra-assembled fixtures contributed 252 instructions. Mixed vectors use Ghidra execution with specific manual expectations for fields where the emulator diverged.

| ISA | Fixtures | Instructions | Ghidra execution | Mixed execution | Manual execution | HoZ wall (s) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| TriCore | 15 | 122 | 15 | 5 | 1 | 0.00–0.02 | 17.64–18.70 |
| RH850/V850 | 11 | 91 | 8 | 2 | 3 | 0.00–0.01 | 16.52–17.95 |
| HCS12 | 6 | 50 | 4 | 0 | 2 | 0.00–0.01 | 17.05–17.89 |
| C166 | 4 | 34 | 0 | 0 | 4 | 0.00–0.01 | 16.72–18.20 |
| RX | 4 | 37 | 0 | 0 | 5 | 0.00–0.01 | 16.39–18.12 |

Timings and maximum resident set size come from macOS `/usr/bin/time -l` for each HoZ process. Ghidra assembly and execution ran in separate processes. The largest O2 HoZ process used **18.70 MiB**.

### Regression suites

| Suite | Observed result | HoZ wall (s) | Maximum peak RSS (MiB) |
|---|---|---:|---:|
| [N11 ECU ISAs and flash](../benchmarks/n11/verify_n11_ecu_isas_and_flash.py) | Passed all four cases | 0.020–1.089 | 16.45 |
| [N11 bus forensics and frame recovery](../benchmarks/n11/verify_n11_bus_forensics_and_frame_re.py) | Passed all four cases | 0.013–0.025 | 9.38 |
| [N11 bus-to-firmware correlation](../benchmarks/n11/verify_n11_bus_to_firmware_correlation.py) | Passed with 40 MCP tools, two emulation vectors and compiled C export | 0.450 | 42.80 |
| [O1 ECU SoC workspace](../benchmarks/o1/verify_o1_ecu_soc.py) | Passed all eight measured processes | 0.01–0.24 | 18.77 |
| [O1.5 Ghidra parity and VBF](../benchmarks/o1_5/verify_o1_5_ecu_soc.py) | Passed all 43 measured processes | 0.00–0.24 | 16.86 |
| [O1.6 synthetic verification](../benchmarks/o1_6/verify_o1_6.py) | Passed all 80 measured processes, including the large flash and OTA cases | 0.00–6.44 | 166.69 |

Every timed HoZ process stayed below 200 MiB. The O1.6 36 MiB packed-flash assembly had the largest measured peak, **166.69 MiB**.

### Workspace gates

| Gate | Observed result |
|---|---|
| Workspace formatting and Git whitespace checks | Passed |
| Clippy for all workspace targets with `-D warnings` | Passed |
| Workspace tests | 368 passed, zero failed and zero ignored |
| Release `zeus-headless`, `zeus-stub` and `zeus-sync` without default features | Passed with zero warnings |

Cargo used `YRX_REGENERATE_MODULES_RS=false` and two jobs. The debug test linker reported the macOS compact-unwind size warning for `__eh_frame` also observed in earlier phases. The new project-reopen test exercised decompilation and emulation on HCS12, C166 and RX with their default calling conventions.

## Evidence limits

- Ghidra 12.2 independently assembled TriCore, RH850 and HCS12 fixtures. Its TriCore emulator leaves CRC32 unimplemented and diverges on selected wide products, Q operations, saturation, unsigned division steps and FPU conversions. RH850 vendor expectations cover byte/halfword permutations, the three-bit index in register-based bit operations, comparison condition bits and double-precision divide. HCS12 interpolation uses the NXP equations on Ghidra-assembled bytes because Ghidra stops at `TableLookupAndInterpolate`.
- RH850 mnemonic comparison normalizes Ghidra’s condition suffixes on `CMOV` and `SASF`. The encoded bytes and observable condition results are checked separately.
- C166 and RX evidence comes from vendor-encoded vectors and expected state calculated from the manuals. The C166 instruction subset uses a C167-style data and context model. Device-specific SFR aliases, CP pipeline timing, and ST10/XC16x derivative differences remain unverified. HCS12 shared CPU12 instructions and the PPAGE view were exercised. S12X global paging registers and device-specific mappings remain outside this test coverage.
- The cited TriCore manuals describe BO and ABS `LD.D` and `ST.D` encodings. BO circular and bit-reversed updates remain outside this implementation. `EXTR` uses an extended pair for position and width. `DEXTR` reads two data registers. RH850 floating-point exception dispatch and status across exceptional arithmetic inputs, RX hardware exception delivery and accumulator transfers, and cycle timing remain outside the verification.
- All workloads are synthetic. Production ECU binaries, live peripherals, compiler-wide coverage and hardware timing remain unmeasured.
