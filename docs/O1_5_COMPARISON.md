# Phase O1.5 verification

**O1 remains open. O2 is pending.** This retest covers the `LEA` encoding, static IPC links and VBF integrity defects found during O1 review.

## Independent fixtures

[`AssembleO15.java`](../benchmarks/o1_5/AssembleO15.java) uses Ghidra's assembler to generate the fixture binaries from assembly text, then disassembles and executes them with Ghidra. The Python driver verifies the SHA-256 of each binary before passing the same bytes and entry addresses to HoZ. It checks instruction bytes and mnemonics, the return and address registers, seeded memory after execution, and the unlifted-step count. Ghidra stops immediately before the return instruction so target-specific return machinery is outside the comparison. [Ghidra assembler API](https://ghidra.re/ghidra_docs/api/ghidra/app/plugin/assembler/GenericAssembler.html), [Ghidra emulator API](https://ghidra.re/ghidra_docs/api/ghidra/app/emulator/EmulatorHelper.html)

The TriCore cases cover absolute `LEA` (`C5`), signed short-offset `LEA` (`49`, BO), and signed long-offset `LEA` (`D9`, BOL). The Cortex-M3 cases exercise straight-line execution, a branch, a loop, and both sides of two branches that merge. [Infineon TriCore TC1.8 Architecture, Volume 2, §3.1.153](https://www.infineon.com/assets/row/public/documents/10/44/infineon-tricore-tc1.8-architecture-volume2-usermanual-en.pdf#page=274)

## IPC and VBF behavior

The IPC scanner carries constants through the reachable control-flow graph. At each join a constant survives if the incoming paths agree. A directed link requires a write and a read on different cores at overlapping offsets within a declared shared region. Equal-address private RAM appears as an inferred region candidate. On reopen, earlier O1 project databases rebuild the cached graph and its workspace cross-references from the stored core images and shared-region metadata.

VBF import validates each block's CRC-16 and the header's CRC-32 when present. It accepts a CRC-32 over the complete binary body and the earlier HoZ convention that omitted block CRC fields. Compressed blocks accept a CRC-16 over either encoded or decoded payload bytes. The header reader handles compact assignments and ignores delimiters inside comments and quoted descriptions. HoZ assembles validated inputs into a project and reports checksum or framing failures before it creates the output. The independent suite generates checksums with Python's `binascii`. [vbftool reference implementation](https://github.com/dsch/vbftool/blob/master/vbftool/vbf.py#L68-L104)

## Reproduction

Build the release binaries using the workspace command below. Pass the installed Ghidra `analyzeHeadless` path and a compatible `JAVA_HOME`. The suite creates its fixture files and Ghidra projects in a Python temporary directory. Its optional `--legacy-zeus` argument accepts a pre-O1.5 O1 executable for same-fixture comparisons and database reopen checks.

```sh
YRX_REGENERATE_MODULES_RS=false cargo build --release -p zeus --bin zeus-headless --bin zeus-stub --bin zeus-sync --no-default-features -j 2
python3 -B benchmarks/o1_5/verify_o1_5_ecu_soc.py \
  --ghidra-headless "$GHIDRA_HOME/support/analyzeHeadless" \
  --java-home "$JAVA_HOME"
```

## Observed results

The December 1, 2026 run used Ghidra 12.2 and Java 25 on an Apple Silicon MacBook Air with 16 GiB of memory. The two engines matched on **63 instructions and 14 execution vectors across 12 binaries**. Every HoZ execution vector reported zero unlifted steps.

| Same-input comparison | Pre-O1.5 O1 build | O1.5 build |
|---|---|---|
| Declared mailbox with a branch before the HSM read and write | 0 directed links | 2 directed links, with exact sites and addresses checked |
| Equal virtual addresses in separate private RAM ranges | 2 false directed links | 0 directed links and 0 workspace cross-references |
| VBF with a flipped payload byte and unchanged checksums | Saved a project | Rejected before project creation |

The original O1 executable detected both links when the Cortex-M3 peer had no branch. O1.5 found both links across the loop and across the merge with agreeing addresses. Conflicting incoming addresses produced zero directed links. Reopening the two legacy databases corrected the missed and false links in both graph and workspace cross-reference views. The legacy executable had SHA-256 `3e75e5244b33e32d9e0de64a22ffa74e14ba8224e359bedc568ec9faae5f07be`.

Six VBF cases imported, including both file CRC conventions, decoded-data block CRC, an absent optional file CRC, and binary addresses whose first byte is ASCII whitespace. Seven invalid files failed before project creation. They covered bad payload and block CRC bytes, bad, out-of-range and duplicate file checksums, and an incomplete trailing block.

| Release HoZ process | Wall (s) | Maximum peak RSS (MiB) |
|---|---:|---:|
| Ghidra parity checks through HoZ MCP | 0.00–0.87 | 13.81 |
| IPC assembly, queries and legacy database reopen | 0.10–0.17 | 14.48 |
| Valid VBF assembly and graph queries | 0.11–0.13 | 14.41 |
| Invalid VBF rejection | 0.00 | 9.05 |

Timings and peak RSS are per process from macOS `/usr/bin/time -l`. The largest HoZ process in the independent suite used 14.48 MiB. Ghidra fixture generation ran separately and was outside the HoZ measurements.

### Regression suites

| Suite | Observed result | Wall (s) | Maximum peak RSS (MiB) |
|---|---|---:|---:|
| [O1 ECU SoC workspace](../benchmarks/o1/verify_o1_ecu_soc.py) | Passed, mixed flash, OVC and cross-core IPC | 0.00–0.24 | 16.77 |
| [N11 ECU ISAs and flash](../benchmarks/n11/verify_n11_ecu_isas_and_flash.py) | Passed, four cases | 0.011–0.013 | 14.92 |
| [N11 bus forensics and frame recovery](../benchmarks/n11/verify_n11_bus_forensics_and_frame_re.py) | Passed, four cases | 0.009–0.018 | 9.39 |
| [N11 bus-to-firmware correlation](../benchmarks/n11/verify_n11_bus_to_firmware_correlation.py) | Passed, 40 MCP tools, 2/2 emulation vectors and verified C export | 0.200 | 43.11 |

### Workspace gates

| Gate | Observed result |
|---|---|
| Workspace formatting | Passed with zero diffs |
| Workspace Clippy, all targets, `-D warnings` | Passed with zero warnings |
| Workspace tests | 363 passed, 0 failed and 0 ignored |
| Release `zeus-headless`, `zeus-stub` and `zeus-sync` without default features | Passed with zero warnings |

Cargo ran with `YRX_REGENERATE_MODULES_RS=false` and two jobs. The macOS debug test linker emitted a compact-unwind warning for the size of `__eh_frame`.

## Evidence limits

The IPC graph records static access evidence. The memory map supplies mailbox identity, and register values derived at runtime or lost across calls can leave accesses unresolved. The retest used synthetic firmware and exercised no production ECU hardware or OEM VBF corpus. Existing O1 databases store the assembled bytes, so a corrupted VBF imported by the previous release must be reassembled from the original source files to validate its checksums.
