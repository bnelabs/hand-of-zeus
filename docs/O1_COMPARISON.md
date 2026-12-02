# Phase O1 verification

**O1 remains open.** This report records the original O1 run. Its `LEA` fixture shared an encoding error with HoZ and provided no independent evidence of TriCore decoding parity. [O1.5 verification](O1_5_COMPARISON.md) records the independent retest and the corrected IPC and VBF behavior. [O1.6 verification](O1_6_COMPARISON.md) records AArch64 IPC, Android image reconstruction and infotainment evidence.

O1 assembles sparse flash dumps and co-mounts independently addressed cores in a self-contained `.zeusdb`. The project stores each core's bytes and layout, SoC shared-region views, flash diagnostics, and IPC references. The first core in the manifest becomes the primary image. An explicit `core!symbol` or `core!0xADDRESS` selects a core where virtual addresses coincide.

## Flash assembly and memory views

| Manifest field | Meaning |
|---|---|
| `cores[].name`, `cores[].architecture` | Unique core name and HoZ architecture, such as `TriCore` or `Thumb` for Cortex-M3 |
| `cores[].entry`, `cores[].entries` | Optional integer entry address and named function entries |
| `cores[].endian`, `cores[].pflash_size` | Optional `Little` or `Big` override and the size in bytes of each TriCore PFlash window. It defaults to 16 MiB |
| `cores[].partitions[]` | `name` and `path`, with optional `base` for raw bytes and optional `executable` and `writable` overrides. Relative paths start at the manifest directory |
| `cores[].ovc[]` | TC3xx integer register values `rabr`, `otar` and `omask` plus `block` from 0 to 31. Optional `memory_base` and `uncached_memory_base` select captured overlay windows |
| `shared_regions[]` | `name`, `kind` (`mailbox`, `shared_ram`, or `shared_dflash`), byte `size`, and `views` mapping core names to their local integer addresses |

Assembly accepts linked ELF, VBF, SGO, inline ODX-F, Intel HEX, Motorola S-Record, and raw partitions through the existing loaders. Cached and uncached TriCore PFlash sections share identical file offsets. Gaps remain unmapped. A physical overlap, including inputs through opposite PFlash aliases, returns a diagnostic and leaves the output path available.

OVC uses the effective RABR enable bit, OTAR target and contiguous OMASK block size. The cached and uncached views switch together. Data reads and emulator stores use the selected RAM backing, while instruction fetch uses the original code view. The mapped overlay requires a captured source block. Two overlapping enabled blocks are rejected. [Infineon AURIX TC3xx User's Manual, §5.3.9](https://www.infineon.com/assets/row/public/documents/10/44/infineon-aurix-tc3xx-part1-usermanual-en.pdf#page=340)

The IPC scanner resolves constant addresses in reachable TriCore and Arm/Thumb code. A directed edge records a writer and reader on distinct cores whose access ranges intersect at the same declared shared-region offset. Each end includes the image, function, instruction, local address and width. Equal writable, non-executable mapped extents appear as inferred region candidates. Declared shared RAM and DFlash views can expose bytes from a single fully captured peer to an otherwise unmapped view.

## CLI and MCP

```sh
zeus-headless ecu assemble-flash --manifest soc.json --project ecu.zeusdb
zeus-headless ecu soc-ipc-graph --project ecu.zeusdb --view edges --limit 16
zeus-headless ecu ovc-overlay --project ecu.zeusdb --core host --block 7 --enabled true --address 0x80020020
```

The corresponding `zeus_ecu` actions are `assemble_flash`, `soc_ipc_graph` and `ovc_overlay`. Graph views are `edges`, `accesses`, `regions`, `cores` and `diagnostics`. List pages accept 1–64 items and return `next_offset`. To switch an overlay in MCP, pass the current `artifact.mapping_revision` as `revision`. Subsequent calls in the same session use that view. `zeus_save_findings` can save it to a new self-contained project. A CLI switch applies to its preview command.

## Coverage

The synthetic fixture exercises mixed-format assembly, physical overlap rejection, adjacent reads, flash aliases, self-contained reopen, distinct TriCore and Thumb code at the same virtual address, and bidirectional mailbox references with different local addresses. It compares stock and overlay values in ZirEmulator and checks stale-revision and overlapping-block rejection.

The graph records static access evidence. Device-specific mailbox geometry and remapped shared ranges come from the supplied memory map. O1.5 carries constants across reachable basic blocks and drops values that disagree at a join. The register snapshot model covers TC3xx overlay address translation. Cache timing, interrupt delivery, firmware-driven OVC controller writes, and hardware execution are outside this fixture's coverage.

## Original O1 verification results

Measured on a 16 GiB Apple Silicon MacBook Air using the release `zeus-headless`. Peak RSS is from `/usr/bin/time -l` and each process remained below 200 MiB.

### Workspace gates

Cargo used `YRX_REGENERATE_MODULES_RS=false` and two build jobs.

| Gate | Observed result |
|---|---|
| Formatting | Passed with zero diffs |
| Workspace Clippy, all targets, `-D warnings` | Passed with zero warnings |
| Workspace tests | 363 passed, zero failed and zero ignored |
| Release `zeus-headless`, `zeus-stub` and `zeus-sync` without default features | Passed with zero warnings |

The macOS linker reported a compact-unwind size warning for `__eh_frame` in the debug test build.

### O1 benchmark

Run [verify_o1_ecu_soc.py](../benchmarks/o1/verify_o1_ecu_soc.py) with Python 3 from the repository. The suite uses a temporary directory and accepts the headless executable path as an optional argument.

| Timed process | Wall (s) | Peak RSS (MiB) |
|---|---:|---:|
| Overlap rejection | 1.06 | 9.89 |
| Mixed-format flash assembly | 0.17 | 14.34 |
| Project diagnostics | 0.07 | 13.58 |
| MCP assembly | 0.15 | 14.52 |
| CLI graph page | 0.07 | 13.52 |
| CLI overlay preview | 0.06 | 13.77 |
| MCP reopen, IPC and ZirEmulator | 0.23 | 16.62 |
| Persisted overlay snapshot | 0.07 | 13.81 |

The TriCore function returned `0x12345678` with the stock page and `0x90ABCDEF` with the overlay. The Cortex-M3 fixture returned the seeded mailbox value `0x12345678`. Each emulation reported zero unlifted steps. The graph matched two directed mailbox edges to the expected writer and reader instructions.

### N11 regressions

| Suite | Result | Wall (s) | Peak RSS (MiB) |
|---|---|---:|---:|
| [ECU ISAs and flash](../benchmarks/n11/verify_n11_ecu_isas_and_flash.py) | PASS, TriCore VBF and mirrored emulation, VLE S-Record, RH850 Intel HEX | 0.012–1.076 | 15.08 max |
| [Bus forensics and frame recovery](../benchmarks/n11/verify_n11_bus_forensics_and_frame_re.py) | PASS, four capture and database cases | 0.016–1.070 | 9.34 max |
| [Bus-to-firmware correlation](../benchmarks/n11/verify_n11_bus_to_firmware_correlation.py) | PASS, 40 MCP tools, two verified ZIR vectors and C11 export | 1.330 | 42.64 |
