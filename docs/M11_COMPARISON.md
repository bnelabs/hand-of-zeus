# M11 Declarative SLEIGH Engine, Multi-ISA Expansion & Console/Retro/Embedded Loaders

**Phase M11 milestone verification is complete.** Hand of Zeus now ships a pure-Rust (`#![forbid(unsafe_code)]`) SLEIGH-compatible declarative ISA engine ([zeus-sleigh](../crates/zeus-sleigh)), 27 end-to-end verified processor architectures (10 native fast-path ISAs preserved intact + 17 declarative SLEIGH ISA packs), bi-endian + memory-bank / overlay mapping persisted in `.zeusdb`, bare-metal/retro RAM self-modifying code execution, and 16 console, retro & embedded executable loaders alongside all M10 native PE / Mach-O / ELF regression guarantees.

---

## 1. Pure-Rust Declarative SLEIGH Engine (`crates/zeus-sleigh`)

- **Zero unsafe Rust**: `#![forbid(unsafe_code)]`, pure-Rust parser (`parser.rs`), `.sla` XML importer (`sla_xml.rs`), AST (`ast.rs`), and execution/lifting engine (`engine.rs`).
- **SLEIGH language features supported**:
  - `@define` / `@ifdef` / `@ifndef` / `@endif` / `@include` preprocessing
  - `define endian=...`, `define alignment=...`, `define space`, `define register`, `define context`
  - Bit-level tokens (`define token`), signed/hex fields, `attach variables` / `attach values` / `attach names`, and subtable constructors with context variables & actions (`context_out`)
  - Intra-instruction `<label>` local control flow, `delayslot(n)` pre-slot evaluation, `macro`, `ExportedRef` / computed `[ sym = expr; ]` symbols, and unsized-literal signed/unsigned coercion (`fits_in_bytes`, `coerce_size_with_sign`)
- **Direct ZIR lowering (`crates/zeus-ir/src/sleigh.rs`)**: Compiles decoded SLEIGH semantics directly into HoZ `ZirInsn` (`Op`) and splits intra-instruction labels into IR basic blocks (`split_sleigh_local_blocks`), so every declarative ISA automatically works with HoZ's CFG builder, SSA decompiler, `ZirEmulator`, `.zeusdb` index codec (`SleighPayload`), and MCP tools (`zeus_sleigh_compile` compiles custom `.slaspec` or `.sla` XML specs at runtime).

---

## 2. Verified 27-Architecture Matrix

All 27 architectures pass [`all_raw_processor_modes_decode_an_instruction`](../crates/zeus-analysis/src/analysis.rs) and [`fuzz_resilience`](../crates/zeus-arch/tests/fuzz_resilience.rs). Native fast paths for all 10 existing architectures remain unchanged.

| Group | Architectures (`Architecture` / `--raw`) | Pipeline Engine | Verification Suites |
|---|---|---|---|
| **Native Fast-Path (10)** | `Arm64`, `Arm`, `Thumb`, `X86`, `X86_64`, `RiscV32`, `RiscV64`, `Mips32`, `Mips64`, `Avr` | Dedicated Rust decoders/lifters | All M10 + M11 console/ELF/PE/Mach-O suites (`unlifted_steps == 0`) |
| **Tier-1 Declarative SLEIGH (9)** | `Ebpf`, `Mos6502` (`6502`), `Wdc65816` (`65c816`), `Z80`, `Sm83`, `M68k`, `PowerPc32` (`ppc32` + Paired Singles + `vle=1`), `PowerPc64` (`ppc64`), `SuperH` (`sh` BE/LE + SH-4 FPU + delay slots) | `crates/zeus-arch/specs/*.slaspec` via `zeus-sleigh` | `sleigh_e2e` (4/4), `tier1_isas_e2e` (8/8), `verify_m11_extreme.py` |
| **Tier-2 Declarative SLEIGH (8)** | `Xtensa`, `TriCore`, `Mcs51` (`8051`), `Sparc32`, `Sparc64`, `S390x`, `Hexagon`, `Wasm` | `crates/zeus-arch/specs/*.slaspec` via `zeus-sleigh` | `tier2_isas_e2e` (8/8), `console_loaders_e2e` (7/7), `verify_m11_extreme.py` |

---

## 3. Endianness, Memory Banks, Overlays & Bare-Metal SMC

- **Endianness**: `RawOptions.endian` (`--raw ARCH:BASE[:ENDIAN]`) overrides CPU default endianness (e.g., `SuperH` BE vs LE), propagates into `AddressSpace::read_u16`/`u32`/`u64`, `ZirEmulator`, and `.zeusdb` index identity.
- **Memory Banks & Overlays**: `BankController` (`GbMbc1`, `GbMbc3`, `GbMbc5`, `NesUxRom`, `NesMmc1`, `NesMmc3`, `SnesLoRom`, `SnesHiRom`, `PsxOverlay`, `Custom`) and `MemoryBank` (`virtual_base`, `linear_base`, `overlay`) persist across `.zeusdb` save/reopen and support dynamic MMIO bank switching (`0x2000..=0x3FFF` writes) plus interactive `zeus_banks` / `zeus_map_bank` MCP tools.
- **Bare-Metal / Retro SMC**: Writes to guest RAM (`Op::Store` -> `ram_overlay`) bump `code_epoch` and allow `ZirEmulator` to dynamically decode, lift, and execute runtime-written code in WRAM/RAM (verified end-to-end on self-modifying Game Boy SM83 code with `unlifted_steps == 0`).
- **Decompressed / Byte-Swapped Sections**: `Section::data` + `Section::backed_size()` unify LZ4-decompressed payloads, byte-swapped ROMs, Intel HEX, and Motorola S-Record across direct analysis, `trim_to_reachable_span`, SSA decompilation, emulation, and `.zeusdb` reopen.

---

## 4. Console, Retro & Embedded Executable Loaders (`crates/zeus-formats/src/binary/console.rs`)

Every loader below auto-opens via `Document::open` (`has_native_header`) without requiring `--raw` and is end-to-end verified in [`console_loaders_e2e.rs`](../crates/zeus-agent/tests/console_loaders_e2e.rs) and [`verify_m11_extreme.py`](../benchmarks/m11/verify_m11_extreme.py):

| Format | Architecture & Endian | Highlights Verified End-to-End |
|---|---|---|
| **Nintendo Switch `NSO0`** | `Arm64` LE | Real LZ4 block decompression (`lz4_flex`), `.text`/`.rodata`/`.data`/`.bss`, `MOD0` + ELF64 `.dynamic`/`.dynsym` symbol recovery |
| **Nintendo Switch `NRO0`** | `Arm64` LE | Segment mapping at `0x0071_0000_0000`, `MOD0` dynamic symbol recovery |
| **GameCube / Wii `DOL`** | `PowerPc32` BE | Up to 7 text + 11 data sections, MEM1/MEM2 validation, `.bss`, Paired Singles execution |
| **GameCube / Wii `REL`** | `PowerPc32` BE | Relocatable section synthesis, `_prolog`/`_epilog`/`_unresolved` entry & symbol recovery |
| **Nintendo 64 (`z64` / `v64` / `n64`)** | `Mips32` BE | Magic detection + automatic 16-bit byte-swap (`v64`) and 32-bit word-swap (`n64`) normalization into BE |
| **Game Boy Advance (`GBA`)** | `Arm` LE | Nintendo logo + `0xB2` + `0xBD` complement checksum validation, `EWRAM`/`IWRAM`/`ROM`, initial `b` branch target (`gba_main`) |
| **Nintendo DS (`NDS`)** | `Arm` LE | Logo + RAM-range validation, `ARM9` + `ARM7` code mapping & entry symbols |
| **Nintendo 3DS (`3DSX`)** | `Arm` LE | Header + reloc-header skip, `.text`/`.rodata`/`.data`/`.bss` mapping |
| **NES iNES (`NES\x1a`)** | `Mos6502` LE | PRG/CHR parsing, mapper -> `BankController`, switchable 16 KiB banks + fixed high bank + NMI/RESET/IRQ vectors |
| **SNES (`SMC` / `SFC`)** | `Wdc65816` LE | Optional 512 B copier header detection, LoROM/HiROM checksum+complement validation, ROM banks & reset vector |
| **Game Boy / GBC (`GB`)** | `Sm83` LE | Nintendo logo + `0x14D` checksum validation, `GbMbc1`/`Mbc3`/`Mbc5` banks (`ROM0`, `ROMX`, `WRAM`, `HRAM`), `gb_main` discovery |
| **Sony `PSX-EXE`** | `Mips32` LE | `PS-X EXE` header, initial PC, load VA, `.text`/`.bss` |
| **PS2 / PSP ELF Overlays (`binary.rs`)** | `Mips32` / `ELF` | `0xFFA0` (`PSP PRX`) / `0xFF80` (`PS2 IRX`) subtypes + overlapping VA sections extracted as switchable `PsxOverlay` `MemoryBank`s |
| **Executable WebAssembly (`.wasm`)** | `Wasm` LE | Distinguishes modules with non-empty `Code` sections (preserving `contents` view for import/export-only `.wasm`), maps per-function bytecode sections (skipping local decl headers), active linear `Data` segments, and export symbols |
| **Intel HEX (`:LLAAAATT...`)** | `Mcs51` / `Arm` / `--raw` override | Per-record checksum verification, segment coalescing, entry record support, `--raw` CPU override |
| **Motorola S-Record (`S0..S9`)** | `M68k` BE / `Arm` / `--raw` override | Per-record checksum verification, segment coalescing, `S7`/`S8`/`S9` start address recovery |

---

## 5. Verified Benchmark & Regression Results (`zeus-headless` release build)

All release checks ran on macOS Apple Silicon against `target/release/zeus-headless` (`--no-default-features`) across both direct file/raw opening and reopened `.zeusdb` indexes with `unlifted_steps == 0` and exact direct/indexed SSA parity:

| Suite | Scope | Verified Result |
|---|---|---|
| [`benchmarks/m11/verify_m11_extreme.py`](../benchmarks/m11/verify_m11_extreme.py) | 14 dual direct+indexed retro/console/embedded targets (DOL PPC32 + Paired Singles, m68k BE CISC, SH-2 BE delay-slot + literal pool, SH-4 LE FPU, GB MBC1 cross-bank call + MMIO + `zeus_map_bank`, GB RAM SMC, NES iNES UxROM BCD + `(zp),Y`, Switch NSO0 LZ4 + `MOD0`, N64 `v64` swap, PSX-EXE, PS2 ELF overlay, executable `.wasm`, Intel HEX 8051, Motorola S-Record m68k) + `zeus_sleigh_compile` | **77 / 77 checks PASSED** (`unlifted_steps == 0`) |
| `benchmarks/m10/verify_posix_dispatch.py` | Native macOS arm64/x86_64 C/C++ + Mach-O & Linux ELF C signal dispatch & Itanium C++ EH | **PASSED** (`11x2 x 3` C + `8x2 x 3` C++, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_posix_extreme.py` | NanoMites, 3-deep nested signals, `siglongjmp`, `SIGILL` decryption, RWX SMC Stage 2 decompile, MI C++ EH | **PASSED** (`8x2 x 3` C + `4x2 x 3` C++, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_windows_extreme.py` | Win64 PE `rep movsb` RWX SMC, VEH `ud2` decryption, `PAGE_GUARD`+`TF`+`DR0`+SEH `__finally` | **PASSED** (`6 direct + 6 indexed`, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_windows_access.py` | Win64 `windows-access.exe` & `windows-dispatch.exe` | **PASSED** (`15 direct + 15 indexed`, `19 direct + 19 indexed`) |
| `benchmarks/m10/verify_semantics.py` | ARM64 & x86-64 semantics, ABI, C++ EH | **PASSED** (`179 direct + 179 indexed`) |
| Workspace Cargo Suite | `fmt`, `clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (incl. `sleigh_e2e`, `tier1_isas_e2e`, `tier2_isas_e2e`, `console_loaders_e2e`, `suite`, `local_tools`, `zeus-ui`) | **PASSED** (0 warnings, all tests green) |

---

## 6. Known Scope & Honest Limitations

1. **Declarative ISA Pack Coverage**: The 17 built-in `.slaspec` files prioritize accurate core integer, memory, branch/delay-slot, stack, flag, and signature idioms (such as Gekko Paired Singles, PowerPC VLE, SH-4 FPU, Z80/SM83 prefixes, Hexagon predicates, 6502/65816 modes/BCD, Xtensa narrow/literal pools, TriCore split registers, SPARC register windows, s390x variable-length encodings, and Wasm LEB128/stack arithmetic) rather than all thousands of privileged/multimedia/exotic opcodes in multi-megabyte upstream Ghidra SLEIGH specs. Arbitrary `.slaspec` or `.sla` XML extensions can be supplied and compiled at runtime via `zeus_sleigh_compile`.
2. **Native MIPS Delay Slots**: The fast-path native MIPS32/MIPS64 decoder (`crates/zeus-arch/src/mips_avr.rs` / `crates/zeus-analysis/src/demand.rs`) does not model architectural branch/jump delay slots (`delay_slots()` returns `0` natively), unlike the declarative SLEIGH engine used for SuperH and SPARC where `delayslot(1)` is modeled explicitly in CFG construction, ZIR lifting, and emulation.
3. **Standalone Wasm Indirect / Host Imports**: The standalone `.wasm` loader and SLEIGH spec cover core control flow (`return`/`end`), locals, stack arithmetic/logic, and active linear memory data segments; `call_indirect` table dispatch and host WASI/JS import traps remain outside M11's scope (`zeus_script` runs host-sandboxed `.wat`/`.wasm` plugins via `wasmi`).
