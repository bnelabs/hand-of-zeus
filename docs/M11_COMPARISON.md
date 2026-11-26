# M11 Declarative SLEIGH Engine, Multi-ISA Expansion & Console/Retro/Embedded Loaders

**Phase M11 milestone verification (including M11.5 Hardening) is complete.** Hand of Zeus now ships a pure-Rust (`#![forbid(unsafe_code)]`) SLEIGH-compatible declarative ISA engine ([zeus-sleigh](../crates/zeus-sleigh)), 28 end-to-end verified processor architectures (10 native fast-path ISAs with architectural MIPS32/MIPS64 delay slots + 18 declarative SLEIGH ISA packs including PlayStation 3 Cell SPU), bi-endian + memory-bank / overlay mapping persisted in `.zeusdb`, bare-metal/retro RAM self-modifying code execution, and 20+ console, retro & embedded executable loaders (including PlayStation 3/4/5 `SELF`, PS3/PPC64 `.opd`, PS4/PS5 `PT_SCE_DYNLIBDATA` `DT_SCE_JMPREL` + SHA-1 Base64 NID resolution, Original Xbox `.xbe`, Xbox 360 `XEX2` Basic + Normal MS-LZX + import thunks, and `ET_REL` object relocations) alongside all M10 native PE / Mach-O / ELF regression guarantees.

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

## 2. Verified 28-Architecture Matrix

All 28 architectures pass [`all_raw_processor_modes_decode_an_instruction`](../crates/zeus-analysis/src/analysis.rs) and [`fuzz_resilience`](../crates/zeus-arch/tests/fuzz_resilience.rs). Native fast paths for all 10 existing architectures remain intact, with native MIPS32/MIPS64 now modeling 1-instruction architectural delay slots natively across CFG recovery, `.zeusdb` index encoding, ZIR lifting, and emulation.

| Group | Architectures (`Architecture` / `--raw`) | Pipeline Engine | Verification Suites |
|---|---|---|---|
| **Native Fast-Path (10)** | `Arm64`, `Arm`, `Thumb`, `X86`, `X86_64`, `RiscV32`, `RiscV64`, `Mips32`, `Mips64`, `Avr` | Dedicated Rust decoders/lifters (incl. native MIPS delay slots) | All M10 + M11 console/ELF/PE/Mach-O suites + `mips_architectural_delay_slot_hazard_e2e` (`unlifted_steps == 0`) |
| **Tier-1 Declarative SLEIGH (9)** | `Ebpf`, `Mos6502` (`6502`), `Wdc65816` (`65c816`), `Z80`, `Sm83`, `M68k`, `PowerPc32` (`ppc32` + Paired Singles + `vle=1`), `PowerPc64` (`ppc64` / Xenon), `SuperH` (`sh` BE/LE + SH-4 FPU + delay slots) | `crates/zeus-arch/specs/*.slaspec` via `zeus-sleigh` | `sleigh_e2e` (4/4), `tier1_isas_e2e` (8/8), `verify_m11_extreme.py` |
| **Tier-2 Declarative SLEIGH (9)** | `Xtensa`, `TriCore`, `Mcs51` (`8051`), `Sparc32`, `Sparc64`, `S390x`, `Hexagon`, `Wasm`, `CellSpu` (`cellspu`) | `crates/zeus-arch/specs/*.slaspec` via `zeus-sleigh` | `tier2_isas_e2e` (9/9), `console_loaders_e2e` (10/10), `verify_m11_extreme.py` |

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
| **Sony `PSX-EXE`** | `Mips32` LE | `PS-X EXE` header, initial PC, load VA, `.text`/`.bss`, architectural branch/return delay slots |
| **PS2 / PSP ELF Overlays (`binary.rs`)** | `Mips32` / `ELF` | `0xFFA0` (`PSP PRX`) / `0xFF80` (`PS2 IRX`) subtypes + overlapping VA sections extracted as switchable `PsxOverlay` `MemoryBank`s |
| **PS3 `SELF` / PPU & Cell SPU ELF** | `PowerPc64` BE / `CellSpu` BE | `SCE\0` container zlib decompression (`flate2`), `.opd` procedure descriptor entry & function symbol resolution, `EM_SPU = 23` Cell SPU Local Store execution (`lqd`/`stqd`/`bi`), encrypted SELF rejection |
| **PS4 / PS5 `SELF` & SCE ELF** | `X86_64` LE | Orbis (`\x4F\x15\x3D\x1D`) & Prospero (`\x54\x14\xF5\xEE`) SELF decompression + `0xFE00`/`0xFE10`/`0xFE18` subtypes, `PT_SCE_DYNLIBDATA` / `DT_SCE_SYMTAB` / `DT_SCE_JMPREL` PLT + 36-entry authentic Sony SHA-1 Base64 NID resolution & `DT_SCE_NEEDED_MODULE` libraries |
| **Original Xbox `.xbe`** | `X86` LE | `XBEH` header, Retail/Debug/Chihiro XOR entry & kernel thunk unscrambling, `xboxkrnl.exe` ordinal imports |
| **Xbox 360 `XEX2`** | `PowerPc64` BE (Xenon) | `XEX2` Basic `(data_size, zero_size)` expansion, Normal MS-LZX (`compression_type == 2`: Uncompressed/Verbatim/Aligned blocks + chunk framing in pure zero-`unsafe` Rust), PE32 reconstruction, import library descriptor thunks (`0x0001_03FF`, `xboxkrnl.exe`/`xam.xex`), encrypted XEX2 rejection (Xbox One / Series X\|S handled natively via Win64 PE loader) |
| **Executable WebAssembly (`.wasm`)** | `Wasm` LE | Distinguishes modules with non-empty `Code` sections (preserving `contents` view for import/export-only `.wasm`), maps per-function bytecode sections (skipping local decl headers), active linear `Data` segments, and export symbols |
| **Intel HEX (`:LLAAAATT...`)** | `Mcs51` / `Arm` / `--raw` override | Per-record checksum verification, segment coalescing, entry record support, `--raw` CPU override |
| **Motorola S-Record (`S0..S9`)** | `M68k` BE / `Arm` / `--raw` override | Per-record checksum verification, segment coalescing, `S7`/`S8`/`S9` start address recovery |

---

## 5. Verified Benchmark & Regression Results (`zeus-headless` release build)

All release checks ran on macOS Apple Silicon against `target/release/zeus-headless` (`--no-default-features`) across both direct file/raw opening and reopened `.zeusdb` indexes with `unlifted_steps == 0` and exact direct/indexed SSA parity:

| Suite | Scope | Verified Result |
|---|---|---|
| [`benchmarks/m11/verify_m11_extreme.py`](../benchmarks/m11/verify_m11_extreme.py) | 21 dual direct+indexed retro/console/embedded targets (DOL PPC32 + Paired Singles, m68k BE CISC, SH-2 BE delay-slot + literal pool, SH-4 LE FPU, GB MBC1 cross-bank call + MMIO + `zeus_map_bank`, GB RAM SMC, NES iNES UxROM BCD + `(zp),Y`, Switch NSO0 LZ4 + `MOD0`, N64 `v64` swap, PSX-EXE + MIPS32 delay-slot hazard, PS2 ELF overlay, Cell SPU LS loop, PS3 SELF zlib + `.opd`, PS4/PS5 SELF + `PT_SCE_DYNLIBDATA`, Xbox `.xbe` Retail XOR, Xbox 360 `XEX2` Basic, executable `.wasm`, Intel HEX 8051, Motorola S-Record m68k) + `zeus_sleigh_compile` | **105 / 105 checks PASSED in 5.40s** (`unlifted_steps == 0`) |
| [`benchmarks/m11/verify_m11_compiler_gauntlet.py`](../benchmarks/m11/verify_m11_compiler_gauntlet.py) | Real Homebrew Clang `-O2` cross-compiled `<64 KiB` workloads (`ppc32`, `ppc64` with ELFv1 `.opd` descriptors, `mips32_be`, `mips32_le`, `sparc32_be`, `bpfel`) verified bit-for-bit against native host C ground truth (`gauntlet_eval` + `mix_step`, struct loads/stores, switch jump tables, loops, rotates, magic high-multiply division, `State.acc` memory writeback) | **60 / 60 checks PASSED in 2.89s** (direct + `.zeusdb` indexed parity, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_posix_dispatch.py` | Native macOS arm64/x86_64 C/C++ + Mach-O & Linux ELF C signal dispatch & Itanium C++ EH | **PASSED** (`11x2 x 3` C + `8x2 x 3` C++, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_posix_extreme.py` | NanoMites, 3-deep nested signals, `siglongjmp`, `SIGILL` decryption, RWX SMC Stage 2 decompile, MI C++ EH | **PASSED** (`8x2 x 3` C + `4x2 x 3` C++, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_windows_extreme.py` | Win64 PE `rep movsb` RWX SMC, VEH `ud2` decryption, `PAGE_GUARD`+`TF`+`DR0`+SEH `__finally` | **PASSED** (`6 direct + 6 indexed`, `unlifted_steps == 0`) |
| `benchmarks/m10/verify_windows_access.py` | Win64 `windows-access.exe` & `windows-dispatch.exe` | **PASSED** (`15 direct + 15 indexed`, `19 direct + 19 indexed`) |
| `benchmarks/m10/verify_semantics.py` | ARM64 & x86-64 semantics, ABI, C++ EH | **PASSED** (`179 direct + 179 indexed`) |
| Workspace Cargo Suite | `fmt`, `clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (incl. `sleigh_e2e`, `tier1_isas_e2e`, `tier2_isas_e2e`, `console_loaders_e2e`, `suite`, `local_tools`, `zeus-ui`) | **PASSED** (0 warnings, all tests green) |

---

## 6. M11.5 Hardening Highlights

1. **SLEIGH Engine Fidelity (`crates/zeus-sleigh`)**:
   - Added table-scoped `with` context/constraint blocks (`with subop : val!=0 { ... }`), nested `with` stacks, `define pcodeop`, and pattern `|` alternation (`supports_nested_and_table_scoped_with_blocks_pcodeops_and_alternation`).
   - Added LHS destination width propagation (`lhs_size_hint`) through `PcodeExpr::{Binary, Unary, Trunc}` so `zext(x)` / `sext(x)` widen directly to 64-bit temporaries on 32-bit targets (`ppc32`, `sparc32`), fixing high-multiply magic division (`mulhwu`, `mulhw`, `umul`/`smul` -> `%y`) (`widens_zext_and_sext_for_64bit_locals_on_32bit_spec`).
2. **Compiler-Output ISA Coverage (`crates/zeus-arch`, `crates/zeus-ir`)**:
   - Fixed native MIPS `lui` 16-bit shift + added `mult`/`multu`/`div`/`divu`/`mfhi`/`mflo`/`mthi`/`mtlo`/`movz`/`movn`/`rotr`/`rotrv`/`nor`.
   - Expanded `ppc32.slaspec` (fixed `rc_sh = (11,15)`, added `mulhw`/`mulhwu`, `rlwnm`, `addic.`, `neg.`, `mullw.`, `andc`/`orc`/`nand`/`eqv`, `xor.`, `srawi.`, indexed loads/stores), `ppc64.slaspec` (`build_rlw_mask`, `rlwinm`/`rlwimi`/`rlwnm`, `rldicl.`, `srawi`/`sradi`, `mulhwu`/`mulhw`/`divw`/`divwu`, `subfic`/`addic.`/`xoris`, indexed loads/stores), `ebpf.slaspec` (`ALU32` ops + full `JMP32`), `sparc32.slaspec` / `sparc64.slaspec` (`umul`/`smul` -> `%y`, `rd %y`/`wr %y`, `udiv`/`sdiv`, `jmpl` reg, `bpcc`), and `cellspu.slaspec` (`rot`/`roti`, `fa`/`fs`/`fm`, `rdch`/`wrch`).
3. **Retail Loaders, Relocatable ELFs & Runtime Call Resolution (`crates/zeus-formats`, `crates/zeus-dynamic`)**:
   - Added pure-Rust MS-LZX decompressor (`crates/zeus-formats/src/binary/lzx.rs`, zero `unsafe`) for `XEX2` `compression_type == 2` + `0x0001_03FF` import thunk recovery.
   - Added PS4/PS5 `DT_SCE_JMPREL` PLT parsing + 36-entry authentic Sony SHA-1 Base64 NID table (`sceKernelUsleep`, `malloc`, `memcpy`, etc.).
   - Added `apply_relocatable_elf_relocs` (`ET_REL` `R_BPF_64_32`, `R_SPARC_WDISP30`/`WDISP22`/`HI22`/`LO10`/`32`) and ELFv1 `.opd` function-descriptor call dispatch in `ZirEmulator` (updating TOC `r2`).

---

## 7. Known Scope & Honest Limitations

1. **Declarative ISA Pack Coverage**: The 18 built-in `.slaspec` files prioritize accurate core integer, memory, branch/delay-slot, stack, flag, and compiler-output idioms (such as Gekko Paired Singles, PowerPC VLE, Cell SPU Local Store, SH-4 FPU, Z80/SM83 prefixes, Hexagon predicates, 6502/65816 modes/BCD, Xtensa narrow/literal pools, TriCore split registers, SPARC register windows + `%y`, s390x variable-length encodings, and Wasm LEB128/stack arithmetic) rather than all thousands of privileged/multimedia/exotic opcodes in multi-megabyte upstream Ghidra SLEIGH specs. Arbitrary `.slaspec` or `.sla` XML extensions can be supplied and compiled at runtime via `zeus_sleigh_compile`.
2. **Encrypted / Delta Console Packages**: Decrypted / FSELF images and uncompressed, Basic, or Normal LZX XEX2 binaries are supported directly; hardware-encrypted PS3/PS4/PS5 SELFs or Delta/encrypted retail XEX2 containers require external decryption first and are rejected with explicit error diagnostics.
3. **Standalone Wasm Indirect / Host Imports**: The standalone `.wasm` loader and SLEIGH spec cover core control flow (`return`/`end`), locals, stack arithmetic/logic, and active linear memory data segments; `call_indirect` table dispatch and host WASI/JS import traps remain outside M11's scope (`zeus_script` runs host-sandboxed `.wat`/`.wasm` plugins via `wasmi`).
