# Phase N11 Verification & Benchmark Report — Hardcore Automotive ECU Reverse Engineering & Bus-to-Firmware Correlation Engine (`zeus ecu` / `zeus_ecu`)

This document records the directly observed verification results for **Phase N11** on macOS arm64 (`osx-arm64`, 16 GiB RAM, `YRX_REGENERATE_MODULES_RS=false`, `-j 2`).

---

## 1. Architecture Delivered

1. **Automotive Bare-Metal MCU ISAs & SLEIGH Lifters (`crates/zeus-core`, `crates/zeus-arch`, `crates/zeus-dynamic`, `#![forbid(unsafe_code)]` in `zeus-sleigh`)**:
   - **Infineon AURIX TriCore** (`crates/zeus-arch/specs/tricore.slaspec`): Expanded with 16-bit signed `tc_bol16` offsets (`ld.w`/`st.w`/`lea`/`ld.b`/`ld.bu`/`ld.h`/`ld.hu`/`st.b`/`st.h`/`ld.a`/`st.a`), 16-bit `sub.a`/`xor`/`not`/`rsub`/`lt`/`jz`/`jnz`/`jz.t`/`jnz.t`/`call`/`ji`, 32-bit `extr`/`extr.u`/`insert`/`sel`/`seln`/`min`/`max`/`crc32`/`mfcr`/`mtcr`/`calla`/`ja`/`calli`/`ji`/`rfe`, and `ZirEmulator` hooks (`tricore_mfcr`, `tricore_mtcr`, IEEE 802.3 `tricore_crc32`, `tricore_crcn`).
   - **NXP MPC5xxx PowerPC VLE** (`Architecture::PowerPcVle`, `crates/zeus-arch/specs/ppc32.slaspec`): Expanded `vle=1` mode with 16-bit `se_*` (`se_lbz`/`se_stb`/`se_lhz`/`se_sth`/`se_lwz`/`se_stw`/`se_and`/`se_or`/`se_not`/`se_neg`/`se_mullw`/`se_cmp`/`se_cmpl`/`se_srwi`/`se_srawi`/`se_slwi`/`se_bclri`/`se_bseti`/`se_btsti`/`se_ext*`) and 32-bit `e_*` (`e_lis`, `e_li`, `e_or2i`, `e_and2i.`, `e_cmp16i`, `e_cmpl16i`, `e_add16i`, `e_addi`/`e_ori`/`e_xori`/`e_andi.`, `e_lbz`/`e_stb`/`e_lhz`/`e_sth`/`e_lwz`/`e_stw`, `e_rlwinm`, `e_b`/`e_bl`/`e_bc`) wired to automatic `context=1` decoding.
   - **Renesas RH850 / V850E2** (`Architecture::Rh850`, `crates/zeus-arch/specs/rh850.slaspec`): Full little-endian 16/32-bit ISA with `gp`/`tp`/`ep` (`r4`/`r5`/`r30`), `sld.*`/`sst.*`, `bcond`, `ld.*`/`st.*`, `movhi`/`movea`/`addi`, `jr`/`jarl`/`jmp`, and `rh850_prepare`/`rh850_dispose` stack-frame pcodeops in `ZirEmulator`.
2. **Hostile ECU Flash Containers & TriCore Flash Mirroring (`crates/zeus-formats/src/ecu_flash.rs`, `#![forbid(unsafe_code)]`)**:
   - Ford/Volvo `.vbf` parser (ASCII header + CRC-16 CCITT block checks + CRC-32 `file_checksum` + zlib/DEFLATE and pure-Rust LZSS decompression).
   - VAG `.sgo` and ASAM `.odx-f` flash container loaders integrated into `binary::parse` and `has_native_header`.
   - AURIX TC2xx/TC3xx `BMHD` (`0xB359` + CRC-32 & complement checks) and `UCB_DBG` lock-state scanner + automatic `0x8000_0000` ↔ `0xA000_0000` cached/uncached PFlash mirroring (`BankController::TriCoreOvc`).
3. **Pure-Rust Automotive Bus Forensics & Unknown-Frame RE (`crates/zeus-firmware/src/automotive/`, `#![forbid(unsafe_code)]`)**:
   - **Databases**: `DBC` (Intel + Motorola sawtooth signal decoding + `VAL_` + `CM_` + multiplexers), `ARXML`, `ODX` / `PDX` (pure-Rust ZIP + `flate2` DEFLATE) / `CDD`, and `A2L` (`parse_a2l` + `synthesize_a2l`).
   - **Captures**: `ASC`, `BLF` (zlib `OBJ_LOG_CONTAINER`), `MF4` (`##DT` / zlib `##DZ`), `CSV`, `candump .log`, Peak `.trc`, and Automotive Ethernet `PCAP`/`PCAPNG` (`DoIP` ISO 13400 + `SOME/IP`), with ISO-TP (`ISO 15765-2`) multi-frame reassembly and UDS (`ISO 14229`) request/response pairing.
   - **Automated Frame RE**: Byte/bit Shannon entropy, rolling-counter detection (`mod 15/16/256`), `XOR8`/`SUM8`/`CRC-8` (`SAE J1850 0x1D`, `AUTOSAR H2F 0x2F`, `0x07`) + DataID recovery, `CRC-16 CCITT`, AUTOSAR E2E vs. SecOC CMAC separation, multiplexer discovery, and differential capture diffing (`diff_captures`).
4. **ECU Static Firmware Engine, Bus-to-Firmware Correlator & 40th MCP Tool (`crates/zeus-analysis/src/ecu.rs`, `crates/zeus-agent/src/ecu_tools.rs`, `#![forbid(unsafe_code)]`)**:
   - Multi-ISA SDA base-register & xref resolver (`TriCore` `a0/a1/a8/a9`, `PowerPcVle`/`PowerPc32` `r2/r13`, `Rh850` `r4/r5/r30`), blind 1D/2D calibration map + interpolation helper scanner, AUTOSAR `Dcm` (SID/DID/RID) + `CanIf` table recovery, crypto/CRC/SHA-256/BMHD/HSM-IPC/SCU-WDT marker scanner, bus-to-firmware correlator, CLI `zeus ecu ...`, and MCP tool `zeus_ecu` (including `verify_handler` Seed-Key ZIR emulation).

---

## 2. Phase N11 Verification Suites (`84` Total Host Suites)

| Suite | Target & Scenario | Verified Outputs | Wall (s) | Peak RSS (MiB) |
|---|---|---|---:|---:|
| [`verify_n11_ecu_isas_and_flash.py`](../benchmarks/n11/verify_n11_ecu_isas_and_flash.py) | Ford `.vbf` (zlib TriCore + `TC3xx BMHD0` + `UCB_DBG` + `0xA000_0200` mirror), `PowerPcVle` `.s19` (`r13` SDA + `se_*`/`e_*`), `Rh850` `.hex` (`prepare`/`gp`/`dispose`) | `100%` SDA bases/xrefs, `0` unlifted steps across all 3 ISAs (`0x1337C0DE`, `42`, `42`) | `0.013`–`1.046` | `15.00` max (`12.72` / `14.02` / `15.00` / `13.23`) |
| [`verify_n11_bus_forensics_and_frame_re.py`](../benchmarks/n11/verify_n11_bus_forensics_and_frame_re.py) | `DBC`+`PDX`+zlib `BLF`, `ARXML`+`MF4`, `PCAPNG` (`DoIP`+`SOME/IP`), and `ASC` Unknown-Frame RE + Baseline/Action Diff | E2E `CRC8_SAE_J1850` (`DataID=0x00A5`) vs. `SecOC` separated, Mux `selector=0`, new ID `0x400`, mutated `[2,3]` | `0.009`–`0.017` | `9.22` max (`9.22` / `8.84` / `8.62` / `9.00`) |
| [`verify_n11_bus_to_firmware_correlation.py`](../benchmarks/n11/verify_n11_bus_to_firmware_correlation.py) | Stripped TriCore ECU (`BMHD0`, `a0` SDA, `6x6`+`8`-pt maps, `Dcm` 4 SID/3 DID/2 RID, `CanIf` 3 routes, `CRC8` table, `AES_SBOX`, `SHA256_IV`, HSM MMIO) + `.asc`/`.dbc`/`.odx` via MCP `zeus_ecu` & `zeus_export_c` | `40` MCP tools, `2` maps + `.a2l` synthesized, `100%` `Dcm`/`CanIf`/`CRC8` correlation, `2/2` `0x27` vectors (`0` unlifted), `compile_ok=True` | `0.172` | `42.64` |

### Regression Suites Re-Verified After N11 Changes

| Suite | Observed Output | Time (s) | Peak RSS (MiB) |
|---|---|---:|---:|
| [`verify_n10_x86_64_and_mcp_export.py`](../benchmarks/n10/verify_n10_x86_64_and_mcp_export.py) | `x64=26/26` (`0.16s`), `mcp_tools=39`, `mcp_compile_ok=True`, `mcp_parity=10/10` (`0.27s`) | `0.16` / `0.27` | `42.6` / `42.8` |
| [`verify_n9_calculator_roundtrip.py`](../benchmarks/n9/verify_n9_calculator_roundtrip.py) | `12` decompiled functions, `456` SSA lines, `60/60` eval + `4/4` sessions | `0.011` overview / `0.035` decompile_all | `19.48` |

---

## 3. Honest Limitations & Scope Boundaries

- **Encrypted / proprietary OEM flash wrappers**: `.frf`/encrypted `.sgo` payloads wrapped in OEM-specific AES/symmetric container keys are not decrypted unless unwrapped or supplied with raw/plain segments; `.vbf` (`0x00`/`0x10`/`0x11`), plain/XOR `.sgo`, `.odx-f`, Intel HEX, and Motorola S-Record are handled natively.
- **8-bit CRC DataID equivalence**: Over GF(2), a 2-byte constant trailing `DataID` `[hi, lo]` for 8-bit CRCs (`CRC-8`) belongs to an algebraic coset `T[hi] ^ lo` where any pair in the coset yields identical CRC values on all frames; `frame_re` recovers a verified canonical `DataID` from that coset that reproduces 100% of observed frame CRCs.
- **HSM-delegated `0x27` / `SecOC` keys**: Keys stored inside isolated HSM flash or hardware-fused SHE/HSM key slots cannot be extracted from host TriCore PFlash alone; `zeus_ecu` flags HSM IPC mailbox MMIO boundaries (`0xF004_0000..0xF004_0FFF`) explicitly.
