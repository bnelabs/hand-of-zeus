<p align="center"><img src="assets/hoz-monogram.jpg" alt="HoZ — Hand of Zeus" width="220"></p>

# Credits

*Written in shadow; read in the light.*

Hand of Zeus (HoZ) is released under the [MIT + No Capture License (MITNC-1.1)](LICENSE) (source-available) and built in Rust without external disassembly binaries or C disassembly libraries.

## Built-in Samples

- `demo/signal-survey`: Arm64 Mach-O demonstration binary compiled from the accompanying `demo/signal-survey.c` source.
- Synthetic Cortex-M / U-Boot / gzip firmware sample generated inside `zeus-analysis`.

## Open-Source Rust Crates

- **UI & Desktop Shell:** `eframe`, `egui`, `winit`, `rfd`, `image`, `objc2` / `objc2-app-kit` / `objc2-foundation`
- **File I/O, Persistence & Concurrency:** `memmap2`, `rustix`, `tempfile`, `redb`, `rayon`, `serde`, `serde_json`, `sha2`
- **Disassemblers & Assemblers:** `iced-x86` (x86/x86-64), `disarm64` (ARM64), `yaxpeax-arm` & `yaxpeax-arch` (ARM/Thumb2), `raki` (RISC-V 32/64), plus in-tree decoders for MIPS32/64, AVR, Hexagon, Xtensa, and Wasm 2.0
- **Debug Info & Symbol Demangling:** `gimli` (DWARF), `pdb` (Windows PDB), `cpp_demangle`, `rustc-demangle`, `msvc-demangler`
- **Pattern Scanning & Firmware Unpacking:** `yara-x` (opt-in `--features yara`), `aho-corasick`, `memchr`, `crc32fast`, `flate2`, `lzma-rs`, `ruzstd`, `bzip2-rs`, `lz4_flex`, `backhand` (SquashFS), `roxmltree`
- **Embedded Scripting & Sandboxed Plugins:** `rhai`, `wasmi`, `wat`

## Embedded Type Library Shards

Generated reproducibly via `scripts/build_embedded_type_shards.py` from permissive and public-specification sources only, compressed into import- and content-scoped `.ztsh.zlib` shards under `crates/zeus-types/data/shards/`:

- **Windows API (`win32_core`, `win32_gui`):** [`marlersoft/win32json`](https://github.com/marlersoft/win32json) (pinned commit `071df4995290b72320010ecfc2fca51946b5c6b4`, MIT License)
- **OpenSSL (`openssl`):** OpenSSL `3.5.5` public headers (`/usr/include/openssl`, Apache-2.0 License)
- **POSIX / libc (`posix_libc`):** POSIX.1-2017, ISO C11, musl, and BSD public specifications (MIT / BSD-2-Clause)
- **Common C Libraries (`common_c_libs`):** `zlib.h` (zlib License), `zstd.h` (BSD-3-Clause), `sqlite3` core API (Public Domain), `libcurl` core API (MIT License)
- **IoT & RTOS (`iot_rtos`):** FreeRTOS public headers (MIT License), Zephyr (Apache-2.0), lwIP (BSD-3-Clause), mbedTLS (Apache-2.0), ESP-IDF (Apache-2.0), STM32 CMSIS (BSD-3-Clause), and GlobalPlatform TEE Internal Core API public specification
- **Telecom & Embedded Networking (`telco_net`):** OpenWrt `libubus`/`libubox`/`libuci` clean-room signatures, Dropbear (MIT License), hostapd (BSD-3-Clause), and 3GPP TS 35.205 / TS 35.201 / TS 35.215 / TS 35.221 public specifications
- **Automotive ECU & SDV (`auto_ecu`):** AUTOSAR Classic/Adaptive public specifications, ISO 14229 (UDS), ISO 13400 (DoIP), SOME/IP, and QNX Neutrino public POSIX/IPC interfaces
- **macOS SDK (`macos_sdk`):** Public Darwin / libSystem / CoreFoundation / Security / CommonCrypto / libdispatch interfaces
