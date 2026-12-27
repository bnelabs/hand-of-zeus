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
