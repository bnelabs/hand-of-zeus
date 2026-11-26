# Credits

Hand of Zeus (HoZ) is released under the [MIT License](LICENSE) and built from a 100% pure-Rust stack with zero external runtime binaries or C disassembly libraries.

## Built-in Samples

- `demo/signal-survey`: Arm64 Mach-O demonstration binary compiled from the accompanying `demo/signal-survey.c` source.
- Synthetic Cortex-M / U-Boot / gzip firmware sample generated inside `zeus-analysis`.

## Open-Source Rust Crates

- **UI & Desktop Shell:** `eframe`, `egui`, `winit`, `rfd`, `image`, `objc2` / `objc2-app-kit` / `objc2-foundation`
- **File I/O, Persistence & Concurrency:** `memmap2`, `rustix`, `tempfile`, `redb`, `rayon`, `serde`, `serde_json`, `sha2`
- **Pure-Rust Disassemblers & Assemblers:** `iced-x86` (x86/x86-64), `disarm64` (ARM64), `yaxpeax-arm` & `yaxpeax-arch` (ARM/Thumb2), `raki` (RISC-V 32/64), `yaxpeax-mips` (MIPS32/64), `yaxpeax-avr` (AVR)
- **Debug Info & Symbol Demangling:** `gimli` (DWARF), `pdb` (Windows PDB), `cpp_demangle`, `rustc-demangle`, `msvc-demangler`
- **Pattern Scanning & Firmware Unpacking:** `yara-x`, `aho-corasick`, `memchr`, `crc32fast`, `flate2`, `lzma-rs`, `ruzstd`, `bzip2-rs`, `lz4_flex`, `backhand` (pure-Rust SquashFS), `roxmltree`
- **Embedded Scripting & Sandboxed Plugins:** `rhai`, `wasmi`, `wat`
