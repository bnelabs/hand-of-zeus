<p align="center"><img src="assets/hoz-monogram.jpg" alt="HoZ — Hand of Zeus" width="240"></p>

# Changelog

Notable changes to **Hand of Zeus (`HoZ`)** are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.5.6] - 2026-12-28

Full function discovery by default in `zeus sweep`, deeper C11 decompiler lowering and cast reduction, higher differential-verification accuracy, faster parallel indexing and sweeps, and desktop workstation UI polish.

### Added
- **Opt-in seed-only sweep (`--lazy`):** Added `--lazy` to `zeus sweep` and `zeus-headless sweep` for fast entry/seed-only sweeps when full discovery is not required.
- **Desktop launch flags:** Added `--theme dark|light` and `--view code|graph|pseudocode|bytes|overview|firmware|palette|update` to `zeus` for reproducible workspace launch and screenshot capture.
- **Provenance walkthrough:** Added a Rust walkthrough documenting per-instruction provenance (`Fate`) in [docs/articles/per-instruction-provenance.md](docs/articles/per-instruction-provenance.md).

### Changed
- **Full function discovery by default in `zeus sweep`:** Direct sweeps on stripped ELF PIE (`ET_DYN`) and other executables now run full function discovery automatically instead of sweeping only entry/seed functions.
- **Cleaner C11 output & cast reduction:** Propagated standard-library string parameter types (`char *`, `const char *`, `char **`), folded register-held and cold-fallthrough stack canaries, isolated caller heap-struct synthesis from callee allocator wrappers, elided redundant array-decay, narrowing, and shift casts, and safely inlined short printable ASCII `.rodata` string literals.
- **Faster indexing & parallel sweep throughput:** Switched compact project indexing to a streaming single-transaction bulk writer, moved interprocedural summary analysis to work-stealing scheduling, cached control-flow cleanup indices, and added post-HIR fast paths while keeping peak memory bounded on desktop and embedded targets.
- **Desktop workstation chrome & theme tokens:** Compacted the top menu bar, document header, workspace tabs, and status bar with unified button heights, consolidated dark and light semantic palette tokens across panels and visualizations, and refined Command Palette row alignment and Software Update modal padding.

### Fixed
- **Decompiler lowering fidelity:** Wired `x86` string-instruction (`rep stos*`) operands and stack buffers into `memset` lowering, resolved constant-register Linux `x86_64` and `ARM64` syscalls with typed arguments, folded `x86` decrement-flag predicates into plain C comparisons, and explicitly marked functions with unresolved live-in registers as `partial`.
- **Differential verification (`zeus certify`) accuracy:** Preserved scaled pointer steps, propagated `void` callee signatures, sized escaped stack buffers, and hardened array-lvalue globals to eliminate C11 compilation and semantic-equivalence mismatches.
- **UTF-8 safety on non-ASCII string literals:** Fixed character-boundary slicing in post-HIR identifier and string-literal helpers on binaries containing multi-byte UTF-8 data.
- **Desktop layout & dock synchronization:** Replaced the overflowing single-row Pseudocode pane header with a non-colliding title and wrapped action toolbar (resolving header overlap and left-edge code clipping), synchronized top workspace tabs with dock pane focus and full-canvas views (`Overview`, `Notes`, `Segments`, `Firmware`, `Contents`), and replaced unsupported arrow glyphs in the Command Palette footer.

---

## [0.5.5] - 2026-12-27

Added opt-in, SHA-256-verified self-update support for CLI and desktop UI with no background network calls.

### Added
- **CLI self-updater:** Added `zeus update` and `zeus-headless update` with `--check`, `--yes`/`-y`, `--force`, `--source auto|github|gitlab`, and `--json`.
- **Desktop GUI update dialog:** Added **Help → Check for Updates…** and a Command Palette entry running checks and downloads on a background worker, with mirror selection (`Auto` / `GitHub` / `GitLab`), scrollable release notes, and copyable install commands for system packages.
- **Verified transport & mirror fallback:** Added `zeus_core::updater` with OS-native HTTPS tools (`curl` / `fetch` / `wget` on Unix, `curl.exe` / PowerShell on Windows), strict HTTPS host allowlisting, automatic GitHub → GitLab fallback, mandatory `SHA256SUMS.txt` verification, and atomic executable replacement for portable installs (zero new third-party dependencies).

---

## [0.5.4.1] - 2026-12-27

Patch release addressing macOS bundle opening, desktop drag-and-drop, and UI color palette issues.

### Added
- **macOS bundle resolution:** Opening or dragging `.app`, `.framework`, `.kext`, `.xpc`, `.appex`, `.bundle`, `.plugin`, `.saver`, `.qlgenerator`, `.prefpane`, `.driver`, `.dext`, and `.systemextension` directories now resolves the inner executable from `Info.plist` (`CFBundleExecutable`, XML and `bplist00`) with stem and Mach-O magic fallback scanning and path-traversal checks.
- **Drag-and-drop overlay:** Hovering a file over the desktop window now displays a foreground drop-zone overlay.

### Changed
- **Desktop theme & chrome:** Switched default theme to dark mode with neutral obsidian/graphite surfaces and steel-blue accents (plus a slate/cobalt light palette), locked `egui::ThemePreference` to the selected app theme to prevent OS dark-mode mismatches, and tightened top toolbar and tab bar heights.
- **Crate version metadata:** `Cargo.toml` uses `0.5.4+1` (3-part SemVer with build metadata); release tags, installers, and packages use `v0.5.4.1` / `0.5.4.1`.

### Fixed
- **Viewport drag-and-drop:** Explicitly enabled `.with_drag_and_drop(true)` on the desktop window viewport.
- **Windows post-install drag-and-drop:** Updated the NSIS installer finish page to launch `zeus.exe` through `explorer.exe` so Explorer drag-and-drop is not blocked by installer elevation (UIPI).

---

## [0.5.4] - 2026-12-26

Initial public release of Hand of Zeus (`HoZ`): a source-available, self-contained reverse-engineering toolkit covering static analysis, SSA-based C11 decompilation, firmware and protocol inspection, managed-code recovery, bounded emulation and differential verification, desktop UI, and MCP integration.

### Highlights
- **Multi-ISA static analysis & C11 decompilation:** Native decoders and SSA-to-C11 decompilation for `x86`, `x86_64`, `i386` (PIC GOT jump tables, x87 FP), `ARM64` (`arm64e`), `ARMv7`/`Thumb-2` (`IT`-block structuring, flag propagation, extended Thumb-2 lifting), `RISC-V 32/64` (`Zicond`/`Zbb`/`Zba`), `MIPS32/64` (incl. MIPS16e and `$gp`-relative GOT resolution), `AVR`, `Hexagon` (`QDSP6`), `Xtensa` (ESP32 family mask-ROM tables and flash auto-selection), UEFI/PE32+, and WebAssembly 1.0/2.0, plus built-in and external SLEIGH `.slaspec`/`.sla` support.
- **Explicit provenance & differential verification (`zeus certify`):** Functions report `partial` when opaque instructions, unaccounted bytes, capped bodies, or unresolved indirect branches remain. Independent oracles cover Linux `ET_DYN`/PIE (`--unsafe-host-exec`), QEMU user-mode (`ARM32`/`Thumb-2`, static-PIE, `MIPS`), and sandboxed `wasmi` for WebAssembly; built-in ZIR emulator results are reported separately as `tentative_zir_agrees`.
- **Deobfuscation & unpacking:** E-graph MBA simplification, bounded `<= 64`-bit CDCL SMT (+ optional external `z3`), OLLVM CFF/BCF unflattening, trace-guided VM devirtualization, PE64/PE32 W^X unpacking with header expansion and on-disk `.idata2` rebuild, and Win64 unpacker stub handling.
- **Firmware, IoT & ICS dissection:** Recursive unpackers (`SquashFS`, `UBIFS`, `LittleFS v2`, `YAFFS2`, `ext2–4`, `cpio`, `uImage`, `FIT`, `UF2`, `ESP32` NVS) and validated stream carving; Cortex-M vector-table and Thumb discovery; external `FreeRTOS`/`Zephyr`/`ESP32` `.zsigpack` packs; and dissectors for `BLE`, `Zigbee`, `MQTT`, `CoAP` (incl. CBOR), `Modbus`, `6LoWPAN` (reassembly & HC1/IPHC/NHC), key-assisted `Matter` (AES-128-CCM/HKDF/TLV), `BACnet` ASN.1, `DNP3` (CRC/CROB), and `S7comm` (COTP/SZL).
- **Automotive ECU, telecom & TEE:** DBC/ARXML per-frame CAN signal decoding, AUTOSAR Classic/Adaptive triage, ODX/PDX/CDD and `VBF`/`ODX-F` containers, calibration maps and A2L migration, 3GPP NAS/RRC/NGAP/S1AP/GTP/Diameter/SIP/SS7 header and signaling dissectors, OP-TEE/Secure Boot inspection, GlobalPlatform/JCDK 3.0.x JavaCard `.cap` (`Debug.cap` support), and UICC APDU trace auditing.
- **Apple, mobile & managed targets:** Swift 5/6 demangling and reflection, ObjC ARC folding and block recovery, bounded streaming `dyld_shared_cache` indexing, Android APK/DEX/OAT/Kotlin/JNI analysis, and .NET CIL/R2R/NativeAOT/IL2CPP recovery.
- **Desktop UI, plugins, sync & MCP:** Native `egui` workstation (`zeus`), headless CLI and MCP stdio/HTTP server (`zeus-headless`, `43` tools / `44` with `--output-dir`, default `18`-tool `core` profile), P-256-signed Rhai/Wasm/IPC plugins, standalone `zeus-stub` debug agent, and encrypted (`ZENC`) CRDT `zeus-sync`.
- **Binary footprint:** `zeus-headless` (`--no-default-features`) is `37,041,104 B` (`35.33 MiB`), with companion binaries `zeus-sync` (`972,632 B`) and `zeus-stub` (`704,920 B`), keeping signature and type packs external.
