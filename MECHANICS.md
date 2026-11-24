# Hand of Zeus Architecture & Analysis Behavior

Hand of Zeus is structured as a modular pure-Rust workspace (`crates/zeus-*` + `binaries/zeus`) with zero external runtime tools or C disassembly libraries. Binary files are opened read-only and backed by SHA-256 digests and exact `AddressSpace` / `Layout` file-offset mappings. Projects save annotations, active mappings, patches, and type libraries transactionally in `.zeusdb` (`redb`) alongside backward-compatible `.zeus.json` import/export.

## Executable Loaders & Disassembly

- **Formats (`zeus-formats`):** Parses Mach-O (including thin/fat slices, function starts, chained/fixup symbols, and embedded DWARF), ELF (sections, program segments, symbols, `.eh_frame` FDEs, and DWARF), Windows PE (COFF/Optional headers, sections, exports, imports, `.pdata` `RUNTIME_FUNCTION` entries, TLS callbacks, and external PDB debug info), Android DEX, .NET CLR metadata, WebAssembly, ZIP/APK/AAB/IPA, and Electron ASAR.
- **Demangling & Debug Info:** Demangles Itanium C++, Rust v0/legacy, and MSVC symbols using pure-Rust decoders and extracts DWARF (`gimli`) and PDB (`pdb`) symbols/types.
- **10-ISA Pure-Rust Disassembler & Encoder (`zeus-arch`):** Decodes and encodes machine instructions purely in Rust:
  - **x86 / x86-64:** `iced-x86` decoder + assembler (`assemble_line`).
  - **ARM64:** `disarm64` decoder (with canonical alias normalization) + direct encoder.
  - **ARM / Thumb2:** `yaxpeax-arm` decoder (with PC-relative Thumb/ARM arithmetic) + encoder.
  - **RISC-V 32 / 64:** `raki` decoder + encoder.
  - **MIPS 32 / 64 & AVR:** `yaxpeax-mips` and `yaxpeax-avr` decoders.
- **Parallel Static Engine (`zeus-analysis`):** Uses `rayon` work-stealing across executable sections (up to 4,000,000 instructions), discovers functions from symbols, entries, unwind tables, and direct calls, detects non-returning callees, builds control-flow graphs, cross-references, and shortest call paths, fingerprints languages/compilers/packers/mitigations, scans bundled or custom **YARA-X** rules (`yara-x`), matches masked `.zsig` signatures, and diffs binaries structurally via multi-pass **BinDiff** (`bindiff`).

## Zeus IR (ZIR), Types & Decompilers

- **ZIR (`zeus-ir`):** Architecture-neutral register/stack/RAM/temp bitvector IR with Cooper–Harvey–Kennedy dominator trees, Cytron minimal SSA ($\phi$-node) conversion, canonical sub-register aliasing, constant folding, algebraic identities, copy/constant propagation, and dead-code elimination.
- **Type System (`zeus-types`):** Parses C `struct`, `union`, `enum`, `typedef`, and function prototype declarations, computes ABI alignments/offsets across SysV AMD64, Win64, AAPCS64, AAPCS32, RISC-V LP64, and x86 conventions, and imports DWARF/PDB types.
- **Decompilers (`zeus-decompiler`):** Provides both the fast direct pseudocode translator (`decompile`) and the multi-stage SSA + structured control-flow decompiler (`decompile_ssa`) with ABI parameter mapping and source-address line provenance.

## Firmware & Binary Forensics (`zeus-firmware`)

- Validates region headers across U-Boot, UEFI firmware volumes, SquashFS 4.0, Flattened Device Tree (DTB v17), gzip, XZ/LZMA, Zstd, BZip2, LZ4, CPIO `newc`, TAR (`ustar`), GPT/MBR, RomFS, Android Boot/Sparse, embedded native executables, and Cortex-M Thumb vector tables.
- Unpacks nested firmware images recursively (`extract_recursive`) purely in Rust (`flate2`, `lzma-rs`, `ruzstd`, `bzip2-rs`, `lz4_flex`, `backhand` without C codecs) with SHA-256 deduplication and size/depth guards.
- Decompiles DTB blobs to DTS text, parses ARM CMSIS-SVD peripheral XML files (`roxmltree`), triages hardcoded secrets/keys/hashes/URLs (`triage_bytes`), and computes Shannon entropy, Chi-square uniformity, and 2D Hilbert binary curve maps.

## Emulation, Taint, Live Debugging & Scripting

- **ZIR Virtual Machine (`zeus-dynamic::emu`):** Cross-architecture ZIR execution over a CoW `AddressSpace` overlay supporting step budgets, breakpoints, call stubs, indirect target observation, deterministic checkpoints/rewind, and decrypted string extraction.
- **Taint & Interval Analysis (`zeus-dynamic::taint`):** Tracks taint labels from registers/stack to memory writes, calls, indirect transfers, branches, and returns, and checks bitvector intervals for opaque predicates.
- **GDB RSP Client (`zeus-dynamic::gdb_rsp`):** Pure-Rust TCP GDB Remote Serial Protocol client with packet checksums, RLE decoding, NoAck mode, register/memory access, breakpoints/watchpoints, and execution control alongside runtime trace overlays (`TraceOverlay`).
- **Embedded Scripting (`zeus-script`):** Sandboxed `rhai` script automation (`ZeusScript`) and fuel-metered `wasmi` WebAssembly plugins (`WasmPlugin`), runnable headless via `zeus run` or MCP `zeus_script`.
