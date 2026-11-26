# Hand of Zeus (HoZ)

Hand of Zeus (HoZ) is a **100% self-contained, pure-Rust reverse-engineering suite** (`MIT` license) with zero external C libraries and zero external runtime tools. It combines static disassembly, an SSA decompiler, recursive firmware forensics, copy-on-write patching, structural BinDiff, a ZIR virtual machine & taint analyzer, embedded Rhai/WebAssembly scripting, a desktop workstation (`egui`), CLI reporting, and an autonomous MCP server in a single binary.

Select **Open file** or drop a binary, firmware image, package, or saved project (`.zeusdb` or `.zeus.json`) into the window. The **File** menu includes built-in executable and firmware samples.

**Overview** shows file identity, language/compiler/packer/mitigation fingerprints, and analysis totals. Use **Search workspace** (`⌘K` or `Ctrl+K`) to jump to a function, symbol, string, note, address, or command (for example `offset 0x40`). Use the top **Navigation Band** to scrub across sections and bookmarks, toggle **Dark/Light** themes or **Split Assembly + Pseudocode** mode from **View**, and switch between **HoZ**, **IDA**, and **Ghidra** keymaps.

## Inspect firmware (Binwalk++ Forensics)

Choose **Inspect firmware** to scan an image and compute Shannon entropy and Chi-square uniformity:

- **Validated region scanning:** U-Boot, UEFI Firmware Volumes (`_FVH`), SquashFS (gzip, LZ4, XZ, LZMA, Zstd in pure Rust), CramFS, JFFS2, UBI/UBIFS, RomFS, Android Boot/Sparse, Flattened Device Tree (DTB), gzip, XZ/LZMA, Zstd, BZip2, LZ4, CPIO `newc`, embedded ELF/PE/Mach-O, and Cortex-M Thumb vector hints.
- **Recursive Matryoshka extraction & decompression:** Pure-Rust unpacking of SquashFS 4.0 (BE & LE), CramFS, JFFS2 (zlib & rtime), RomFS, Android Boot Images/Sparse unsparsing, CPIO, TAR, FAT12/16/32, EXT2/3/4, UEFI PI FFS, GPT/MBR, and compressed streams with SHA-256 cycle detection and zip-bomb budget guards.
- **Embedded metadata & secret triage:** Spec-exact DTB-to-DTS decompilation, ARM CMSIS-SVD peripheral register parsing, secret/credential/key scanning, and **2D Hilbert space-filling curve maps** in **Analysis → Firmware & Forensics**.

## Disassembly, SSA Decompiler & Types

Open Mach-O (including `arm64e` PAC subtype, `DYLD_CHAINED_PTR_ARM64E` chained Objective-C classes/methods, `__eh_frame`, Swift metadata, and embedded DWARF), ELF (`.plt`/`.rela.plt`, `.eh_frame`, DWARF, and Go `gopclntab`), Windows PE (`.pdata`, exports/imports, TLS callbacks, companion `.pdb` auto-load & **File → Load PDB Symbols…**), or raw machine code across **10 pure-Rust architectures**: **ARM64, ARM, Thumb, x86, x86-64, RISC-V 32/64, MIPS32/64, and AVR**, with C++/Rust/MSVC symbol demangling, on-demand decoding beyond 4M instructions, interactive code/data/struct typing (`C`/`D`/`Shift+D`/`U`), xref-kind filters (`All`/`Calls`/`Branches`/`Data`), and switch jump-table recovery.

- Choose **Pseudocode** (`F5`) to decompile functions. The default **ZIR SSA Decompiler** lifts machine instructions (including IEEE-754 floating-point/SIMD, PAC/bitfields, memory-operand instructions, frame-pointer local stack addresses `&local_XX`, and conditional selects) to Zeus IR, builds minimal SSA, runs inter-procedural callee arity inference & Darwin ARM64 variadic argument folding, eliminates $\phi$-nodes into liveness-coalesced C variables with explicit declarations (`local_vars`), propagates constants and globals (`g_ADDR`/derefs), resolves built-in C/POSIX/Apple/Win32/Rust stdlib prototypes and `TypeLibrary` structs/unions/enums (imported from C headers, DWARF, or PDB), and structures `if`/`else`/`for`/`while`/`switch` blocks. Press `Y` to edit the C prototype or `L` (**Variables**) to rename and retype local variables (persisted in `.zeusdb`).
- Open **Analysis → Types & C Header Editor** to parse C structs, unions, enums, typedefs, and prototypes, compute ABI layouts, overlay structs/arrays onto addresses (`Shift+D`), and apply signatures directly to SSA pseudocode.
- Open **Analysis → Emulation & Taint**, **Script Console** (with mutable Rhai API: `rename`, `set_comment`, `set_bookmark`, `patch_bytes`, `patch_asm`, `define_types`, `create_function`), **Live Debugger (GDB RSP & OS)**, or background **Binary Diffing** in the workstation UI alongside interactive **CFG Zoom** controls and runtime **Trace Overlays**, or run **Security, YARA-X, FLIRT & Forensics** (`yara-x`, 70+ `.zsig` signatures, IDA FLIRT `.pat` matching with FLAIR CRC16-CCITT, secret triage, 2D Hilbert entropy maps).

## Patching, Structural BinDiff, Emulation & Live Debugging

- **Live Patch Overlay, Inline Hex Editor & In-Place Assembler:** Open **Analysis → Patch Manager & Assembler** (or edit hex bytes inline in the **Bytes** tab) to assemble x86/x86-64 (`push`/`pop`/`add`/`sub`/`and`/`or`/`xor`/`shl`/`shr`/`sar`/`lea`/`cmp`/`test`/`mov`/`jcc`/`int3`/`ud2`), ARM64 (`mov`/`movz`/`movk`/`ldr`/`str`/`and`/`orr`/`eor`/`lsl`/`lsr`/`add`/`sub`/`cmp`/`b`/`bl`/`b.<cond>`/`cbz`/`cbnz`/`ret`/`brk`), ARM/Thumb/RISC-V (`addi`/`jal`/`ret`) instructions or record NOP/hex patches into a copy-on-write `PatchLayer`. Changes immediately re-decode disassembly (using localized patch-window re-decoding on large sections `> 64 KiB`), mark patched rows (`[PATCHED]`), highlight patched hex bytes, invalidate CFG/pseudocode caches, persist transactionally in `.zeusdb` with full Undo/Redo history (`⌘Z`/`⌘⇧Z`), and export with Windows PE `CheckSum` and Mach-O SHA-256 `CS_CodeDirectory` ad-hoc re-signing.
- **Structural Binary Diffing (`zeus-analysis::bindiff` / `zeus_diff`):** Match functions across two binary revisions by symbol name, mnemonic hashes, CFG topology, and callee fingerprints with instruction-level diffing, alongside non-blocking background UI comparison and raw byte-range comparison (**Analysis → Compare files**).
- **Pure-Rust Dynamic Engine & Live Debugging (`zeus-dynamic`):** Execute inter-procedural ZIR functions (including IEEE-754 float ops) across any ISA inside `ZirEmulator` (with CoW RAM overlay, snapshots & time-travel rewind, built-in libc stubs, and automated decrypted-string recovery), track source-to-sink dataflow via forward ZIR taint propagation and interval opaque-predicate detection, connect to QEMU/OpenOCD/`gdbserver` over an asynchronous background **GDB RSP** worker (thread switching, stack unwind backtrace, watch expressions, non-blocking `0x03` interrupt, memory read/write, UI panel, `zeus debug gdb`, and `zeus_debug_gdb`), or attach/spawn local processes with explicit user consent (`mach2` task/exception ports, software breakpoints & single-step on macOS, `nix` ptrace on Linux).

## Packages and bytecode

Open packages or bytecode in **Contents** to inspect ZIP, APK, AAB, IPA, Electron ASAR, Android DEX (classes & methods), .NET CLI metadata/tables, and WebAssembly sections/imports/exports with original file offsets.

## Terminal, Scripting, Reports & MCP Server

The `zeus` executable exposes the entire engine from the command line, scripts, and MCP:

```sh
# Inspect, inspect runtime metadata, compare revisions, or export automated triage reports
zeus inspect "/path/to/file"
zeus metadata "/path/to/binary"
zeus compare "/path/to/before" "/path/to/after"
zeus report --format sarif "/path/to/file"
zeus report --format markdown "/path/to/firmware.bin" --firmware
zeus debug info
zeus debug gdb 127.0.0.1:1234 --regs --mem 0x1000:64

# Build an indexed project, then reopen and query it
zeus index --output "/path/to/new.zeusdb" "/path/to/binary"
zeus inspect --project "/path/to/new.zeusdb"
zeus tool zeus_list --args '{"kind":"types"}' --project "/path/to/new.zeusdb"

# Run embedded Rhai automation scripts or sandboxed Wasm/WAT plugins (zero external runtime)
zeus run script.rhai "/path/to/binary"
zeus run plugin.wat --func count_nops "/path/to/binary"

# Discover and invoke any of the built-in analysis tools as JSON
zeus tools
zeus tool zeus_decompile_ssa --args '{"location":"_main","memory_page":{"limit":16}}' "/path/to/binary"
zeus tool zeus_decompile_ssa --args '{"location":"_main","hir_page":{"limit":16},"expression_page":{"limit":16}}' "/path/to/binary"
zeus tool zeus_decompile_ssa_batch --args '{"locations":["_main","_helper"]}' "/path/to/binary"
zeus tool zeus_emulate --args '{"location":"decrypt_fn","registers":{"rdi":"0x500000"}}' "/path/to/binary"
```

Use `zeus_types` with `save_pack` to write a local, versioned type and prototype pack. Pass the pack path as `type_pack` to `zeus_decompile_ssa` or use `load_pack` in an MCP session. Exact code fingerprints can transfer an eligible prototype after a function is renamed or stripped. [Pack commands and target checks](docs/ROADMAP_M9_M16.md#versioned-type-packs)

`zeus_decompile_ssa` accepts `exception_page` for source-mapped Mach-O and Windows x64 C and C++ exception scopes. The same option on `zeus_emulate` shows modeled Win64 software-exception dispatch. Use `zeus_decompile_ssa_batch` to request pseudocode for up to 16 named or addressed functions in one call. [M10 comparison and verification](docs/M10_COMPARISON.md)

To connect an AI assistant via MCP over stdio (`zeus --mcp`), open **Help → AI access settings…** and select **Copy MCP settings**, or launch directly:

```sh
zeus --mcp --output-dir "/path/to/findings" -- "/path/to/file-or-project"
```

Use `--project` for projects (`.zeusdb` or `.zeus.json`), `--file` to force binary mode on `.json`, or `--firmware` to scan as firmware. The MCP server exposes 24 tools (`zeus_overview`, `zeus_status`, `zeus_list`, `zeus_artifact`, `zeus_function`, `zeus_bytes`, `zeus_references`, `zeus_call_path`, `zeus_remap`, `zeus_note`, `zeus_yara`, `zeus_signatures`, `zeus_types`, `zeus_decompile_ssa`, `zeus_decompile_ssa_batch`, `zeus_diff`, `zeus_firmware_extract`, `zeus_emulate`, `zeus_taint`, `zeus_patch`, `zeus_script`, `zeus_metadata`, `zeus_debug_info`, `zeus_debug_gdb`, plus `zeus_save_findings` when `--output-dir` is configured). Live process attachment requires explicit consent and binary exports stay non-destructive unless explicitly saved.

## Build

Requires only a modern **Rust** toolchain (`cargo build --release`) — **no external C libraries (`capstone` is no longer needed), Python, or runtime binaries** are required:

```sh
cargo test --workspace
cargo build --release -p zeus --bin zeus
```

For MCP or command-line use on a machine without desktop libraries, build
`cargo build --release -p zeus --bin zeus-headless --no-default-features`.
`zeus-headless --mcp` serves the same tools and evidence as `zeus --mcp`.

On macOS, run `./package-macos.sh` to build the Finder bundle at
`target/Hand of Zeus (HoZ).app`. The bundle includes the headless executable
for the MCP configuration copied from the desktop.

See the [M9–M16 roadmap](docs/ROADMAP_M9_M16.md), [initial upgrade plan](docs/UPGRADE_PLAN.md), [architecture](MECHANICS.md), and [dependency credits](CREDITS.md).
