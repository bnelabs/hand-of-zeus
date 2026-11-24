# Hand of Zeus (HoZ)

Hand of Zeus (HoZ) is a **100% self-contained, pure-Rust reverse-engineering suite** (`MIT` license) with zero external C libraries and zero external runtime tools. It combines static disassembly, an SSA decompiler, recursive firmware forensics, copy-on-write patching, structural BinDiff, a ZIR virtual machine & taint analyzer, embedded Rhai/WebAssembly scripting, a desktop workstation (`egui`), CLI reporting, and an autonomous MCP server in a single binary.

Select **Open file** or drop a binary, firmware image, package, or saved project (`.zeusdb` or `.zeus.json`) into the window. The **File** menu includes built-in executable and firmware samples.

**Overview** shows file identity, language/compiler/packer/mitigation fingerprints, and analysis totals. Use **Search workspace** (`⌘K` or `Ctrl+K`) to jump to a function, symbol, string, note, address, or command (for example `offset 0x40`). Use the top **Navigation Band** to scrub across sections and bookmarks, toggle **Dark/Light** themes or **Split Assembly + Pseudocode** mode from **View**, and switch between **HoZ**, **IDA**, and **Ghidra** keymaps.

## Inspect firmware (Binwalk++ Forensics)

Choose **Inspect firmware** to scan an image and compute Shannon entropy and Chi-square uniformity:

- **Validated region scanning:** U-Boot, UEFI Firmware Volumes (`_FVH`), SquashFS (gzip, LZ4, XZ, LZMA, Zstd in pure Rust), Flattened Device Tree (DTB), gzip, XZ/LZMA, Zstd, BZip2, LZ4, CPIO `newc`, RomFS, Android Boot/Sparse, embedded ELF/PE/Mach-O, and Cortex-M Thumb vector hints.
- **Recursive Matryoshka extraction & decompression:** Pure-Rust unpacking of SquashFS 4.0 (BE & LE), CPIO, TAR, FAT12/16/32, EXT2/3/4, UEFI PI FFS, GPT/MBR, and compressed streams with SHA-256 cycle detection and zip-bomb budget guards.
- **Embedded metadata & secret triage:** Spec-exact DTB-to-DTS decompilation, ARM CMSIS-SVD peripheral register parsing, secret/credential/key scanning, and **2D Hilbert space-filling curve maps** in **Analysis → Firmware & Forensics**.

## Disassembly, SSA Decompiler & Types

Open Mach-O (including debug info/unwind metadata), ELF (`.eh_frame` + DWARF), Windows PE (`.pdata`, exports/imports, TLS callbacks, PDB), or raw machine code across **10 pure-Rust architectures**: **ARM64, ARM, Thumb, x86, x86-64, RISC-V 32/64, MIPS32/64, and AVR**, with C++/Rust/MSVC symbol demangling, byte-proportional section decode budgets, and switch jump-table recovery.

- Choose **Pseudocode** (`F5`) to decompile functions. Switch between the fast direct decompiler and the **ZIR SSA Decompiler** (**Analysis → Use ZIR SSA Decompiler**) which lifts machine instructions (including conditional selects and pre/post-indexed memory addressing) to Zeus IR, builds minimal SSA ($\phi$-nodes), folds same-block pure expressions, resolves ABI call arguments and `TypeLibrary` struct field dereferences, and structures `if`/`else`/`while`/`switch` blocks.
- Open **Analysis → Types & C Header Editor** to parse C structs, unions, enums, typedefs, and prototypes, compute ABI layouts, and apply parameter/type signatures directly to SSA pseudocode.
- Open **Analysis → Emulation & Taint**, **Script Console**, or **Binary Diffing** in the workstation UI alongside interactive **CFG Zoom** controls and runtime **Trace Overlays**, or run **Security, YARA-X & Forensics** (`yara-x`, `.zsig` signatures, secret triage, 2D Hilbert entropy maps).

## Patching, Structural BinDiff & Emulation

- **Non-Destructive Patching & In-Place Assembler:** Open **Analysis → Patch Manager & Assembler** to assemble x86/x86-64 (`push`/`pop`/`add`/`sub`/`cmp`/`test`/`jcc`+), ARM64 (`add`/`sub`/`cmp`/`b.<cond>`/`cbz`/`cbnz`+), ARM/Thumb/RISC-V instructions or record NOP/hex patches into a copy-on-write `PatchLayer` persisted transactionally in `.zeusdb` with full Undo/Redo history (`⌘Z`/`⌘⇧Z`). Export patched binaries with Windows PE `CheckSum` and Mach-O SHA-256 `CS_CodeDirectory` ad-hoc re-signing.
- **Structural Binary Diffing (`zeus-analysis::bindiff` / `zeus_diff`):** Match functions across two binary revisions by symbol name, mnemonic hashes, CFG topology, and callee fingerprints with instruction-level diffing, alongside interactive UI comparison and raw byte-range comparison (**Analysis → Compare files**).
- **Pure-Rust Dynamic Engine (`zeus-dynamic`):** Execute lifted ZIR functions across any ISA inside `ZirEmulator` (with CoW RAM overlay, snapshots & time-travel rewind, API call stubs, and automated decrypted-string recovery), track source-to-sink dataflow via forward ZIR taint propagation and interval opaque-predicate detection, connect to QEMU/OpenOCD/`gdbserver` over **GDB RSP** (including `qXfer:features:read:target.xml`), or attach to local processes with explicit user consent (`mach2` on macOS, `nix` ptrace on Linux).

## Packages and bytecode

Open packages or bytecode in **Contents** to inspect ZIP, APK, AAB, IPA, Electron ASAR, Android DEX (classes & methods), .NET CLI metadata/tables, and WebAssembly sections/imports/exports with original file offsets.

## Terminal, Scripting, Reports & MCP Server

The `zeus` executable exposes the entire engine from the command line, scripts, and MCP:

```sh
# Inspect, compare revisions, or export automated triage reports
zeus inspect "/path/to/file"
zeus compare "/path/to/before" "/path/to/after"
zeus report --format sarif "/path/to/file"
zeus report --format markdown "/path/to/firmware.bin" --firmware

# Run embedded Rhai automation scripts or sandboxed Wasm/WAT plugins (zero external runtime)
zeus run script.rhai "/path/to/binary"
zeus run plugin.wat --func count_nops "/path/to/binary"

# Discover and invoke any of the built-in analysis tools as JSON
zeus tools
zeus tool zeus_decompile_ssa --args '{"location":"_main"}' "/path/to/binary"
zeus tool zeus_emulate --args '{"location":"decrypt_fn","registers":{"rdi":"0x500000"}}' "/path/to/binary"
```

To connect an AI assistant via MCP over stdio (`zeus --mcp`), open **Help → AI access settings…** and select **Copy MCP settings**, or launch directly:

```sh
zeus --mcp --output-dir "/path/to/findings" -- "/path/to/file-or-project"
```

Use `--project` for projects (`.zeusdb` or `.zeus.json`), `--file` to force binary mode on `.json`, or `--firmware` to scan as firmware. The MCP server exposes 21 tools (`zeus_overview`, `zeus_status`, `zeus_list`, `zeus_artifact`, `zeus_function`, `zeus_bytes`, `zeus_references`, `zeus_call_path`, `zeus_remap`, `zeus_note`, `zeus_yara`, `zeus_signatures`, `zeus_types`, `zeus_decompile_ssa`, `zeus_diff`, `zeus_firmware_extract`, `zeus_emulate`, `zeus_taint`, `zeus_patch`, `zeus_script`, plus `zeus_save_findings` when `--output-dir` is configured). Live process attachment requires explicit consent and binary exports stay non-destructive unless explicitly saved.

## Build

Requires only a modern **Rust** toolchain (`cargo build --release`) — **no external C libraries (`capstone` is no longer needed), Python, or runtime binaries** are required:

```sh
cargo test --workspace
cargo build --release -p zeus --bin zeus
```

On macOS, run `./package-macos.sh` to build the Finder bundle at `target/Hand of Zeus (HoZ).app`.

See [docs/UPGRADE_PLAN.md](docs/UPGRADE_PLAN.md), [MECHANICS.md](MECHANICS.md), and [CREDITS.md](CREDITS.md) for architecture details and dependency attributions.
