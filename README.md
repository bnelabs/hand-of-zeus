# Hand of Zeus (HoZ)

Hand of Zeus is a desktop workspace for inspecting executables, firmware images, packages, and bytecode. Select **Open file** or drop a file or saved project into the window. The **File** menu includes executable and firmware samples. These analysis tools run inside the app.

**Overview** shows the file identity, fingerprint, and analysis totals. Use **Search workspace** (⌘K or Ctrl+K) to find a function, symbol, string, note, address, or command. Enter an offset such as `offset 0x40` to open the original bytes directly.

## Inspect firmware

Choose **Inspect firmware** to scan the whole file. Select a region in the list or in the strip below the entropy plot to see its file offset, the header evidence, and the available actions. Click the plot to go to its bytes. **Copy report** collects the image fingerprint and region findings for sharing. The **Strings** tab shows readable text from the current mapping.

- **View bytes** opens the selected region at its original file offset. **Save region** writes the reported byte range to a new file.
- **Expand and save** decodes the first gzip member and verifies its checksum. Open the saved payload to scan it.
- **Open in code** loads an embedded ELF, PE, or thin Mach-O and preserves its original file offsets in the hex view.
- **Review code mapping** pre-fills a Thumb layout when the app finds a plausible Cortex-M vector table. Use **Map raw code** to supply your own range, processor, and load address.

## Inspect code

Choose a function on the left. **Assembly** offers graph and linear views. Press **Space** to switch between them, **G** to jump to an address or name, **Enter** to follow a direct operand, and **X** to show its cross-references. **Esc** and **Ctrl+Enter** move through the location history. To open flat machine code directly, select **File → Open raw machine code**.

Choose **Pseudocode** or press **F5** to read C-like code generated on your computer. Select a line to see its address, bytes, assembly, and references in the **Inspector**. Use **Open assembly** to continue at that instruction or **Copy code** to copy the function. A **to review** link steps through instructions and indirect targets that the app could only partially interpret. The binary sample opens in this view.

Use the **Inspector** or **Edit** menu to annotate the selected location. **N** renames it and **:** edits its note. **Alt+M** bookmarks it. The **Notes** tab collects these annotations and lets you filter for bookmarks. **Save project** saves your annotations, the active mapping, and the original file’s SHA-256 fingerprint. The app offers to save unsaved changes before switching files or closing. Project files use the `.zeus.json` extension.

Choose **Jump → Direct call paths** to find the shortest chain of direct calls between two recognized functions. Enter their names or addresses, or use the selected function. Each result links to the call instruction and the function it calls. With the built-in sample open, try `_main` to `_normalize_sample`.

Choose **Help → Capabilities** for the supported formats and processors.

## Inspect packages and bytecode

Open a supported file and choose **Contents**. Filter the table by name or type, use **View bytes** to see the original file location, or use **Copy report** to collect the findings and file fingerprint.

- ZIP, APK, AAB, and IPA show archive members. **Save member** supports stored and deflated ZIP entries up to 32 MiB and verifies their checksums. APK and AAB can index class definitions and method IDs in supported DEX members within the displayed limits.
- Electron ASAR shows bundled entries and lets you save stored members. Entries can also reference unpacked companion files or symbolic links.
- Android DEX lists class definitions and method IDs for standard little-endian versions 035–040. The method table includes references to methods elsewhere.
- .NET assemblies show the CLI metadata streams, type definitions, and method definitions.
- WebAssembly shows core module sections and supported imports and exports.

Choose **Analysis → Compare files** with the first file open. Select a second file to see the size of each and the byte ranges that differ at matching offsets. Select a range to inspect it in the first file, or copy the comparison to include both file fingerprints.

## Terminal and AI access

The executable produces JSON from the same local tools used by the app. From a terminal, use its path in place of `zeus` if it is outside your PATH.

```sh
zeus inspect "/path/to/file"
zeus compare "/path/to/before" "/path/to/after"
zeus tools
zeus tool zeus_artifact --args '{"query":"export"}' "/path/to/module.wasm"
```

To let an AI assistant use the built-in tools, open **Help → AI access settings…**, select **Copy MCP settings**, and paste the settings into your assistant. Save a project first to share the current mapping, names, and notes.

Choose a **findings folder** in the setup window if you want the assistant to save its work. Open the returned `.zeus.json` file with **File → Open project**. Each save creates a new copy with the active mapping and notes.

- **Check the evidence.** The assistant can search functions, strings, regions, and package contents, page through pseudocode or assembly, follow static references, and inspect original bytes. Results carry the file fingerprint, mapping revision, and file offsets where available.
- **Review difficult cases.** Ask for unresolved pseudocode lines and their original instructions. An assistant can compare another architecture slice, map a detected firmware region, or test a manually specified code range. Reset restores the starting mapping and its draft notes. Coverage counts describe the analysis performed. Use the original bytes to check an interpretation.
- **See the work.** `zeus_status` returns recent calls with their stages, timings, and errors. Clients that request MCP progress also receive stage updates during analysis.

The connection uses the file or project specified at launch. Starting without a file opens the built-in executable sample. Use `--firmware` without a path for the firmware sample. Your assistant may send excerpts to its model provider.

From a terminal, start the same connection with the bundled executable.

```sh
zeus --mcp --output-dir "/path/to/findings" -- "/path/to/file-or-project"
```

Use `--project` for a project saved under a different extension, `--file` to treat a `.zeus.json` input as a regular file, or `--firmware` to scan a file as an image. Hand of Zeus uses MCP over standard input and output. [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio)

## Build

Run **cargo build** in this directory with Rust and the Capstone 5 development library installed. The build locates a static Capstone library through pkg-config, a Homebrew installation, or **CAPSTONE_LIB_DIR**. The Rust decompiler runs inside Hand of Zeus and shares the code workspace’s decoded instructions.

On macOS, run **./package-macos.sh** with Python 3 available to build the Finder app at **target/Hand of Zeus (HoZ).app** with its bundled icon.

**MECHANICS.md** describes analysis behavior and format coverage. **CREDITS.md** includes dependency credits.
