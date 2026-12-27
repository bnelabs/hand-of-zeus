# Architecture

Hand of Zeus (`HoZ`) shares a single loader, IR, SSA decompiler, dynamic VM, and `redb` project store across the desktop GUI (`zeus`), headless CLI (`zeus-headless`), remote debug stub (`zeus-stub`), sync daemon (`zeus-sync`), and MCP stdio/HTTP server (`18` tools in default `--tools core`, `43` total, `44` with `--output-dir`).

---

## 1. Pipeline

```mermaid
flowchart LR
    Bin["Binary / Firmware / Package / DSC"] --> ByteSrc["zeus-core::ByteSource\n(mmap for large files)"]
    ByteSrc --> Formats["zeus-formats\nMach-O / ELF / PE / Wasm / Minidump"]
    ByteSrc --> Firmware["zeus-firmware\nFilesystems / Carving / Protocols"]
    ByteSrc --> Managed["zeus-android / zeus-dotnet\nDEX / OAT / CLR / IL2CPP"]
    Formats --> Arch["zeus-arch + zeus-sleigh\nNative Decoders & .zsla Cache"]
    Arch --> Analysis["zeus-analysis\nCFGs, Xrefs, FLIRT, YARA, BinDiff"]
    Analysis --> IR["zeus-ir (ZIR)\nDominators, Value + Memory SSA"]
    IR --> Decomp["zeus-decompiler\nHIR, Types, SSA -> C11"]
    Decomp --> DB[(".zeusdb (redb)\nMetadata, Xrefs, Patches, DSC Index")]
    Analysis --> Agent["zeus-agent\n43-Tool MCP Server & zeus_verify"]
    Analysis --> Dynamic["zeus-dynamic\nZIR VM, Taint, TTD, GDB RSP, Probe"]
    Analysis --> UI["zeus-ui (egui Desktop)"]
```

---

## 2. Workspace Crates (`17` Members)

| Crate / Binary | Role |
|---|---|
| `zeus-core` | Read-only `ByteSource`, `AddressSpace`, CoW `PatchLayer`, `redb` `.zeusdb`, DSC/TTD tables, CRDT log, encrypted `ZENC` sync crypto, P-256 evidence chains |
| `zeus-sleigh` | SLEIGH `.slaspec` compiler, external `.sla` v3/v4 loader, bitmask decision trees, `.zsla` cache |
| `zeus-formats` | Mach-O, ELF, PE, `dsc` (Slide v1–v5), Swift 5/6 demangler, ObjC blocks, DWARF, PDB, minidump, Wasm, PE/Mach-O rebuild, ECU flash containers |
| `zeus-android` | APK/AAB/DEX/ODEX/VDEX/OAT/AXML/ARSC, Smali, Java/Kotlin decompiler, JNI bridge |
| `zeus-dotnet` | ECMA-335 CLR, CIL, C# decompiler, ReadyToRun, NativeAOT, Unity IL2CPP |
| `zeus-arch` | Native decoders, structured operands, inline assemblers, embedded `.slaspec` definitions |
| `zeus-ir` | ZIR lifters, `Op::Opaque`, SSA, SCCP, Memory SSA, e-graph MBA, bounded CDCL SMT, OLLVM deobfuscation |
| `zeus-types` | C declaration parser, ABI layouts, type constraints, ObjC encodings, external `.ztil` packs |
| `zeus-firmware` | Recursive unpacking, stream carving, IoT/ICS/automotive/telecom/TEE dissectors, DTB→DTS, SVD |
| `zeus-analysis` | Parallel analysis, on-demand decode windows, `Workspace`, `.zsigpack`/FLIRT, YARA, BinDiff, streaming DSC index |
| `zeus-decompiler` | HIR/SAILR structuring, `Fate` provenance, struct synthesis, streaming `export-c`, Apple runtime recovery |
| `zeus-dynamic` | `ZirEmulator` (CoW memory & taint), GDB RSP, probes, streaming TTD, VM devirtualization, W^X unpacker, KDNet framing, EL2 snippet harness |
| `zeus-stub` | Standalone remote GDB RSP + live user-mode debug stub (`~705 KiB` release) |
| `zeus-script` | Rhai scripting, `wasmi` Wasm host, JSON-RPC IPC plugins (`sdk/`), P-256 signed plugin registry |
| `zeus-agent` | `43`-tool MCP stdio/HTTP server (`44` with `--output-dir`), `certify`, `sweep`, `triage`, `verify`, ECU CLI |
| `zeus-ui` | Native `egui`/`eframe` workstation with layered CFG layout, struct editor, diff views, firmware/ECU panels, and headless UI driver |
| `binaries/zeus` | Executables: `zeus`, `zeus-headless`, `zeus-stub`, `zeus-sync` |

---

## 3. Scaling & Persistence

- **Large files:** Inputs `> 32 MiB` use immutable file-backed memory mapping (`ByteSource`). Inputs `> 64 MiB` or executable sections `> 16 MiB` decode on demand with a bounded `redb` cache.
- **Streaming `dyld_shared_cache` indexing:** Bounds its subcache LRU cache and flushes in batched `redb` transactions so multi-framework indexes stay within modest memory limits.
- **`.zeusdb` store:** ACID `redb` tables hold metadata, user notes, patches, type libraries, CRDT op logs, evidence chains, compiled `.zsla` caches, recovered ObjC blocks, and optional DSC cross-image index tables.

See [Known Limits](../LIMITS.md) for boundaries and footprint details.

---

[← Wiki Home](Home.md) · [Next: MCP & AI Agents →](MCP-and-AI-Agents.md)
