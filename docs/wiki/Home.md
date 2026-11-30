# Hand of Zeus (HoZ) Wiki

Welcome to the **Hand of Zeus (`bnelabs/hand-of-zeus`)** technical wiki — a clean, navigable knowledge base for **reverse engineers**, **AI agents**, and **Rust contributors**.

> [!TIP]
> **Looking for an instant agent entry point?** Read [AGENTS.md](../../AGENTS.md) and [llms.txt](../../llms.txt) at the repository root, or jump straight to [MCP & AI Agents](MCP-and-AI-Agents.md).

---

## Navigation by Audience

| If you are… | Start here |
|---|---|
| **Human Reverse Engineer** | [Architecture & Core Concepts](Architecture.md) · [Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) · [Deobfuscation, Dynamic & Debugging](Deobfuscation-Dynamic-and-Debugging.md) |
| **AI Agent / MCP Client** | [MCP & AI Agents](MCP-and-AI-Agents.md) · [AGENTS.md](../../AGENTS.md) · [llms.txt](../../llms.txt) |
| **Firmware / Mobile Analyst** | [Managed, Mobile & Firmware Forensics](Managed-Mobile-and-Firmware.md) · [Architectures & SLEIGH](Architectures-and-SLEIGH.md) |
| **Plugin Author / Contributor** | [Plugins, Collaboration & Verification](Plugins-Collaboration-and-Verification.md) · [MECHANICS.md](../../MECHANICS.md) |

---

## Wiki Pages

| Page | Topics Covered |
|---|---|
| [Architecture](Architecture.md) | 16-crate Cargo workspace (`crates/zeus-*` + `binaries/zeus`), ZIR SSA pipeline, `.zeusdb` `redb` tables, zero-`unsafe` security boundaries, `< 512 MiB` Peak RSS |
| [MCP & AI Agents](MCP-and-AI-Agents.md) | Stdio JSON-RPC config, `--mcp` / `--project` / `--output-dir` CLI flags, complete 39-tool reference (`zeus_overview` → `zeus_export_c` + `zeus_save_findings`), pagination, playbooks |
| [Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) | Swift 5/6 reflection (`__swift5_*`, `*WP`, `*WV`, `*Ma`, `*Tu`, `TY0_`/`TQ0_`), witness-table resolution, `fold_arc`, ObjC stack/`__block` recovery, bounded streaming DSC graph |
| [Architectures & SLEIGH](Architectures-and-SLEIGH.md) | Multi-ISA decoders/lifters (`x86`/`x64`, `ARM64` + `SVE`, `ARM`/`Thumb`, `RV32/64` + `RVV`, `PPC`/`VSX`, `MIPS`, `SH`, `TriCore`, `Xtensa`, `Wasm 2.0`), upstream `.slaspec` compiler & `.zsla` v2 |
| [Deobfuscation, Dynamic & Debugging](Deobfuscation-Dynamic-and-Debugging.md) | Dense 9–16 var MBA/ANF/S-box & CEGIS/SMT (Z3), OLLVM + exception CFG lifting (`exception_cfg.rs`), nested VM/rolling-key devirt, W^X unpacker + shadow-clean-read anti-tamper & IAT/`.pdata` rebuild, TTD, `zeus-stub` GDB RSP & HV |
| [Managed, Mobile & Firmware](Managed-Mobile-and-Firmware.md) | Fuzz-hardened Android (multi-DEX/Kotlin/R8/JNI), modern .NET + static NativeAOT (`RTR\0`), hardened IL2CPP (`.init_array`/Wasm/IPC decryptors), and Binwalk++ recursive firmware extraction |
| [Plugins, Collaboration & Verification](Plugins-Collaboration-and-Verification.md) | Rhai, Wasm/WAT & IPC plugins (`sdk/`, `ida_compat.py` + `ida_hexrays`, `binja_compat.py` + `Function.hlil`), `zeus-plugin-v2` P-256 signed `PluginRegistry` + 11 first-party plugins (`plugins/`), Desktop UI Inspector, CRDT `.zeuslog` Git 3-way merge & `zeus-sync`, closed-loop `zeus_verify` proofs + ECDSA P-256 chains, 81-suite verification matrix |

---

## Milestone Benchmarks & Engineering Reports

- [Upgrade Plan](../../docs/UPGRADE_PLAN.md) · [M9–M16 Roadmap](../../docs/ROADMAP_M9_M16.md) · [System Mechanics](../../MECHANICS.md)
- **Evaluations (`M10` → `N10`)**:
  [M10](../M10_COMPARISON.md) · [M11](../M11_COMPARISON.md) · [M12](../M12_COMPARISON.md) · [M13](../M13_COMPARISON.md) · [M14](../M14_COMPARISON.md) · [M15](../M15_COMPARISON.md) · [M16](../M16_COMPARISON.md) · [N1](../N1_COMPARISON.md) · [N2](../N2_COMPARISON.md) · [N2.5](../N2_5_COMPARISON.md) · [N3](../N3_COMPARISON.md) · [N4](../N4_COMPARISON.md) · [N5](../N5_COMPARISON.md) · [N5.5](../N5_5_COMPARISON.md) · [N6](../N6_COMPARISON.md) · [N7](../N7_COMPARISON.md) · [N7.5](../N7_5_COMPARISON.md) · [N8](../N8_COMPARISON.md) · [N9](../N9_COMPARISON.md) · [N10](../N10_COMPARISON.md)
