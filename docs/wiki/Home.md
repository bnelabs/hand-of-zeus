<div align="center">

<img src="../../assets/hand-of-zeus-banner.jpg" alt="Hand of Zeus — Written in shadow; read in the light." width="680">

</div>

Welcome to the **Hand of Zeus (`bnelabs/hand-of-zeus`)** wiki — concise guides for reverse engineers, AI agents, and contributors.

> [!TIP]
> For a quick agent entry point, read [AGENTS.md](../../AGENTS.md) and [llms.txt](../../llms.txt), or go directly to [MCP & AI Agents](MCP-and-AI-Agents.md).

---

## Navigation

| Audience | Start Here |
|---|---|
| **Reverse Engineer** | [Architecture](Architecture.md) · [Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) · [Deobfuscation & Debugging](Deobfuscation-Dynamic-and-Debugging.md) |
| **AI Agent / MCP Client** | [MCP & AI Agents](MCP-and-AI-Agents.md) · [AGENTS.md](../../AGENTS.md) · [llms.txt](../../llms.txt) |
| **Firmware / Mobile Analyst** | [Managed, Mobile & Firmware](Managed-Mobile-and-Firmware.md) · [Architectures & SLEIGH](Architectures-and-SLEIGH.md) |
| **Plugin Author / Contributor** | [Plugins, Collab & Verify](Plugins-Collaboration-and-Verification.md) · [AGENTS.md](../../AGENTS.md) |

---

## Pages

| Page | Topics |
|---|---|
| [Architecture](Architecture.md) | Workspace crate overview, ZIR/SSA pipeline, `.zeusdb` persistence, and scaling |
| [MCP & AI Agents](MCP-and-AI-Agents.md) | Stdio/HTTP config, `--tools core|all`, complete 43-tool reference, pagination, and playbooks |
| [Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) | Swift 5/6 reflection, ObjC ARC/block recovery, and streaming `dyld_shared_cache` indexing |
| [Architectures & SLEIGH](Architectures-and-SLEIGH.md) | Tiered ISA coverage, vector support, ARM/Thumb, Wasm 2.0, and SLEIGH compiler/cache |
| [Deobfuscation & Debugging](Deobfuscation-Dynamic-and-Debugging.md) | MBA/SMT (optional Z3), OLLVM, VM devirtualization, W^X unpacker, TTD, `zeus-stub`, dumps, and hypervisor |
| [Managed, Mobile & Firmware](Managed-Mobile-and-Firmware.md) | Android DEX/Kotlin/JNI, .NET/NativeAOT/IL2CPP, firmware unpacking/carving, and IoT/ICS dissectors |
| [Plugins, Collab & Verify](Plugins-Collaboration-and-Verification.md) | Rhai/Wasm/IPC plugins, P-256 signed registry, CRDT `zeus-sync`, `zeus_verify`, and `zeus certify` |
| [Known Limits](../LIMITS.md) | Unsupported ISAs, built-in SLEIGH tiers, decompiler/C11 limits, `zeus certify` scope, and binary footprint |

---

*See also: [Known Limits](../LIMITS.md)*
