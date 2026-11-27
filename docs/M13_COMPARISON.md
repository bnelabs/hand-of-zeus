# M13 Unified Managed-Code Decompilers: Android (DEX/ART/APK) & .NET (CIL/IL2CPP/R2R)

**Phase M13 milestone verification is complete.** Hand of Zeus now embeds two pure-Rust, zero-`unsafe` (`#![forbid(unsafe_code)]`) managed-code decompiler stacks — [`zeus-android`](../crates/zeus-android/src/lib.rs) and [`zeus-dotnet`](../crates/zeus-dotnet/src/lib.rs) — unified directly inside [`Workspace`](../crates/zeus-analysis/src/workspace.rs), [`redb` `.zeusdb` project persistence](../crates/zeus-analysis/src/document.rs), and the [`zeus_managed`](../crates/zeus-agent/src/suite_tools.rs) MCP/CLI surface alongside native ARM64 / x86_64 SSA decompilation and ZIR emulation.

---

## 1. Android Stack (`crates/zeus-android`, `#![forbid(unsafe_code)]`)

- **Binary AXML & `resources.arsc` ([`axml.rs`](../crates/zeus-android/src/axml.rs), [`arsc.rs`](../crates/zeus-android/src/arsc.rs))**:
  - Pure-Rust `ResChunk_header`, UTF-8/UTF-16 string pool, XML namespace/element/attribute chunk, and resource-map decoder reconstructing readable `AndroidManifest.xml` (package name, permissions, exported components, `android:debuggable`, intent filters).
  - Decodes `resources.arsc` package/type/typeSpec/config/entry/bag tables and resolves `0x7fXXXXXX` resource IDs inline (`R.string.*`, `R.id.*`, `R.layout.*` with literal string/value annotations) in Dalvik disassembly and Java/Kotlin output.
- **DEX / Multi-DEX / ODEX / VDEX / ART OAT Container Parser ([`dex.rs`](../crates/zeus-android/src/dex.rs))**:
  - Parses DEX v035–v041 (`classes.dex`, `classes2.dex`, ...), ODEX (`dey\n`), VDEX (`vdex` containers), ELF-wrapped ART `.oat` binaries (matching `oatdata`/`oatexec` code offsets back to DEX methods as `OatPrecompiled`), debug line/parameter tables, `try`/`catch`/`finally` handlers, `call_site_ids`/`method_handles` (`invoke-custom` lambdas), and annotations.
- **Kotlin `@kotlin.Metadata` & Coroutine Recovery ([`kotlin.rs`](../crates/zeus-android/src/kotlin.rs))**:
  - Decodes Kotlin `@kotlin.Metadata` (`mv`, `d1`, `d2`, protobuf `kmClass`/`kmFunction` headers, `$completion`/`COROUTINE_SUSPENDED` suspend state machines) cleanly in decompiler output.
- **Dalvik Disassembler, CFG & SSA/ZIR Java/Kotlin Decompiler ([`dalvik.rs`](../crates/zeus-android/src/dalvik.rs), [`decompile.rs`](../crates/zeus-android/src/decompile.rs))**:
  - Builds register-level CFGs and lifts Dalvik opcodes into ZIR/SSA with Phi placement, recovering structured loops, `switch` tables, `synchronized` (`monitor-enter`/`monitor-exit`), `try`/`catch`/`finally`, array initializers, inline `R.*` resource constants, lambda invocations, and forward register-level taint reports.
- **Bidirectional JNI Bridge ([`jni.rs`](../crates/zeus-android/src/jni.rs))**:
  - Links Java/Kotlin `native` methods across both static `Java_<Class>_<Method>` exports and runtime-decrypted `JNI_OnLoad`/`RegisterNatives` ZIR probe results ([`jni_probe.rs`](../crates/zeus-dynamic/src/jni_probe.rs)), plus reverse `Native -> Java` callback scanning (`FindClass`, `GetMethodID`, `GetFieldID`) across mounted `.so` images.

---

## 2. .NET & Unity Stack (`crates/zeus-dotnet`, `#![forbid(unsafe_code)]`)

- **ECMA-335 PE/CLI Metadata & Signature Decoder ([`pe_cli.rs`](../crates/zeus-dotnet/src/pe_cli.rs), [`sig.rs`](../crates/zeus-dotnet/src/sig.rs))**:
  - Pure-Rust `#~`/`#-` compressed/uncompressed metadata table reader (`Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef`, `Param`, `MemberRef`, `Constant`, `CustomAttribute`, `ImplMap`, `Property`, `Event`, `StandAloneSig`, `MethodSpec`, `TypeSpec`, nested `+Nested` class resolution, `#US` UTF-16 user strings), with [`debuginfo.rs`](../crates/zeus-formats/src/debuginfo.rs) cleanly skipping Roslyn Portable PDB (`BSJB`) files during native `.zeusdb` indexing.
- **CIL Disassembler, Stack-to-SSA/ZIR Lifter & C# Decompiler ([`cil.rs`](../crates/zeus-dotnet/src/cil.rs), [`decompile.rs`](../crates/zeus-dotnet/src/decompile.rs))**:
  - Models the CIL evaluation stack and local slots into ZIR/SSA with CFG recovery and exception regions, decompiling properties/events, generics, `try`/`catch`/`finally`, `lock` (`Monitor.Enter`/`Exit`), `using` (`IDisposable`), `yield return` iterators, `async`/`await` compiler state machines (`IAsyncStateMachine`), lambda/display-class closures, and LINQ fluent query pipelines, alongside parameter-to-sink forward taint analysis.
- **P/Invoke, ReadyToRun & Unity IL2CPP Reconstructor ([`r2r.rs`](../crates/zeus-dotnet/src/r2r.rs), [`il2cpp.rs`](../crates/zeus-dotnet/src/il2cpp.rs))**:
  - Resolves `[DllImport]`/`ImplMap` native bridges and pushes parameter signatures into mounted native binaries so cross-boundary SSA recovers argument types automatically.
  - Parses ReadyToRun (`RTR\0`) headers (`CompilerId`, `RuntimeFunctions`, `MethodDefEntryPoints`, import sections) and links native R2R entrypoints (`R2RPrecompiled`).
  - Parses Unity IL2CPP `global-metadata.dat` (v24–v31+), resolves `g_CodeRegistration`/`g_MetadataRegistration` or structural `Il2CppCodeGenModule` tables (including ELF `ET_DYN` `.rela.dyn` `R_*_RELATIVE` relocations), splits absorbed linear-sweep functions cleanly via `define_code` + `rename_symbol` ([`workspace.rs`](../crates/zeus-analysis/src/workspace.rs), [`analysis.rs`](../crates/zeus-analysis/src/analysis.rs)), and reconstructs C# structs/signatures onto ARM64 `libil2cpp.so` and Win64 `GameAssembly.dll`.

---

## 3. Unified Workspace, MCP Tool & `.zeusdb` Parity

- [`zeus_managed`](../crates/zeus-agent/src/suite_tools.rs) exposes `info`, `manifest`, `resources`, `classes`, `methods`, `disassemble`, `decompile`, `bridges`, `apply_il2cpp`, `mount`, `call_path`, and `taint`.
- `WorkspaceManifest::managed_modules`, `ManagedNativeBridge` records, IL2CPP overlays, recovered JNI/R2R/OAT/P/Invoke cross-xrefs (`CrossXrefKind::{JniStaticExport, JniRegisterNatives, JniNativeCallback, PInvokeImport, R2RPrecompiled, Il2CppMethod, OatPrecompiled}`), and native function splits persist in `.zeusdb` (`redb`) and reopen identically.

---

## 3.5. Phase M13.5 SOTA Hardening (`crates/zeus-ir`, `zeus-android`, `zeus-dotnet`, `zeus-formats`, `zeus-agent`)

- **Shared Dominator / Post-Dominator AST Structuring ([`structured.rs`](../crates/zeus-ir/src/structured.rs), zero `unsafe`)**:
  - Pure-Rust Cooper-Harvey-Kennedy iterative dominator/post-dominator tree builder, natural-loop detector, and `Region` AST structurer (`Seq`, `IfElse`, `While`, `DoWhile`, `Switch`, `Continue`, `Break`, `Goto`), shared across both managed decompilers (eliminating flat `switch`/`loop` comments and raw `goto` control flow on structured branches).
- **Android Hardening (`crates/zeus-android`)**:
  - Real `Region`-structured Java/Kotlin output (`if/else`, `while`, `do-while`, `switch` with per-case bodies), switch payload PC tracking in [`dalvik.rs`](../crates/zeus-android/src/dalvik.rs), Dalvik register type inference (`inferred_locals`), intra-block constant/XOR folding and opaque dead-branch pruning (`folded_constants`), and multi-DEX inter-procedural JNI taint with full `call_chain` and `native_taint_hops` (`x0`–`x7` ABI mapping).
- **.NET, Microsoft Production R2R & Unity IL2CPP Hardening (`crates/zeus-dotnet`, `crates/zeus-formats`, `crates/zeus-agent`)**:
  - Structured C# AST emission (`if/else`, `while`, `do-while`, multi-case `switch`, `GetEnumerator()` `foreach` sugar, `finally { /* using dispose */ }`, multi-`await`/`yield` state machines), intra-block constant folding/branch pruning, and inter-procedural P/Invoke taint with `call_chain` + ARM64/x64 `native_taint_hops`.
  - Spec-accurate CoreCLR ReadyToRun decoder ([`r2r.rs`](../crates/zeus-dotnet/src/r2r.rs)): 12-byte/16-byte `ReadyToRunSection` table parsing, CoreCLR OS-XORed PE machine decoding in [`binary.rs`](../crates/zeus-formats/src/binary.rs) and [`pe_cli.rs`](../crates/zeus-dotnet/src/pe_cli.rs) (e.g. `0xEC20` ARM64 on macOS Crossgen2 binaries), and CoreCLR `NativeArray` + `DecodeUnsigned` sparse 4-bit block-tree decoding for `MethodDefEntryPoints`, plus primary symbol splitting synced identically across direct `--mcp` open and `.zeusdb` reopen via [`sync_workspace_analysis_symbols`](../crates/zeus-agent/src/suite_tools.rs) ([`session.rs`](../crates/zeus-agent/src/session.rs)).
  - Multi-version Unity IL2CPP v24–v31+ (`TypeDefinition` stride probing, `properties`, `genericParameters`) and automatic 1/4-byte XOR `global-metadata.dat` decryption with optional explicit `xor_key` ([`il2cpp.rs`](../crates/zeus-dotnet/src/il2cpp.rs)).

---

## 4. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. M13 & M13.5 Managed + Cross-Boundary Suites
1. **M13.5 SOTA Gauntlet (`benchmarks/m13/verify_m13_5_sota.py` — 10.25s)**:
   - **Real Microsoft `.NET 10.0.14` Production R2R**: Verified live host `System.Linq.dll` (`machine=0xEC20` -> ARM64, Crossgen2, `>= 40` R2R entrypoints, native ARM64 SSA + `.zeusdb` parity) and `System.Text.Json.dll` (`>= 1,500` `NativeArray` entrypoints decoded cleanly).
   - **Real Roslyn `.NET 10` Structured AST + 3-Hop P/Invoke Taint**: Verified `while`/`switch` case bodies without raw `goto IL_*`, `finally { /* using dispose */ }`, `multi-await` async state machine, `Entry -> Step1 -> Step2 -> native_sink` 4-hop taint chain onto Clang ARM64 `libm135native.dylib`, ZIR emulation (`unlifted_steps == 0`), and `.zeusdb` parity.
   - **Android Structured AST + Deobfuscation + 3-Hop JNI Taint**: Verified dominator `while`/`switch` recovery, `inferred_locals`, `folded_constants`, 3-hop `ActivityMain.onClick` -> `JniGate.mixSecret` ARM64 taint (`x2`), ZIR emulation (`unlifted_steps == 0`), and `.zeusdb` parity.
   - **Unity IL2CPP v24 4-Byte XOR Metadata (`0xA55A3CC3`)**: Verified automatic XOR decryption against Clang ARM64 `libil2cpp_v24.so`, generics/properties recovery (`generic_params_count >= 1`, `properties_count >= 1`), `Game.Hero.Heal` SSA, `Game.Hero.PowerScore` ZIR emulation, and `.zeusdb` parity.
2. **Real `.NET 10.0.403` Roslyn + Real Clang ARM64 `.dylib` (`benchmarks/m13/verify_m13_dotnet.py` — 1.88s)** (direct + `.zeusdb` parity).
3. **Android Multi-DEX + AXML + ARSC + Kotlin + ODEX/VDEX/OAT + ARM64 JNI (`benchmarks/m13/verify_m13_android.py` — 0.98s)** (direct + `.zeusdb` parity).
4. **Unity IL2CPP (ARM64 ELF + Win64 PE, v29 & v31) + ReadyToRun (`benchmarks/m13/verify_m13_il2cpp_r2r.py` — 0.81s)** (direct + `.zeusdb` parity).

### B. Full Workspace & M10–M12 Regression Sweep (Run After Final Code Edits)
- `cargo fmt --check`: **0 diffs**
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 workspace crates**
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 workspace crates** (including `zeus-ir` structured tests, `zeus-android`, `zeus-dotnet`, `zeus-formats`, `zeus-analysis`, `zeus-agent`, `zeus-decompiler`, `zeus-dynamic`, `zeus-types`, `zeus-sleigh`, `zeus-arch`, `zeus-core`, `zeus-firmware`, `zeus-script`, `zeus-ui`, `zeus`)
- Zero `unsafe` audit: verified clean across `crates/zeus-sleigh/src`, `crates/zeus-formats/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, and `crates/zeus-ir/src/structured.rs`.
- **M12 suites**: `verify_m12_workspace.py` (**5/5 in 2.39s**), `verify_m12_real_dsc.py` (**PASS in 14.960s** total, reopen **4.904s**, 4,115 images / 81 subcaches), `verify_m12_hard_cases.py` (**4/4 in 2.53s**), `verify_m12_objc_swift.py` (**3/3 in 25.53s**).
- **M11 suites**: `verify_m11_compiler_gauntlet.py` (**60/60**), `verify_m11_extreme.py` (**105/105**).
- **M10 suites**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_windows_access.py` (`15+15`, `19+19`), and `verify_semantics.py` (`26+26`, `33+33`, `56+56`, `27+27`, `26+26`, `8+8`, `3+3`) — **all passed**.

---

## 5. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M13 + M13.5) | JADX | dnSpyEx / ILSpy | Il2CppDumper + IDA / Ghidra / Binja |
|---|---|---|---|---|
| **Single-Workspace Managed ↔ Native** | Native ARM64/x64 SSA + Dalvik/CIL/IL2CPP/R2R + multi-hop JNI/P/Invoke `call_chain` & native taint in one `.zeusdb` | No native `.so` lifter, emulator, or cross-boundary taint | Managed IL only (no native P/Invoke SSA or emulator) | External Python scripts (`ida_with_struct.py`); no unified managed-to-native taint |
| **Android Binary AXML / ARSC / Kotlin / ART** | Pure-Rust AXML, `resources.arsc`, Multi-DEX, ODEX/VDEX/OAT, `@kotlin.Metadata`, dominator AST (`while`/`switch`/`do-while`), register types, constant/XOR folding, dynamic ZIR `RegisterNatives` | Mature AST recovery, switch-over-enum/string, resource packs, battle-tested against malformed APKs | N/A | Requires external loaders/scripts |
| **.NET Roslyn C# / Async / LINQ / R2R** | Pure-Rust ECMA-335, dominator AST C# (`async`/`await`, `yield`, LINQ, `lock`, `foreach`, `using`), P/Invoke propagation, live Microsoft Crossgen2 R2R `NativeArray` + ARM64 native SSA | N/A | SOTA C# syntactic sugar (pattern matching, tuple/record deconstruction, NuGet/PDB source stepping, array `foreach`) | IDA has basic CLI metadata; no C# decompiler |
| **Unity IL2CPP (`global-metadata.dat`)** | Native ARM64 ELF (`.rela.dyn`) + Win64 PE v24–v31+ stride probing, auto/explicit 1/4-byte XOR decryption, generics/properties + immediate SSA/emulation | N/A | N/A | Il2CppDumper handles older metadata tricks + scripts; IDA/Ghidra need plugins |
| **Memory Safety** | 100% safe Rust (`#![forbid(unsafe_code)]`) in parsers, structured AST engine, and managed decompilers | Java/JVM | C# | IDA/Ghidra native plugins often written in C++/Python |

### Known Remaining Gaps (No Sugarcoating)
1. **Real `javac`/`d8`/`kotlinc`-compiled APK testing**: No JDK/`d8`/`kotlinc` toolchain is installed on this test host, so `verify_m13_android.py` and `verify_m13_5_sota.py` use spec-accurate byte-constructed DEX/AXML/ARSC/ODEX/VDEX/OAT containers paired with real Clang-compiled ARM64 `.so` binaries, whereas `.NET` and native C/C++/ObjC/Swift were tested against live host compilers (`.NET 10.0.403` + live Microsoft `.NET 10.0.14` R2R DLLs, Apple Clang, Swift 6.4, LLVM Clang + `lld`). Real-world ProGuard/R8 control-flow flattening and multi-catch complex DEX files outside our corpus still warrant testing against wild APKs.
2. **Syntactic Polish on Some Roslyn / Dalvik Patterns**: C# `foreach` over an array (`int[]`) compiles in unoptimized Roslyn output to an index `while` loop (`i < arr.Length`) rather than `GetEnumerator()`, so index-loop `foreach` sugar and collapsing `try { ... } finally { /* using dispose */ ... }` back into a `using (...)` block header remain open polish items alongside C# pattern-matching/switch expressions and switch-over-string in Java.
3. **Custom Encrypted Unity IL2CPP & NativeAOT Unwinding**: M13.5 automates 1/4-byte XOR `global-metadata.dat` decryption (`xor_key` + auto-detection) and v24–v31+ header/stride probing; custom protectors using rolling/block ciphers, encrypted `CodeRegistration` tables in `.init_array`, or .NET NativeAOT `FrozenObject`/GC-info frame unwinding still require manual/dynamic scripting.
4. **Cross-Boundary Taint Scope**: Inter-procedural managed -> native taint tracks multi-hop call chains and parameter/register seeding across resolved JNI/`P/Invoke` bridges into native IR/SSA analysis, rather than running whole-program symbolic execution across arbitrary virtual callbacks or heap aliases.
