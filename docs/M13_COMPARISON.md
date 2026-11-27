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

## 4. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. M13 Managed + Cross-Boundary Suites
1. **Real `.NET 10.0.403` Roslyn + Real Clang ARM64 `.dylib` (`benchmarks/m13/verify_m13_dotnet.py` — 3.29s)**:
   - Compiled live C# assembly with `dotnet build` + ARM64 `libnativecalc.dylib` with `xcrun clang -arch arm64 -O2 -dynamiclib`.
   - Verified `try`/`catch`/`finally`/`lock`/`using`, `.Where`/`.Select`/`.Sum` LINQ pipeline, `async`/`await` state machine, `yield return` iterator, `[DllImport]` P/Invoke bridge to `_native_mix`, managed -> native `call_path`, parameter taint propagation across P/Invoke, native SSA signature, `zeus_emulate` (`unlifted_steps == 0`), and `.zeusdb` save/reopen parity.
2. **Android Multi-DEX + AXML + ARSC + Kotlin + ODEX/VDEX/OAT + ARM64 JNI (`benchmarks/m13/verify_m13_android.py` — 0.62s)**:
   - Verified Binary AXML `AndroidManifest.xml`, `resources.arsc` (`0x7fXXXXXX` resolution to `"zeus-top-secret"`), Multi-DEX (`classes.dex` + Kotlin coroutine `classes2.dex`), standalone `classes.odex`/`classes.vdex`/`base.oat`, stripped Clang ARM64 `.so` with XOR-obfuscated `JNI_OnLoad`/`RegisterNatives`, reverse `JniNativeCallback` (`FindClass`/`GetMethodID` `"onNativeAlert"`), `synchronized`/`try`/`catch`/`switch`/lambda decompilation, managed -> native `call_path` & `taint`, ZIR emulation (`unlifted_steps == 0`), and `.zeusdb` parity.
3. **Unity IL2CPP (ARM64 ELF + Win64 PE, v29 & v31) + ReadyToRun (`benchmarks/m13/verify_m13_il2cpp_r2r.py` — 0.66s)**:
   - Verified Clang-compiled `libil2cpp.so` (`aarch64-linux-gnu`) + `global-metadata.dat` v29 and `GameAssembly.dll` (`x86_64-pc-windows-msvc` + `lld-link`) + `global-metadata.dat` v31 (method splitting at `0x180001010`, SSA `TakeDamage`, ZIR `GetScore` emulation, `.zeusdb` parity), plus PE32+ ReadyToRun (`RTR\0` + `Runner.Compute` bridge & x64 ZIR emulation).

### B. Full Workspace & M10–M12 Regression Sweep (Run After Final Code Edits)
- `cargo fmt --check`: **0 diffs**
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 workspace crates**
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **214 tests passed, 0 failed** across all crates (`zeus-android`, `zeus-dotnet`, `zeus-formats`, `zeus-analysis`, `zeus-agent`, `zeus-decompiler`, `zeus-dynamic`, `zeus-ir`, `zeus-types`, `zeus-sleigh`, `zeus-arch`, `zeus-core`, `zeus-firmware`, `zeus-script`, `zeus-ui`, `zeus`)
- Zero `unsafe` audit: verified clean across `crates/zeus-sleigh/src`, `crates/zeus-formats/src`, `crates/zeus-android/src`, and `crates/zeus-dotnet/src`.
- **M12 suites**: `verify_m12_workspace.py` (**5/5 in 2.32s**), `verify_m12_real_dsc.py` (**PASS in 16.567s** total, reopen **9.133s**, 4,115 images / 81 subcaches), `verify_m12_hard_cases.py` (**4/4 in 2.37s**), `verify_m12_objc_swift.py` (**3/3 in 286.37s**).
- **M11 suites**: `verify_m11_compiler_gauntlet.py` (**60/60**), `verify_m11_extreme.py` (**105/105**).
- **M10 suites**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_windows_access.py` (`15+15`, `19+19`), and `verify_semantics.py` (`26+26`, `33+33`, `56+56`, `27+27`, `26+26`, `8+8`, `3+3`) — **all passed**.

---

## 5. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M13) | JADX | dnSpyEx / ILSpy | Il2CppDumper + IDA / Ghidra / Binja |
|---|---|---|---|---|
| **Single-Workspace Managed ↔ Native** | Native ARM64/x64 SSA + Dalvik/CIL/IL2CPP/R2R + P/Invoke/JNI xrefs & taint in one `.zeusdb` | No native `.so` lifter, emulator, or cross-boundary taint | Managed IL only (no native P/Invoke SSA or emulator) | External Python scripts (`ida_with_struct.py`); no unified managed-to-native taint |
| **Android Binary AXML / ARSC / Kotlin / ART** | Pure-Rust AXML, `resources.arsc`, Multi-DEX, ODEX/VDEX/OAT, `@kotlin.Metadata`, dynamic ZIR `RegisterNatives` | Mature AST recovery, switch-over-enum/string, resource packs, battle-tested against malformed APKs | N/A | Requires external loaders/scripts |
| **.NET Roslyn C# / Async / LINQ / R2R** | Pure-Rust ECMA-335, C# SSA (`async`/`await`, `yield`, LINQ, `lock`, `using`), P/Invoke propagation, R2R `RTR\0` | N/A | SOTA C# syntactic sugar (pattern matching, tuple/record deconstruction, NuGet/PDB source stepping) | IDA has basic CLI metadata; no C# decompiler |
| **Unity IL2CPP (`global-metadata.dat`)** | Native ARM64 ELF (`.rela.dyn`) + Win64 PE v24–v31+ reconstruction + immediate SSA/emulation | N/A | N/A | Il2CppDumper handles older metadata tricks + scripts; IDA/Ghidra need plugins |
| **Memory Safety** | 100% safe Rust (`#![forbid(unsafe_code)]`) in all parsers and managed decompilers | Java/JVM | C# | IDA/Ghidra native plugins often written in C++/Python |

### Known Remaining Gaps (No Sugarcoating)
1. **Real `javac`/`d8`/`kotlinc`-compiled APK testing**: No JDK/`d8`/`kotlinc` toolchain is installed on this test host, so `verify_m13_android.py` uses spec-accurate byte-constructed DEX/AXML/ARSC/ODEX/VDEX/OAT containers paired with a real Clang-compiled ARM64 `.so`, whereas `.NET` and native C/C++/ObjC/Swift were tested against live host compilers (`.NET 10`, Apple Clang, Swift 6.4, LLVM Clang + `lld`). Real-world ProGuard/R8 control-flow flattening and multi-catch complex DEX files outside our synthetic corpus will need testing against wild APKs.
2. **Syntactic Polish on Complex Managed Patterns**: Complex nested LINQ expressions, full C# pattern-matching/switch expressions, deeply nested `async` exception state machines, and heavy Dalvik switch/monitor nesting recover readable structured SSA output rather than matching every Roslyn/JADX AST sugar rule 1-for-1.
3. **Protected / Encrypted Unity IL2CPP & NativeAOT Unwinding**: Standard v24–v31+ `global-metadata.dat` headers and ELF/PE registrations are supported; custom game obfuscators encrypting `global-metadata.dat` strings/tables in-memory or full .NET 8/9+ NativeAOT `FrozenObject`/GC-info frame unwinding are not yet automated end-to-end.
4. **Cross-Boundary Taint Scope**: Current managed -> native taint propagates parameter indices across resolved JNI/`P/Invoke` bridges into native IR/SSA analysis, rather than running whole-program inter-procedural symbolic execution across arbitrary virtual callbacks.
