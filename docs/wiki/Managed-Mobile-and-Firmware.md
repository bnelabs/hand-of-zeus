# Managed Code (Android / .NET / IL2CPP) & Firmware Forensics

Hand of Zeus includes `#![forbid(unsafe_code)]` managed-runtime engines for mobile/Unity/Windows targets alongside a pure-Rust **Binwalk++** recursive firmware forensics pipeline.

---

## 1. Android & .NET / NativeAOT / Unity IL2CPP (`zeus_managed`, `#![forbid(unsafe_code)]`)

### Android (`crates/zeus-android`)
- **Hardened Package & Container Parsing**: APK, AAB, multi-DEX (`classes.dex`..`classesN.dex`), ODEX/VDEX/OAT ELF containers, Binary XML (`AXML` `AndroidManifest.xml`), and `resources.arsc` (`ARSC`) with checked bounds, MUTF-8 length caps, and resilient nested/cyclic `try/catch/finally` handling.
- **Disassembly, Kotlin & R8 Recovery**: Smali disassembly and structured SSA Java/Kotlin pseudocode (`zeus_managed` actions `disassemble`, `decompile`, `raw: true/false`), `@kotlin.Metadata` decoding (sealed/data/object/value classes, nullability, default-arg masks), linear `ContinuationImpl::invokeSuspend` coroutine lifting, `$default` & `Intrinsics` folding, `String.hashCode()` `switch` collapse, and R8 reflection (`Class.forName`/`getDeclaredMethod`/`$r8$classId`).
- **Native-Managed Bridge (`JNI` & `RegisterNatives`)**: Automatically pairs Java `native` methods (`Java_*` exports and dynamically registered `RegisterNatives` tables recovered via `zeus_workspace recover_jni`) with ARM64/ARM/x86-64 ELF `.so` implementations, supporting cross-boundary `call_path` and parameter-to-sink `taint`.

### .NET, NativeAOT & Unity IL2CPP (`crates/zeus-dotnet`, `#![forbid(unsafe_code)]`)
- **Modern C# & ECMA-335 CLR**: Parses `.NET` PE metadata streams/tables, disassembles CIL bytecode, and decompiles `async`/`await`, `yield return`/`break`, capturing LINQ closures, `using`, `foreach`, `lock`, `switch` expressions, and `record` types to clean C#.
- **.NET ReadyToRun (R2R) & Static NativeAOT (`native_aot.rs`)**: Maps R2R `READYTORUN_HEADER` runtime functions and parses static `PublishAot=true` (`RTR\0`) Mach-O/ELF/PE binaries (`zeus_managed action="native_aot"`) to recover section tables, `FrozenObject` & `DehydratedData` strings, `MethodTable` vtable targets, demangled C# methods, `GCInfo`, and `DispatchMap` counts across both unstripped and stripped binaries.
- **Hardened Unity IL2CPP Overlay**: Recovers stripped/zeroed `global-metadata.dat` headers (`v24`–`v31+`), supports bounded Wasm (`decrypt_wasm_path`) and JSON-RPC 2.0 IPC (`decrypt_command`) decryptor plugins alongside `emulate_init: true` `.init_array`/`__mod_init_func`/`.CRT$XCU` ZIR emulation (`crates/zeus-dynamic/src/il2cpp_probe.rs`), and persists decrypted overlays directly into `.zeusdb`.

---

## 2. Firmware & Binary Forensics (`crates/zeus-firmware`, `zeus_firmware_extract`)

Built purely in Rust with zero calls to external `binwalk`, `unsquashfs`, `dtc`, or `7z`:

- **Region & Filesystem Signatures**: U-Boot (`uImage`/FIT), UEFI PI Firmware Volumes (`_FVH` & FFS), SquashFS 4.0 (LE & BE over gzip/LZ4/XZ/LZMA/Zstd), CramFS, JFFS2 (zlib & rtime), UBI/UBIFS, RomFS, Android Boot & Sparse images, CPIO `newc`, TAR (`ustar`), FAT12/16/32, EXT2/3/4, GPT/MBR partitions, Flattened Device Tree (DTB v17), gzip, XZ/LZMA, Zstd, BZip2, LZ4, embedded ELF/PE/Mach-O, and Cortex-M Thumb vector hints.
- **Recursive Matryoshka Extraction (`max_depth` + `max_bytes` guards)**: Unpacks nested containers with SHA-256 cycle detection and zip-bomb budget limits, preserving exact `file_offset` provenance for every child artifact.
- **Embedded Intelligence**:
  - **DTB → DTS Decompiler** (`dtb_offset` in `zeus_firmware_extract`).
  - **ARM CMSIS-SVD** peripheral register XML parser (`roxmltree`).
  - **Secret & Key Triage**: High-entropy keys, PEM blocks, hardcoded credentials, URLs, and hashes.
  - **Entropy & Hilbert Maps**: Windowed Shannon entropy, Chi-square uniformity, and 2D Hilbert space-filling curves in the desktop workstation UI.

---

[← Deobfuscation, Dynamic & Debugging](Deobfuscation-Dynamic-and-Debugging.md) · [Next: Plugins, Collaboration & Verification →](Plugins-Collaboration-and-Verification.md)
