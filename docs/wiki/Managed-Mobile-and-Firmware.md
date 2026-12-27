# Managed Code & Firmware / Protocol Forensics

Hand of Zeus supports Android, .NET/NativeAOT, and Unity IL2CPP targets alongside self-contained firmware unpacking and IoT/ICS protocol dissection. See [Known Limits](../LIMITS.md) for current boundaries.

---

## 1. Android, .NET & Unity IL2CPP (`zeus_managed`)

### Android
- **Containers:** APK, AAB, multi-DEX, ODEX/VDEX/OAT ELF containers, Binary XML (`AXML`), and `resources.arsc` (`ARSC`) with checked bounds and nested/cyclic `try/catch/finally` handling.
- **Decompilation:** Smali disassembly and structured SSA Java/Kotlin pseudocode, `@kotlin.Metadata` decoding, `ContinuationImpl::invokeSuspend` coroutine lifting, `$default`/`Intrinsics` folding, `String.hashCode()` `switch` collapse, and R8 reflection helpers.
- **JNI bridge:** Pairs Java `native` methods (`Java_*` and recovered `RegisterNatives` tables) with ELF `.so` implementations for cross-boundary call paths and taint tracking.

### .NET, NativeAOT & Unity IL2CPP
- **ECMA-335 CLR / C#:** Metadata streams/tables, CIL disassembly, and C# decompilation for `async`/`await`, `yield`, closures, `using`, `foreach`, `lock`, `switch` expressions, and `record` types.
- **ReadyToRun & NativeAOT:** Maps `READYTORUN_HEADER` functions and static `PublishAot=true` (`RTR\0`) binaries to recover sections, frozen/dehydrated strings, `MethodTable` targets, demangled names, and metadata counts.
- **Unity IL2CPP:** Recovers stripped/zeroed `global-metadata.dat` headers (`v24`–`v31+`), supports bounded Wasm and JSON-RPC decryptor plugins plus `.init_array`/`.CRT$XCU` ZIR emulation, and stores decrypted overlays in `.zeusdb`.

---

## 2. Firmware Extraction & Protocols (`zeus_firmware_extract`)

Built in Rust with no external extraction binaries required:

- **Containers & filesystems:** U-Boot (`uImage`/FIT), UEFI PI (`_FVH`/FFS), SquashFS 4.0 (incl. LZO1X), CramFS, JFFS2, UBI/UBIFS, LittleFS v2, YAFFS2, RomFS, Android Boot/Sparse, CPIO `newc`, TAR, FAT12/16/32, EXT2/3/4, GPT/MBR, UF2, DTB v17, ESP32 image segments/NVS, gzip, XZ/LZMA, Zstd, BZip2, LZ4, and embedded ELF/PE/Mach-O.
- **Recursive extraction:** Enforces `max_depth` and `max_bytes` guards with SHA-256 cycle detection and preserves exact `file_offset` provenance.
- **Validated stream carving:** Scans monolithic firmware blobs without filesystem headers for validated gzip, PNG, zlib, and LZMA streams.
- **Embedded discovery & RTOS packs:** Cortex-M vector-table and Thumb prologue discovery, ESP32-family mask-ROM tables and combined flash auto-selection, and external FreeRTOS/Zephyr/ESP32 `.zsigpack` signature packs.
- **IoT & ICS dissectors:** `BLE`, `Zigbee`, `MQTT`, `CoAP` (incl. CBOR), `Modbus`, `6LoWPAN` (fragment reassembly & HC1/IPHC/NHC), key-assisted `Matter` (AES-128-CCM/HKDF/TLV with caller-supplied keys), `BACnet` ASN.1, `DNP3` (CRC-16/CROB), and `S7comm` (COTP reassembly/SZL).
- **Supporting analysis:** DTB → DTS decompiler, ARM CMSIS-SVD parser, secret/key triage, and Shannon entropy / Hilbert curve visualizations in the desktop UI.

---

[← Deobfuscation, Dynamic & Debugging](Deobfuscation-Dynamic-and-Debugging.md) · [Next: Plugins, Collaboration & Verification →](Plugins-Collaboration-and-Verification.md)
