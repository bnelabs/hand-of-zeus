# Architectures, Vectors & SLEIGH Compiler

Hand of Zeus decodes, lifts to ZIR, SSA-decompiles, and emulates machine code with native Rust decoders and built-in/external SLEIGH specifications. See [Known Limits](../LIMITS.md) for coverage tiers and gaps.

---

## 1. Instruction Set Coverage Tiers

### Tier-1 Native Decoders & Lifters
- **x86 / x86-64:** GP, SSE/AVX/AVX2/AVX-512, x87 FP, `i386` PIC GOT jump tables, Win64 `.pdata`/SEH/IAT slot resolution, inline assembler, ZIR SSA, `ZirEmulator`, and `export-c`.
- **ARM64 (`AArch64` / `arm64e`):** GP, PAC, NEON, SVE, Apple Swift/ObjC ABI (`x20`/`x21`/`x22`), inline assembler, ZIR SSA, and `ZirEmulator`.
- **ARMv7 / Thumb-2:** Per-address ELF `$a`/`$t`/`$d` spans, `bl`/`blx` interworking, structured `IT`-block predication, active flag propagation, extended Thumb-2 lifting (`mls.w`, `mla`, `strd`, `ldrd`, `clz.w`, `ubfx`, `sbfx`, `bfi`, `bfc`, `rbit`, `rev*`), and PC-relative literal-pool folding.

### Tier-2 Native Decoders
- **RISC-V (`RV32`/`RV64` + `RVC` + `RVV`):** Compressed `RVC`, CSRs, RVV 1.0, `Zicond`/`Zbb`/`Zba` lifting, fast-lazy discovery, and TLS declarations.
- **MIPS32 / MIPS64 (incl. MIPS16e) & AVR:** 16-bit and `EXTEND`-prefixed 32-bit MIPS16e, sectionless MIPS32 PIC discovery, and `$gp`-relative GOT indirect call resolution when dynamic GOT metadata is present.
- **Hexagon (`QDSP6`), Xtensa & WebAssembly 2.0:** Native decoders and lifters (Xtensa includes `chip_id`-keyed mask-ROM tables for ESP32/S2/S3/C3/C6/H2 and combined flash auto-selection; Wasm includes SIMD128, `return_call`, multi-memory, and `try_table`/`throw`). Unmodeled instructions emit `Op::Opaque` and are marked in `provenance`.

### Built-in `.slaspec` Packs & Console Loaders
- **Rich (`>= 600` lines):** `TriCore`, `PowerPC 32 / VLE`, `RH850`, `TI C28x`, `RL78`, `HCS12`.
- **Medium (`250–600` lines):** `PPC64`, `GTM MCS`, `Z80`, `eBPF`, `C166`, `RX`, `MOS 6502`, `M68k`, `WDC 65C816`, `SM83`.
- **Thin subsets (`< 250` lines):** `MCS-51 / 8051`, `Cell SPU`, `s390x`, `SuperH`, `SPARC64`, `SPARC32` (load external SLEIGH `.sla` v3/v4 specs for full coverage).
- **Console / Retro Loaders:** Banked memory overlays (`zeus_banks`, `zeus_map_bank`) across NES/SNES/GB/GBA/NDS/3DS/N64/PSX/PS2/PS3/PS4/PS5/GC/Switch/Xbox/360.
- **Unsupported:** `LoongArch`, `Alpha`, `PA-RISC`, `IA-64`, JVM `.class`, Python `.pyc`, and Lua bytecode.

---

## 2. SLEIGH Compiler & `.zsla` Cache (`crates/zeus-sleigh`)

Compiles `.slaspec` sources and loads external SLEIGH `.sla` v3 (XML+zlib) and `.sla` v4 (`PackedDecode`) specifications in Rust:

- **Syntax:** `@include`, `@if`/`@elif`/`@endif`, `$(MACRO)`, pattern ellipsis, scoped `with` blocks, subpiece extraction, `inst_next2`, and standard float/bit intrinsics.
- **Decision trees:** Compiles constructor pattern tables into bit-level tries with tie-breaking fallback.
- **`.zsla` v2 cache:** LZ4-compressed binary spec cache verified by SHA-256 source digest, stored on disk or inside `.zeusdb`.

```sh
zeus-headless tool zeus_sleigh_compile \
  --args '{"path":"crates/zeus-arch/specs/ppc64.slaspec","save_zsla":"/tmp/ppc64.zsla","hex":"7c03042e","address":"0x1000"}' \
  "/path/to/any"
```

---

[← Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) · [Next: Deobfuscation, Dynamic & Debugging →](Deobfuscation-Dynamic-and-Debugging.md)
