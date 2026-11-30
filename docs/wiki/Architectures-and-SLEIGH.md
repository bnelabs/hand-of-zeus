# Architectures, SIMD Vectors & Pure-Rust SLEIGH Compiler

Hand of Zeus decodes, lifts to **ZIR**, SSA-decompiles, and emulates machine code across modern desktop, mobile, embedded, console, kernel, WebAssembly, and custom-ISAs with **zero C dependencies**.

---

## 1. Supported Instruction Sets

| ISA Family | Coverage Highlights | Tools & Capabilities |
|---|---|---|
| **x86 / x86-64** | Full GP + SSE / AVX / AVX2 / AVX-512 (`zmm`, EVEX `k` opmasking, FMA), Win64 SEH / `.pdata` / `RtlLookupFunctionEntry` | Disasm, inline patch assembler, ZIR SSA, Taint, ZIR VM |
| **ARM64 (`AArch64` / `arm64e`)** | Full GP, `arm64e` PAC (`blraa`/`retab`/`pacibsp`), NEON, **SVE** (`128`/`256`/`512`-bit `z`/`p` predicate regs, `sve_vl_bytes`), Apple Swift/ObjC ABI (`x20`/`x21`/`x22`) | Disasm, inline patch assembler, ZIR SSA, ZIR VM, live Apple Hypervisor |
| **ARMv7 / Thumb-2 Mixed Mode** | Per-address ELF `$a`/`$t`/`$d` `mode_spans`, `R_ARM_CALL` `bl`→`blx`, `IT`-block predication, `rbit`, `rev`, `sdiv`/`udiv`, `umull`/`smull`, `& !1` interworking | Disasm, inline patch assembler, ZIR SSA, ZIR VM |
| **RISC-V (`RV32`/`RV64` + `RVC` + `RVV`)** | Compressed `RVC`, privileged CSR (`mstatus`, `satp`, `vlenb`), **RVV 1.0** `OP-V` vectors, `LMUL` (`m1`–`m8` / `mf2`–`mf8`) groups, `v0.t` predication | Disasm, inline patch assembler (`addi`/`jal`/`ret`), ZIR SSA, ZIR VM |
| **PowerPC (`PPC32` / `PPC64` ELFv2)** | SLEIGH-backed GP, Gekko `ps_add` paired-singles (`ppc32`), **AltiVec & VSX** (`vs0`–`vs31`, `lxvw4x`/`stxvw4x`, `vperm`), `cntlzd`, `isel` | SLEIGH + ZIR SSA + ZIR VM |
| **MIPS32 / MIPS64, AVR, eBPF** | Safe pure-Rust MIPS32/64 + CP0/branch-likely (`beql`), AVR (`yaxpeax-avr`), Linux eBPF | Disasm, ZIR SSA, ZIR VM |
| **SuperH (`SH4`), TriCore, Xtensa** | Embedded `.slaspec` specs via `zeus-sleigh`, register windows/MAC/DSP/MCU control paths | SLEIGH compile, lift, ZIR SSA, ZIR VM |
| **Console / Retro Loaders** | Banked memory overlays (`zeus_banks`, `zeus_map_bank`) across NES/SNES/GB/GBA/NDS/3DS/N64/PSX/PS2/PS3/PS4/PS5/GC/Switch/Xbox/360 | Verified in `console_loaders_e2e.rs` (`10` console suites) |
| **WebAssembly 2.0 & WASI** | Pure-Rust Wasm parser (`crates/zeus-formats/src/wasm.rs`), LLVM `"linking"` v2 C symbol tables, **all 236 `0xFD` SIMD128** ops, `return_call`, multi-memory `memidx`, EH (`try_table`/`throw`), WASI Preview1 hooks | Native Wasm decoder (`zeus-arch/src/wasm.rs`), lifter (`zeus-ir/src/wasm_lift.rs`), multi-value SSA & Wasm VM |

---

## 2. Pure-Rust SLEIGH Compiler (`crates/zeus-sleigh`, `#![forbid(unsafe_code)]`)

Unlike Ghidra (which requires a C++ `sleighc` build step and Java runtime), Hand of Zeus compiles upstream `.slaspec` files and `.sla` XML specs natively in safe Rust:

- **Preprocessor & Syntax**: `@include` search paths, `@if`/`@elif`/`@endif`, `$(MACRO)` substitution, left/right `...` pattern ellipsis, `with : [...] { ... }` scoped attribute blocks, `expr(off)` subpiece extraction, `inst_next2`, and `lzcount`/`popcount`/`abs`/`sqrt`/`ceil`/`floor`/`round`/`nan`/`float2float` intrinsics.
- **Compiled Bitmask Decision Trees (`TableDecisionTree`, `decision.rs`)**: Compiles constructor pattern tables into bit-level tries with tie-breaking fallback (`decision_nodes`, `decision_max_depth`), achieving bit-identical decoding at O(1) depth across 1,027 constructors (`verify_n2_5_sleigh_decision_tree.py`).
- **`.zsla` v2 Binary Cache**: LZ4-compressed binary spec cache verified by SHA-256 source digest, persistable either on disk (`save_zsla` / `zsla_path`) or inside `.zeusdb` `zsla_cache` (`db_path` + `cache_key`). Measured warm reload latency: **`1.180 ms`** at **`12.28 MiB` Peak RSS**.

```sh
# Compile a .slaspec, save .zsla v2 cache, and decode + lift hex bytes into ZIR
zeus-headless tool zeus_sleigh_compile \
  --args '{"path":"crates/zeus-arch/specs/ppc64.slaspec","save_zsla":"/tmp/ppc64.zsla","hex":"7c03042e","address":"0x1000"}' \
  "/path/to/any"
```

---

[← Apple Swift, ObjC & DSC](Apple-Swift-ObjC-and-DSC.md) · [Next: Deobfuscation, Dynamic & Debugging →](Deobfuscation-Dynamic-and-Debugging.md)
