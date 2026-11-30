# Deobfuscation, Dynamic Analysis, Emulation & Live Debugging

Hand of Zeus combines **symbolic SMT deobfuscation**, a **cross-architecture ZIR emulator & taint tracker**, **Time-Travel Debugging (TTD)**, and **consent-gated live debugging** in one toolchain.

---

## 1. Adversarial Deobfuscation (`zeus-ir` / `zeus-dynamic` / `zeus_deobf`)

All core simplification and SMT passes enforce `#![forbid(unsafe_code)]`:

| Pass / Action | Implementation | Purpose |
|---|---|---|
| **MBA Simplification** (`mba_simplify`) | `crates/zeus-ir/src/mba.rs` | Algebraic rule engine, truth-table/GF(2) ANF synthesis, permutation-polynomial inversion (`mod 2^w`), coupled mixed-shift solver, automatic `.rodata` S-box extraction (`auto_sboxes_extracted`) + `sbox_tables`, and bounded CEGIS (`enable_cegis`, `timeout_ms`) |
| **Bitvector SMT Proving** (`prove`) | `crates/zeus-ir/src/smt.rs` | Pure-Rust SMT-LIB2 bridge + `find_model_smtlib2` to external Z3 (`/opt/homebrew/bin/z3` optional) to prove opaque predicates and synthesize CEGIS MBA witnesses |
| **OLLVM, IR Exception Inlining & Anti-Debug Virt** (`deobfuscate`, `lift_exceptions`) | `crates/zeus-ir/src/deobf.rs`, `crates/zeus-dynamic/src/exception_cfg.rs` | Recovers CFGs from CFF/BCF/indirect tables, inlines real lifted SEH/VEH/POSIX handler ZIR (`handlers_inlined`), neutralizes raw `rt_sigaction` syscalls, virtualizes `RDTSC`/`CNTVCT`/`CPUID`/`pushf`/`popf` + `TF` `SIGTRAP` (`anti_debug_virtualized_reads`), and strips mutated handler junk |
| **Multi-Layer & Threaded VM Devirtualization** (`devirt`) | `crates/zeus-dynamic/src/devirt.rs` | Peels nested outer→inner VM layers (`max_layers`), follows computed-goto threaded dispatch (`threaded_dispatch_detected`, `threaded_handler_sites`), prunes dead VTIL context stores, reconstructs virtual CFGs (`virtual_cfg_blocks`), and tracks rolling keys |
| **Self-Modifying / W^X Unpacker & Rebuilder** (`unpack`) | `crates/zeus-dynamic/src/unpack.rs`, `zeus-formats/src/rebuild.rs` | Executes multi-stage W^X stubs inside `ZirEmulator` with shadow-clean-read (`shadow_clean_read`), traces obfuscated IAT thunks (`trace_iat_thunks`, `iat_thunks_traced`), supports `stolen_oep_prefix_hex`, rewrites `rip`-relative/GOT IAT slots (`relocate_iat`), emits Win64 `UNWIND_INFO` (`rebuild_pdata`, `unwind_codes_emitted`) + `.reloc2` (`rebuild_reloc`, `base_relocs_rebuilt`), and expands tight-header Mach-O binaries |

Pass `"deobfuscate": true` directly to `zeus_decompile_ssa` (plus optional `"smt_solver": "/opt/homebrew/bin/z3"`) to view deobfuscated C pseudocode immediately without modifying the underlying image.

---

## 2. Dynamic Engine: ZIR VM & Forward Taint (`zeus_emulate` & `zeus_taint`)

- **`zeus_emulate`**: Executes inter-procedural ZIR over a copy-on-write memory overlay (with step limits `1..=2,000,000`, concrete register/memory seeds, SVE/RVV `sve_vl_bytes`, built-in libc stubs, Win64 DLL loader with TLS callbacks + Win64 SEH dispatch `exception_page`, and recovered plaintext strings).
- **`zeus_taint`**: Forward dataflow taint tracking across registers, stack, memory stores, indirect branches, and calls, paired with bitvector interval evaluation for opaque predicates.

---

## 3. Live Debugging, Instrumentation & Time-Travel Debugging (`zeus-dynamic`)

| Subsystem | Tool / Binary | Highlights |
|---|---|---|
| **Remote GDB RSP & Target Stub** | `zeus-stub`, `zeus_debug_gdb`, `zeus debug gdb` | Asynchronous TCP GDB RSP client & standalone `zeus-stub` agent (`--spawn ... --consent`, multi-thread `qfThreadInfo`/`Hg`, `vCont?`, `target.xml`, non-blocking `0x03` interrupt, `qZeus.*` extensions) |
| **Stealth Dynamic Probe** | `zeus_probe` | Relocating ARM64/x86-64 detours, ARM64 + x86_64 `@stalk`/`@stalk_ttd` JIT basic-block stalkers, zero-`.text`-patch hardware-breakpoint hooks, declarative ObjC/Swift/C buffer templates (`compile_template`), Wasm/Rhai filter compilation, `libzeus_probe` export, lock-free `ZEUSPRB1` rings, and `.zeusdb`/`EvidenceChain` persistence |
| **Time-Travel Debugging (TTD)** | `zeus_ttd` | Ingests Intel PT, Linux `perf.data` (`PERFILE2` multi-CPU AUX + sideband), ARM CoreSight ETMv4, and `ZEUSPRB1` probe rings; disk-backed LZ4+`redb` streaming store (`2M` steps at `26.0 MiB` Peak RSS), forward/reverse step, reverse watchpoint, backward `taint_backslice`, seek, and offline `.dSYM`/`.pdb`/`.build-id` symbolication |
| **Kernel, Crash Dumps & Hypervisor** | `zeus_debug_dump`, `zeus_ttd` (`hv_run`, `hypervisor_qmp`, `kdnet_probe`) | Pure-Rust Windows Minidump (`.dmp`) & Kernel Crash Dump (`PAGEDU64`/`FDMPDUMP`) with explicit CR3 virtual translation, `PsActiveProcessHead`/`ETHREAD` walks, KDBG deobfuscation; Apple `Hypervisor.framework` native EL2 VM execution; QEMU QMP & KDNet-EXDI |

> [!NOTE]
> Live OS process attachment (`zeus-stub --spawn` / `zeus_probe`) always requires explicit user consent (`--consent` / `explicit_user_consent: true`).

---

[← Architectures & SLEIGH](Architectures-and-SLEIGH.md) · [Next: Managed, Mobile & Firmware →](Managed-Mobile-and-Firmware.md)
