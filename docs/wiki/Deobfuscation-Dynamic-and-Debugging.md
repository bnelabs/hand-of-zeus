# Deobfuscation, Dynamic Analysis, Emulation & Live Debugging

Hand of Zeus combines **symbolic SMT deobfuscation**, a **cross-architecture ZIR emulator & taint tracker**, **Time-Travel Debugging (TTD)**, and **consent-gated live debugging** in one toolchain.

---

## 1. Adversarial Deobfuscation (`zeus-ir` / `zeus-dynamic` / `zeus_deobf`)

All core simplification and SMT passes enforce `#![forbid(unsafe_code)]`:

| Pass / Action | Implementation | Purpose |
|---|---|---|
| **MBA Simplification** (`mba_simplify`) | `crates/zeus-ir/src/mba.rs` | Algebraic rule engine, truth-table/GF(2) ANF synthesis, affine S-box lookup reduction (`sbox_tables`), and bounded CEGIS (`enable_cegis`, `timeout_ms`) for 1–16 var MBA (`(x ^ y) + 2*(x & y)` → `x + y`) |
| **Bitvector SMT Proving** (`prove`) | `crates/zeus-ir/src/smt.rs` | Pure-Rust SMT-LIB2 bridge + `find_model_smtlib2` to external Z3 (`/opt/homebrew/bin/z3` optional) to prove opaque predicates and synthesize CEGIS MBA witnesses |
| **OLLVM, Exception CFG & Junk Cleanup** (`deobfuscate`, `lift_exceptions`) | `crates/zeus-ir/src/deobf.rs`, `crates/zeus-dynamic/src/exception_cfg.rs` | Recovers CFGs from CFF dispatcher loops, BCF (`enable_bcf`), indirect jump tables, SEH/VEH/POSIX fault edges (`ud2`/`int3`/SIGSEGV/SIGILL), and mutated handler junk |
| **Multi-Layer VM Devirtualization** (`devirt`) | `crates/zeus-dynamic/src/devirt.rs` | Peels nested outer→inner VM bytecode layers (`max_layers`), tracks rolling handler keys, lifts handlers to fused ZIR/pseudocode (`verify_equivalence`, `commit`) |
| **Self-Modifying / W^X Unpacker & Rebuilder** (`unpack`) | `crates/zeus-dynamic/src/unpack.rs`, `zeus-formats/src/rebuild.rs` | Executes multi-stage W^X unpacking stubs inside `ZirEmulator` (`max_stages`) with anti-tamper shadow-clean-read (`shadow_clean_read`), rewrites `rip`-relative/GOT IAT slots (`relocate_iat`), rebuilds Win64 `.pdata` unwind tables (`rebuild_pdata`), and emits clean PE64/ELF/Mach-O executables |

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
| **Stealth Dynamic Probe** | `zeus_probe` | Relocating ARM64/x86-64 detours, zero-`.text`-patch hardware-breakpoint hooks, Wasm/Rhai filter compilation, `libzeus_probe` export, and lock-free `ZEUSPRB1` shared-memory feedback rings |
| **Time-Travel Debugging (TTD)** | `zeus_ttd` | Ingests Intel PT, Linux `perf.data` (`PERFILE2` multi-CPU AUX + sideband), ARM CoreSight ETMv4, and `ZEUSPRB1` probe rings; supports forward/reverse step, reverse continue, seek, and memory watch history |
| **Kernel, Crash Dumps & Hypervisor** | `zeus_debug_dump`, `zeus_ttd` (`hv_run`, `hypervisor_qmp`, `kdnet_probe`) | Pure-Rust Windows Minidump (`.dmp`) & Kernel Crash Dump (`PAGEDU64`/`FDMPDUMP`) with explicit CR3 virtual translation, `PsActiveProcessHead`/`ETHREAD` walks, KDBG deobfuscation; Apple `Hypervisor.framework` native EL2 VM execution; QEMU QMP & KDNet-EXDI |

> [!NOTE]
> Live OS process attachment (`zeus-stub --spawn` / `zeus_probe`) always requires explicit user consent (`--consent` / `explicit_user_consent: true`).

---

[← Architectures & SLEIGH](Architectures-and-SLEIGH.md) · [Next: Managed, Mobile & Firmware →](Managed-Mobile-and-Firmware.md)
