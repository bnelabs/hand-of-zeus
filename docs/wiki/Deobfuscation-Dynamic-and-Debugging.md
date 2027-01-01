# Deobfuscation, Dynamic Analysis, Emulation & Live Debugging

Hand of Zeus combines symbolic/algebraic deobfuscation, a bounded ZIR emulator and taint tracker, Time-Travel Debugging (TTD), and consent-gated live debugging.

---

## 1. Deobfuscation (`zeus_deobf`)

| Action | Purpose |
|---|---|
| **MBA simplification** (`mba_simplify`) | Algebraic rules, truth-table/GF(2) ANF synthesis, permutation-polynomial inversion (`mod 2^w`), coupled mixed-shift solving, automatic `.rodata` S-box extraction, and bounded CEGIS |
| **Bitvector SMT proving** (`prove`) | Bounded `<= 64`-bit CDCL bitvector solver, with optional delegation to an external `z3` binary (`smt_solver`) |
| **Bounded symbolic input solving** (`solve`) | Solves direct bitvector predicates or bounded single-function target paths (`target_address` / `expected_return`, `max_depth`), concretely re-verifying every candidate input against the original function in `ZirEmulator` |
| **Automated string decryption** (`decrypt_strings`) | Scores candidate decryptor functions, recovers callsite arguments via micro-emulation (`max_candidates`, `max_callsites`), returns provenance, and flags runtime-generated AES/RC4 S-boxes alongside hardware crypto detection in `zeus_signatures` |
| **CFF, BCF, MBA & exception CFG lifting** (`deobfuscate`, `lift_exceptions`) | Recovers CFGs from CFF/BCF/indirect tables with Phi copy preservation, inlines lifted SEH/VEH/POSIX handler ZIR, virtualizes common Windows/Linux anti-debug checks, honors patched code under `shadow_clean_read`, and strips mutated handler junk |
| **VM devirtualization** (`devirt`) | Peels nested VM layers (`max_layers`), follows computed-goto threaded dispatch, folds rolling-key looping VMs, prunes dead context stores, rebuilds virtual CFGs, and reports `training_checks` separately from `held_out_checks` |
| **W^X unpacker & PE rebuild** (`unpack`) | Runs multi-stage W^X stubs in `ZirEmulator` (including Win32 CRT data stubs and Linux `mmap`/`mprotect`/`munmap`) with shadow-clean-read, file-backed entropy metrics, noise-filtered string recovery, IAT thunk tracing, PE64/PE32 `.idata2` rebuild, Win64 `UNWIND_INFO`/`.reloc2`, and tight-header Mach-O expansion |

Pass `"deobfuscate": true` (and optional `"smt_solver": "/path/to/z3"`) to `zeus_decompile_ssa` to inspect simplified output without altering the input file.

---

## 2. Emulation & Taint (`zeus_emulate`, `zeus_taint`)

- **`zeus_emulate`**: Bounded inter-procedural ZIR execution over copy-on-write memory (register/memory seeds, SVE/RVV vector length, built-in libc stubs, Win64 DLL loader with TLS callbacks and SEH dispatch).
- **`zeus_taint`**: Forward dataflow taint tracking across registers, stack, memory, indirect branches, and calls, paired with interval evaluation for opaque predicates.

---

## 3. Debugging, Probes & TTD

| Subsystem | Tool / Binary | Summary |
|---|---|---|
| **Remote GDB RSP** | `zeus-stub`, `zeus_debug_gdb` | Standalone user-mode debug agent (`--spawn ... --consent`) and TCP RSP client with multi-thread info, `vCont?`, `target.xml`, and `qZeus.*` extensions |
| **Dynamic probe** | `zeus_probe` | ARM64/x86-64 detours, JIT basic-block stalkers, hardware-breakpoint hooks, declarative templates, Wasm/Rhai filters, and `ZEUSPRB1` ring ingest |
| **TTD** | `zeus_ttd` | Intel PT, Linux `perf.data`, ARM CoreSight ETMv4, and probe-ring ingest into disk-backed LZ4+`redb` streaming stores with reverse step/watchpoint, backward taint backslice, and `.dSYM`/`.pdb`/`.build-id` symbolication |
| **Crash dumps & HV** | `zeus_debug_dump`, `zeus_ttd` | Windows Minidump (`.dmp`) and kernel dump (`PAGEDU64`) offline forensics, Apple Silicon EL2 snippet harness, QEMU QMP, and KDNet v2 framing |

> [!NOTE]
> - Live process attach (`zeus-stub --spawn`, `zeus_probe`) requires explicit user consent (`--consent` / `explicit_user_consent: true`).
> - `ZirEmulator` is a bounded single-function VM, not a full-system OS emulator. The hypervisor harness targets Apple Silicon EL2 snippets only, and KDNet framing is tested over UDP loopback rather than live kernel hardware. See [Known Limits](../LIMITS.md).

---

[← Architectures & SLEIGH](Architectures-and-SLEIGH.md) · [Next: Managed, Mobile & Firmware →](Managed-Mobile-and-Firmware.md)
