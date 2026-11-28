# M15 Stealth Dynamic Instrumentation & Universal Debugging

**Phase M15 verification is complete.** Hand of Zeus now provides a unified, pure-Rust debugging, offline crash dump analysis, stealth live instrumentation (`zeus-probe`), kernel/hypervisor transport (`KDNet` + `QEMU QMP`), hardware trace decoding (`Intel PT` + `ARM CoreSight ETMv4`), and deterministic Time-Travel Debugging (`TTD`) suite integrated directly with `Workspace`, `zeus_decompile_ssa`, [`debugger_panel.rs`](../crates/zeus-ui/src/debugger_panel.rs), and `.zeusdb` (`redb`) persistence.

---

## 1. Complete Native User-Mode Debuggers, Remote `zeus-stub` & Offline Crash Dumps

### A. Native User-Mode Debugger Backends ([`native.rs`](../crates/zeus-dynamic/src/native.rs))
- **Consent-Gated Process Attach & Spawn**: All live OS attach/spawn entry points require explicit user consent (`validate_live_attach_consent`).
- **Expanded Multi-OS Backends & Hardware Breakpoints**:
  - **macOS ARM64 & x86_64 (`mach2`)**: `task_for_pid`, Mach exception ports (`EXC_MASK_BREAKPOINT | EXC_MASK_BAD_ACCESS`), `ARM_THREAD_STATE64` / `x86_THREAD_STATE64` register read/write, single-step (`mdscr_el1` / `RFLAGS.TF`), and hardware breakpoints/watchpoints (`ARM_DEBUG_STATE64` `bvr`/`bcr`/`wvr`/`wcr`, `x86_DEBUG_STATE64` `dr0..dr3`/`dr7`).
  - **Windows (`windows-sys`, `#[cfg(target_os = "windows")]`)**: `DebugActiveProcess`, `CreateProcessW` (`DEBUG_ONLY_THIS_PROCESS`), `WaitForDebugEventEx` / `ContinueDebugEvent`, `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`, `GetThreadContext`/`SetThreadContext` (`DR0`–`DR3`, `DR7`, trap flag `0x100`), `ReadProcessMemory` / `WriteProcessMemory`, and `IsWow64Process`.
  - **Linux x86_64, ARM64 & RISC-V (`nix` + `libc`)**: `PTRACE_GETREGS`/`SETREGS` + `POKEUSER` DR0–DR3 on `x86_64`; `PTRACE_GETREGSET`/`SETREGSET` (`NT_PRSTATUS`) on `aarch64` & `riscv64`/`riscv32`.
  - **FreeBSD / OpenBSD (`libc`)**: `PT_ATTACH`, `PT_DETACH`, `PT_CONTINUE`, `PT_STEP`, `PT_IO` (`PIOD_READ_D`/`PIOD_WRITE_D`), `PT_GETREGS`.

### B. Pure-Rust Offline Crash Dump Readers ([`minidump.rs`](../crates/zeus-formats/src/minidump.rs) & [`dump_session.rs`](../crates/zeus-dynamic/src/dump_session.rs), zero `unsafe`)
- **Windows Minidump (`MDMP`)**: Parses `SystemInfoStream`, `MiscInfoStream`, `ModuleListStream`, `ThreadListStream` (full AMD64/ARM64/x86 `CONTEXT` decoding), `ExceptionStream`, `MemoryListStream`, `Memory64ListStream`, `MemoryInfoListStream`, and recovers `TEB` -> `PEB` (`BeingDebugged`, `ImageBaseAddress`, `Ldr->InMemoryOrderModuleList`).
- **Windows Kernel Crash Dump (`PAGEDU64`)**: Parses `DUMP_HEADER64`, `BugCheckCode` + `BugCheckParameter[1..4]`, `PHYSICAL_MEMORY_DESCRIPTOR` runs, embedded `CONTEXT` + `EXCEPTION_RECORD`, and walks **4-level x86-64 CR3 page tables** (`PML4` -> `PDPT` 1 GiB -> `PD` 2 MiB -> `PT` 4 KiB).
- **Live Mounting**: `DumpDebugSession::build_analysis()` projects crash dump memory & module symbols into `Workspace`, allowing immediate `zeus_decompile_ssa` analysis and `.zeusdb` save/reopen parity via `zeus_debug_dump`.

### C. Remote `zeus-stub` & Mobile Transports ([`remote_stub.rs`](../crates/zeus-dynamic/src/remote_stub.rs) & [`zeus-stub.rs`](../binaries/zeus/src/bin/zeus-stub.rs), zero `unsafe`)
- Standalone pure-Rust `zeus-stub` binary speaking standard GDB RSP + `qZeus.Info` / `qZeus.ProbeInstall` / `qZeus.ProbeDrain` extensions.
- Pure-Rust **Android `adb` smart-socket** packet/forward codec (`host:forward:tcp:<port>;localabstract:...`) and **Apple `usbmuxd`** 16-byte header + XML-plist framing (`ListDevices`, `Connect`, `Result`).

---

## 2. Stealth Dynamic Instrumentation (`zeus-probe`) & Static↔Dynamic Feedback Loop

- **Hook Compiler & Relocating Detour Engine ([`probe.rs`](../crates/zeus-dynamic/src/probe.rs), zero `unsafe`)**:
  - Compiles sandboxed Rhai hook scripts (`hook_inline`, `hook_hwbp`, `hook_syscall`, `hook_objc`, `hook_swift`, `hook_art`, `hook_clr`) and fuel-bounded WAT/Wasm filter predicates (`wasmi` + `wat`) into `< 100 KB` plans (`MAX_PROBE_PAYLOAD_BYTES = 100 * 1024`).
  - **ARM64 & x86_64 Instruction-Relocating Detours**: Relocates `ADR`/`ADRP`/`B`/`BL`/`B.cond`/`LDR literal` (ARM64) and `RIP`-relative operands/`CALL`/`JMP`/`Jcc` via `iced-x86` (x86_64) into executable trampoline islands.
  - **Zero-`.text`-Patch Stealth Mode**: Hardware-breakpoint plans emit debug-register assignments with `text_bytes_patched == 0` (`zero_text_patch == true`).
- **Lock-Free Shared-Memory Ring (`ZEUSPRB1`) ([`probe.rs`](../crates/zeus-dynamic/src/probe.rs) & [`probe_runtime.rs`](../crates/zeus-dynamic/src/probe_runtime.rs))**:
  - Zero-copy `mmap(MAP_SHARED)` lock-free `AtomicU64` Acquire/Release ring buffer (`PROBE_RING_MAGIC = 0x5A45555350524231`) with zero V8, GLib, or Frida-server named-socket artifacts.
- **Static↔Dynamic Feedback Loop (`Workspace` + `zeus_decompile_ssa` + `.zeusdb`)**:
  - `zeus_probe` (`ingest_ring` / `apply_feedback`) merges observed function calls, resolved indirect targets, and decrypted heap/stack strings into `Workspace::m15_dynamic_feedback` (persisted in `.zeusdb` under `workspace_m15_dynamic_v1`).
  - `zeus_decompile_ssa` attaches `dynamic_feedback` metadata and injects inline `// [dynamic] -> <target_sym> (0x<addr>, hits=<n>)` + `/* [dynamic] ... */` summary lines into rendered pseudocode identically before and after `.zeusdb` reopen.

---

## 3. Kernel (KDNet / EXDI), Hypervisor (QMP) & Time-Travel Debugging (TTD)

- **Windows KDNet & EXDI ([`kdnet.rs`](../crates/zeus-dynamic/src/kdnet.rs), zero `unsafe`)**:
  - Self-contained pure-Rust **AES-256-GCM** implementation (verified against NIST SP 800-38D Test Cases 15 & 16 and cross-checked live over UDP against OpenSSL 4.1.0 `libcrypto.dylib`), `KdNetKey::from_dotted_base36`, `KdManipulateState` codec, UDP `KdNetClient`, and `ExdiKdNetAdapter`.
- **QEMU QMP & Hypervisor Session ([`hypervisor.rs`](../crates/zeus-dynamic/src/hypervisor.rs), zero `unsafe`)**:
  - Pure-Rust `QmpClient` (`qmp_capabilities`, async event draining, `query-status`, `stop`, `cont`, `human-monitor-command`, `savevm`/`loadvm`) paired with `GdbRspClient` in `HypervisorDebugSession`.
- **Intel PT, ARM CoreSight ETMv4 & Time-Travel Session ([`ttd.rs`](../crates/zeus-dynamic/src/ttd.rs), zero `unsafe`)**:
  - Binary packet decoders for **Intel PT** (`PSB`, `PSBEND`, `MODE.Exec`, `TNT-8`/`TNT-64`, `TIP`/`TIP.PGE`/`TIP.PGD`/`FUP` with IP compression) and **ARM CoreSight ETMv4** (`A-Sync`, `TraceInfo`, `TraceOn`, `Context`, `ExactMatchAddress`, `ShortAddress`, `LongAddress32`/`LongAddress64`, `Atom` Formats 1–6).
  - Deterministic `TimeTravelSession` (`HZTT` container) supporting `step`, `reverse_step`, `continue`, `reverse_continue`, `seek`, `watch_history`, and `reverse_watchpoint` with exact register/memory restoration, exposed via `zeus_ttd` and [`debugger_panel.rs`](../crates/zeus-ui/src/debugger_panel.rs).

---

## 4. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. Phase M15 Verification Suites (`2.96s` total across all 3 suites)
1. **Offline Crash Dumps + Native ARM64/x86_64 + Remote `zeus-stub` (`benchmarks/m15/verify_m15_dumps_and_native.py` — `1.23s`)**:
   - Verified Windows Minidump (`MDMP`) inspection, 2-thread `CONTEXT`, `PEB.BeingDebugged == 1` + `Ldr` module walk, virtual memory read, mounting + SSA decompilation, and `.zeusdb` reopen.
   - Verified Windows Kernel Dump (`PAGEDU64`) BugCheck `0xEF` and real 4-level x64 CR3 translation across both 4 KiB and 2 MiB large pages.
   - Verified real Clang `-O2` `arm64` & `x86_64` native binaries, consent-gated `live_attach_check`, `zeus-stub --self-test`, and live `zeus-stub` TCP RSP + `qZeus.ProbeInstall`/`qZeus.ProbeDrain`.
2. **Stealth `zeus-probe` + Live ARM64/x86_64 Detour & Zero-`.text`-Patch + Feedback Loop (`benchmarks/m15/verify_m15_probe_feedback.py` — `1.32s`)**:
   - Compiled Rhai + WAT Wasm filter probe plans (`< 100 KB`, `zero_text_patch == true` for HW-BP).
   - Executed real Clang-compiled `arm64` (native) and `x86_64` (Rosetta 2) targets running live `MAP_JIT`/`PROT_RWX` trampolines AND live zero-`.text`-patch stealth page-guard hooks (`.text` SHA-256 verified unchanged) writing into lock-free `ZEUSPRB1` `mmap(MAP_SHARED)` ring buffers.
   - Verified `zeus_probe ingest_ring` auto-annotates `zeus_decompile_ssa` with `secret_target_mul` + `"ZEUS_M15_SECRET_TOKEN"` and survives `.zeusdb` save/reopen with 100% line-for-line parity.
3. **Kernel KDNet + QMP Hypervisor + Intel PT / CoreSight + TTD (`benchmarks/m15/verify_m15_kernel_ttd.py` — `0.41s`)**:
   - Verified live loopback TCP QMP server (`stop`, `savevm`, `cont`) and live loopback UDP AES-256-GCM KDNet responder backed by OpenSSL 4.1.0 `libcrypto.dylib`.
   - Verified binary Intel PT & ARM CoreSight ETMv4 packet decoding and multi-write TTD playback (`continue`, `reverse_step`, `reverse_continue`, `watch_history` exact byte restoration) + `.zeusdb` save/reopen parity.

### B. Workspace Quality, Zero-`unsafe` Audit & M10–M14.8 Regression Sweep
- `cargo fmt --check`: **0 diffs**.
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**.
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (including unsandboxed loopback tests in `zeus-dynamic` 5/5 and `zeus --test suite` `cli_debug_info_and_loopback_gdb_rsp_work_end_to_end`).
- **Zero-`unsafe` audit**: Verified clean (only `#![forbid(unsafe_code)]` and doc comments) across `crates/zeus-formats/src` (including `minidump.rs`), `crates/zeus-sleigh/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, `crates/zeus-ir/src/{mba,smt,deobf,structured}.rs`, and `crates/zeus-dynamic/src/{trace,devirt,unpack,dump_session,remote_stub,probe,kdnet,hypervisor,ttd}.rs`.
- **M14 / M14.5 / M14.8**: All 6 suites passed (`14.89s` total).
- **M13 / M13.5**: `verify_m13_5_sota.py` (`9.82s`), `verify_m13_dotnet.py` (`1.54s`), `verify_m13_android.py` (`0.66s`), `verify_m13_il2cpp_r2r.py` (`0.63s`) — **all passed**.
- **M12**: `verify_m12_workspace.py` (`2.27s`), `verify_m12_real_dsc.py` (`10.372s`), `verify_m12_hard_cases.py` (`2.11s`), `verify_m12_objc_swift.py` (`22.48s`) — **all passed**.
- **M11**: `verify_m11_compiler_gauntlet.py` (`60/60`), `verify_m11_extreme.py` (`105/105`) — **all passed**.
- **M10**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, and `verify_semantics.py` — **all passed**.

---

## 5. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M15) | Frida | WinDbg / TTD | x64dbg | QEMU + GDB |
|---|---|---|---|---|---|
| **Detection Footprint** | Pure-Rust `< 100 KB` payload, zero V8/GLib/named-socket artifacts, `ZEUSPRB1` SHM ring + zero-`.text`-patch HW-BP mode | Injects V8/QuickJS `frida-agent.so` + `frida-server` TCP/named pipes (heavily fingerprinted) | Kernel/TTD low-level attach (`DbgEng`), heavy runtime trace recorder | User-mode GUI debugger; anti-debug plugins (ScyllaHide) needed externally | Hypervisor-invisible ring-0 debug, lacks built-in static decompiler |
| **Static↔Dynamic Feedback** | Live `ZEUSPRB1`/TTD observations auto-annotate `zeus_decompile_ssa` & persist in `.zeusdb` | Separate JS scripts; no integrated static IR/SSA decompiler | Manual `!analyze`/scripted export; no SSA C decompiler | Manual comments/x64dbg db; separate from IDA/Binja | GDB stub only; no integrated SSA decompiler |
| **Offline Crash & Kernel Dumps** | Zero-`unsafe` `MDMP` + `PAGEDU64` (4-level x64 CR3 walker) + live mounting into SSA decompiler | Not supported | Gold-standard symbol/PDB/live-kernel dump engine | No native Windows kernel `.dmp` reader | ELF core / memory dump via monitor |
| **Time-Travel & HW Traces** | Pure-Rust Intel PT + ARM CoreSight ETMv4 decoders + `HZTT` `reverse-step`/`reverse-continue`/`watch_history` | Not built-in | Production WinDbg TTD (x86/x64/ARM64 Windows user-mode) | Trace record view, limited reverse memory diff | Record/replay in TCG mode only (slow under KVM) |

### Known Scope Boundaries (Honest Engineering Notes)
1. **Host-Executed vs. Cross-Target / Protocol-Verified Backends**: Because this host runs macOS Apple Silicon (`arm64` + Rosetta 2 `x86_64`) without local `qemu-system-*`, Windows, Linux, or FreeBSD/OpenBSD kernels, live native process execution and JIT/page-guard instrumentation were verified directly on macOS `arm64` and `x86_64`. Windows (`windows-sys`), Linux ARM64/RISC-V (`PTRACE_GETREGSET`), and FreeBSD/OpenBSD (`PT_*`) native backends are implemented behind `#[cfg(target_os = ...)]` gates, while Minidump/PAGEDU64, KDNet (cross-checked against OpenSSL 4.1.0), QEMU QMP, ADB/`usbmuxd`, Intel PT, CoreSight ETMv4, and `zeus-stub` were verified end-to-end against deterministic fixtures and live loopback servers.
2. **macOS `task_for_pid` Host Entitlements**: On stock macOS with SIP enabled, attaching via `task_for_pid` to external third-party/system PIDs requires debug entitlements (`com.apple.security.cs.debugger`) or root; HoZ enforces `validate_live_attach_consent` and surfaces clear diagnostic errors when OS entitlements are absent.
3. **Production Hardware PT/ETMv4 Sideband & ObjC/ART Runtime Injection**: `decode_intel_pt` and `decode_coresight_etmv4` decode core control-flow/address/sync packets cleanly, and `compile_probe_plan` compiles descriptors + ARM64/x86_64 detours; full multi-CPU Linux `perf.data` AUX sideband demuxing and live unprivileged ART/ObjC runtime trampoline injection on non-jailbroken mobile devices remain out-of-scope beyond `zeus-stub` / `adb` / `usbmuxd` debuggable transports.
