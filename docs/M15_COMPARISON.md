# M15 Stealth Dynamic Instrumentation & Universal Debugging

**Phase M15 + M15.8 verification is complete.** Hand of Zeus now provides a unified, pure-Rust debugging, offline crash dump analysis (including `FDMPDUMP` bitmaps and `KDBG` deobfuscation), in-vivo stealth live instrumentation (`libzeus_probe` + `ZEUSPRB1`), kernel/hypervisor transport (Microsoft KDNet v2 `KNDT` + QEMU QMP TCP/`AF_UNIX`), CFG-driven hardware trace decoding (Intel PT / Linux `perf.data` `PERFILE2` + ARM IHI 0064 CoreSight ETMv4), and deterministic Time-Travel Debugging (`TTD`) suite integrated directly with `Workspace`, `zeus_decompile_ssa`, [`debugger_panel.rs`](../crates/zeus-ui/src/debugger_panel.rs), and `.zeusdb` (`redb`) persistence.

---

## 1. Complete Native User-Mode Debuggers, Remote `zeus-stub` & Offline Crash Dumps

### A. Native User-Mode Debugger Backends ([`native.rs`](../crates/zeus-dynamic/src/native.rs))
- **Consent-Gated Process Attach & Spawn**: All live OS attach/spawn entry points require explicit user consent (`validate_live_attach_consent`).
- **Expanded Multi-OS Backends, Module Maps & Hardware Breakpoints**:
  - **macOS ARM64 & x86_64 (`mach2`)**: `task_for_pid`, Mach exception ports (`EXC_MASK_BREAKPOINT | EXC_MASK_BAD_ACCESS`), `ARM_THREAD_STATE64` / `x86_THREAD_STATE64` register read/write, single-step (`mdscr_el1` / `RFLAGS.TF`), `step_over_breakpoint`, live loaded image & ASLR slide enumeration (`TASK_DYLD_INFO` `dyld_all_image_infos` -> `NativeModuleInfo`), and hardware breakpoints/watchpoints (`ARM_DEBUG_STATE64` `bvr`/`bcr`/`wvr`/`wcr`, `x86_DEBUG_STATE64` `dr0..dr3`/`dr7`).
  - **Windows (`windows-sys`, `#[cfg(target_os = "windows")]`)**: Audited against `windows-sys 0.61.2`: `DebugActiveProcess`, `CreateProcessW` (`DEBUG_ONLY_THIS_PROCESS`), `WaitForDebugEventEx` / `ContinueDebugEvent`, `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)` & `TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32` (`Module32FirstW`/`Module32NextW`), `GetThreadContext`/`SetThreadContext` (`DR0`–`DR3`, `DR7`, trap flag `0x100`), `ReadProcessMemory` / `WriteProcessMemory`, and `IsWow64Process`.
  - **Linux x86_64, ARM64 & RISC-V (`nix` + `libc`)**: `PTRACE_GETREGS`/`SETREGS` + `POKEUSER` DR0–DR3 on `x86_64`; `PTRACE_GETREGSET`/`SETREGSET` (`NT_PRSTATUS`) on `aarch64` & `riscv64`/`riscv32`, plus `/proc/<pid>/maps` module enumeration.
  - **FreeBSD / OpenBSD (`libc`)**: `PT_ATTACH`, `PT_DETACH`, `PT_CONTINUE`, `PT_STEP`, `PT_IO` (`PIOD_READ_D`/`PIOD_WRITE_D`), `PT_GETREGS`.

### B. Pure-Rust Offline Crash Dump Readers ([`minidump.rs`](../crates/zeus-formats/src/minidump.rs) & [`dump_session.rs`](../crates/zeus-dynamic/src/dump_session.rs), zero `unsafe`)
- **Windows Minidump (`MDMP`)**: Parses `SystemInfoStream`, `MiscInfoStream`, `ModuleListStream`, `ThreadListStream` (full AMD64/ARM64/x86 `CONTEXT` decoding), `ExceptionStream`, `MemoryListStream`, `Memory64ListStream`, `MemoryInfoListStream`, and recovers `TEB` -> `PEB` (`BeingDebugged`, `ImageBaseAddress`, `Ldr->InMemoryOrderModuleList`).
- **Windows Kernel Crash Dump (`PAGEDU64` + `FDMPDUMP`/`RDMPDUMP`/`SDMPDUMP` Bitmap Dumps)**: Parses `DUMP_HEADER64`, `BugCheckCode` + `BugCheckParameter[1..4]`, contiguous `PHYSICAL_MEMORY_DESCRIPTOR` runs AND sparse **bitmap kernel dumps** with O(1) 64-byte prefix-popcount PFN lookups, embedded `CONTEXT` + `EXCEPTION_RECORD`, and walks **4-level x86-64 CR3 page tables** (`PML4` -> `PDPT` 1 GiB -> `PD` 2 MiB -> `PT` 4 KiB).
- **`KDBG` Deobfuscation**: Implements pure-Rust `deobfuscate_kdbg` / `encode_kdbg` reversing Windows' `(KiWaitNever, KdDebuggerDataBlock VA, KiWaitAlways)` ROL/byteswap/XOR encoding to recover `KernBase`, `PsLoadedModuleList`, `PsActiveProcessHead`, `PspCidTable`, and `MmPfnDatabase`, exposed via `zeus_debug_dump` `action='kdbg_deobfuscate'`.
- **Live Mounting**: `DumpDebugSession::build_analysis()` projects crash dump memory & module symbols into `Workspace`, allowing immediate `zeus_decompile_ssa` analysis and `.zeusdb` save/reopen parity via `zeus_debug_dump`.

### C. Remote `zeus-stub` & Mobile Transports ([`remote_stub.rs`](../crates/zeus-dynamic/src/remote_stub.rs) & [`zeus-stub.rs`](../binaries/zeus/src/bin/zeus-stub.rs), zero `unsafe`)
- Pure-Rust `zeus-stub` CLI supporting both demo loopback (`--self-test`) and **live OS process attach/spawn** (`--attach <pid> --consent`, `--spawn <path> --consent`), wired via `ZeusStubServer::spawn_live` to `NativeProcessHandle`.
- Speaks standard GDB RSP + `qZeus.Info`, `qZeus.Modules` (live modules & ASLR slide), `qZeus.ProbeInstall`, `qZeus.ProbeIngest:<shm_path>`, and `qZeus.ProbeDrain`.
- Pure-Rust **Android `adb` smart-socket** packet/forward codec (`host:forward:tcp:<port>;localabstract:...`) and **Apple `usbmuxd`** 16-byte header + XML-plist framing (`ListDevices`, `Connect`, `Result`).

---

## 2. Stealth Dynamic Instrumentation (`zeus-probe`) & Static↔Dynamic Feedback Loop

- **Hook Compiler & Expanded Relocating Detour Engine ([`probe.rs`](../crates/zeus-dynamic/src/probe.rs), zero `unsafe`)**:
  - Compiles sandboxed Rhai hook scripts (`hook_inline`, `hook_hwbp`, `hook_syscall`, `hook_objc`, `hook_swift`, `hook_art`, `hook_clr`) and fuel-bounded WAT/Wasm filter predicates (`wasmi` + `wat`) into `< 100 KB` plans (`MAX_PROBE_PAYLOAD_BYTES = 100 * 1024`).
  - **ARM64 & x86_64 Instruction-Relocating Detours + Bridges**: Relocates `ADR`/`ADRP`/`B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/64-bit `LDR Xt` + 32-bit `LDR Wt` literals (ARM64), and `RIP`-relative operands including `> ±2 GiB` displacements via `r11` / `CALL` / `JMP` / `Jcc` via `iced-x86` (x86_64), plus `emit_arm64_hook_bridge` and 16-byte stack-aligned `emit_x86_64_hook_bridge`.
- **In-Vivo C Probe Runtime Library (`probe_runtime_c_source` -> `libzeus_probe.dylib` / `.so`)**:
  - Exported via `zeus_probe` `action='export_runtime_c'` and compiled zero-warning with `-Os -Wall -Wextra -Werror` (`18,264` bytes stripped on `x86_64`; `51,672` bytes Mach-O 3-segment 16KB-page aligned on `arm64`).
  - Injected into **100% unmodified binaries** via `DYLD_INSERT_LIBRARIES` / `LD_PRELOAD` with automatic `MH_EXECUTE` ASLR slide discovery and static-offset normalization.
  - Supports `mode=inline` (`MAP_JIT`/`PROT_RWX` relocated prologue detours + `mach_vm_protect(VM_PROT_COPY)`) and **`mode=stealth`** (macOS `ARM_DEBUG_STATE64` hardware breakpoints + JIT return stub capturing `FunctionEnter` args + `FunctionExit` return values across multiple calls with **0 `.text` bytes touched**; `mprotect(PROT_NONE)` page-guard fallback for Linux/x86_64).
- **Lock-Free Shared-Memory Ring (`ZEUSPRB1`) & Static↔Dynamic Feedback Loop**:
  - Zero-copy `mmap(MAP_SHARED)` lock-free ring (`PROBE_RING_MAGIC = 0x5A45555350524231`) with zero V8, GLib, or Frida-server named-socket artifacts.
  - `zeus_probe` (`ingest_ring` / `apply_feedback`) merges observed calls, resolved indirect targets, and decrypted heap/stack strings into `Workspace::m15_dynamic_feedback` (persisted in `.zeusdb` under `workspace_m15_dynamic_v1`), auto-annotating `zeus_decompile_ssa` identically before and after `.zeusdb` reopen.

---

## 3. Kernel (KDNet v2 / EXDI), Hypervisor (QMP) & CFG-Driven Time-Travel Debugging (TTD)

- **Windows KDNet & EXDI ([`kdnet.rs`](../crates/zeus-dynamic/src/kdnet.rs), zero `unsafe`)**:
  - Self-contained pure-Rust **AES-256-GCM** implementation (verified against NIST SP 800-38D Test Cases 15 & 16 and cross-checked live over UDP against OpenSSL 4.1.0 `libcrypto.dylib`).
  - Supports both HoZ v1 framing and **Microsoft KDNet v2** (`KDNET_V2_MAGIC = "KNDT"` 11-byte header + AAD, 56-byte WDK `DBGKD_MANIPULATE_STATE64`, and `KdNetKey::from_microsoft_base36` 4×u64 LE WinDbg key format), exposed via `zeus_ttd` `kdnet_probe` (`protocol: "ms_v2"`).
- **QEMU QMP & Hypervisor Session ([`hypervisor.rs`](../crates/zeus-dynamic/src/hypervisor.rs), zero `unsafe`)**:
  - Pure-Rust `QmpClient` over both TCP and **`AF_UNIX` (`unix:///...`)** sockets, supporting `qmp_capabilities`, async event draining, `query-status`, `stop`, `cont`, `human-monitor-command`, `savevm`/`loadvm`, **`pmemsave`**, and **`dump-guest-memory`**, paired with `GdbRspClient`.
- **CFG-Driven Intel PT, Linux `perf.data` (`PERFILE2`) & ARM IHI 0064 CoreSight ETMv4 ([`ttd.rs`](../crates/zeus-dynamic/src/ttd.rs), zero `unsafe`)**:
  - **Linux `perf.data` (`PERFILE2`) AUX Parser**: Extracts `PERF_RECORD_MMAP`/`MMAP2` segments and concatenates `PERF_RECORD_AUXTRACE` hardware payloads (`zeus_ttd` `action='decode_perf_data'`).
  - **CFG-Driven Reconstruction**: `reconstruct_pt_trace` and `reconstruct_etmv4_trace_with_analysis` walk `Analysis` static CFG edges (`Flow::Linear`, `Jump`, `Call` + shadow return stack, `Conditional` consuming TNT/Atom bits, `Return`) to pinpoint the exact indirect call/branch instruction address paired with `TIP`/`Address` packets.
  - **ARM IHI 0064 CoreSight ETMv4**: Spec-compliant bit-packed Short (`0x95`/`0x96`, 1- and 2-byte continuation), Long 32 (`0x9A`/`0x9B`), Long 64 (`0x9D`/`0x9E`), and 3-slot `addr_reg` Exact Match (`0x90..=0x92`) decoding + encoding.
  - Deterministic `TimeTravelSession` (`HZTT` container) supporting `step`, `reverse_step`, `continue`, `reverse_continue`, `seek`, `watch_history`, and `reverse_watchpoint`.

---

## 4. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. Phase M15 & M15.8 Verification Suites (`4.66s` total across all 4 suites)
1. **Offline Crash Dumps + Native ARM64/x86_64 + Remote `zeus-stub` (`benchmarks/m15/verify_m15_dumps_and_native.py` — `0.72s`)**:
   - Verified Windows Minidump (`MDMP`) inspection, 2-thread `CONTEXT`, `PEB.BeingDebugged == 1` + `Ldr` module walk, virtual memory read, mounting + SSA decompilation, and `.zeusdb` reopen.
   - Verified Windows Kernel Dump (`PAGEDU64`) BugCheck `0xEF` and real 4-level x64 CR3 translation across both 4 KiB and 2 MiB large pages.
   - Verified real Clang `-O2` `arm64` & `x86_64` native binaries, consent-gated `live_attach_check`, `zeus-stub --self-test`, and live `zeus-stub` TCP RSP + `qZeus.ProbeInstall`/`qZeus.ProbeDrain`.
2. **Stealth `zeus-probe` + Live ARM64/x86_64 Detour & Zero-`.text`-Patch + Feedback Loop (`benchmarks/m15/verify_m15_probe_feedback.py` — `1.15s`)**:
   - Compiled Rhai + WAT Wasm filter probe plans (`< 100 KB`, `zero_text_patch == true` for HW-BP) and ingested live `ZEUSPRB1` rings into `zeus_decompile_ssa` with `.zeusdb` parity.
3. **Kernel KDNet + QMP Hypervisor + Intel PT / CoreSight + TTD (`benchmarks/m15/verify_m15_kernel_ttd.py` — `0.41s`)**:
   - Verified live loopback TCP QMP server (`stop`, `savevm`, `cont`), live UDP AES-256-GCM KDNet (OpenSSL 4.1.0), Intel PT & ETMv4 decoding, and multi-write TTD playback (`continue`, `reverse_step`, `reverse_continue`, `watch_history`) + `.zeusdb` parity.
4. **Phase M15.8 Domination Suite (`benchmarks/m15/verify_m15_8_domination.py` — `2.38s`, all 4 pillars)**:
   - **Pillar 1 (In-Vivo Unmodified Instrumentation)**: Compiled `libzeus_probe.dylib` via `export_runtime_c` and injected via `DYLD_INSERT_LIBRARIES` into 100% unmodified ARM64 (`inline` + `ARM_DEBUG_STATE64` `stealth`) and x86_64 Rosetta 2 (`inline`) binaries with PIE ASLR; verified `text_intact=1` inside stealth runs, multi-call `FunctionEnter`+`FunctionExit` telemetry, ASLR-normalized PCs matching static Mach-O VAs, recovered `"ZEUS_LIVE_KEY"` / `"ZEUS_SECOND_HIT"` in `zeus_decompile_ssa`, and `.zeusdb` reopen parity.
   - **Pillar 2 (Live-Process `zeus-stub`)**: Launched live child binary, rejected unconsented `--spawn`, attached with `zeus-stub --attach <pid> --consent`, and verified live `qZeus.Modules` + `qZeus.ProbeIngest` + `qZeus.ProbeDrain`.
   - **Pillar 3 (CFG-Driven PT `perf.data` + IHI 0064 ETMv4)**: Wrapped x86_64 PT into `PERFILE2` `perf.data` (`MMAP2`+`AUXTRACE`) and decoded IHI 0064 ARM64 ETMv4 against compiled Clang binaries, pinpointing the exact indirect `call` / `br` instruction PCs via static CFG walking.
   - **Pillar 4 (`FDMPDUMP` + `KDBG` + KDNet v2 + QMP `AF_UNIX`)**: Parsed sparse `FDMPDUMP` kernel bitmap dump, deobfuscated `KDBG` (`KernBase`, `PsLoadedModuleList`), queried live OpenSSL-backed Microsoft KDNet `ms_v2` UDP responder, and ran `pmemsave` over QEMU QMP `AF_UNIX`.

### B. Workspace Quality, Zero-`unsafe` Audit & M10–M14.8 Regression Sweep
- `cargo fmt --check`: **0 diffs**.
- `YRX_REGENERATE_MODULES_RS=false cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings across all 16 crates**.
- `YRX_REGENERATE_MODULES_RS=false cargo test --workspace -j 2`: **100% pass across all 16 crates** (including unsandboxed loopback tests in `zeus-dynamic` 5/5 and `zeus --test suite` `cli_debug_info_and_loopback_gdb_rsp_work_end_to_end`).
- **Zero-`unsafe` audit**: Verified clean (`#![forbid(unsafe_code)]` and doc comments only) across `crates/zeus-formats/src`, `crates/zeus-sleigh/src`, `crates/zeus-android/src`, `crates/zeus-dotnet/src`, `crates/zeus-ir/src/{mba,smt,deobf,structured}.rs`, and `crates/zeus-dynamic/src/{trace,devirt,unpack,dump_session,remote_stub,probe,kdnet,hypervisor,ttd}.rs`.
- **M14 / M14.5 / M14.8**: All 6 suites passed (`13.67s` total).
- **M13 / M13.5**: `verify_m13_5_sota.py` (`8.92s`), `verify_m13_dotnet.py` (`2.77s`), `verify_m13_android.py` (`0.52s`), `verify_m13_il2cpp_r2r.py` (`0.61s`) — **all passed**.
- **M12**: `verify_m12_workspace.py` (`2.41s`), `verify_m12_real_dsc.py` (`9.862s`), `verify_m12_hard_cases.py` (`2.09s`), `verify_m12_objc_swift.py` (`19.02s`) — **all passed**.
- **M11**: `verify_m11_compiler_gauntlet.py` (`60/60`), `verify_m11_extreme.py` (`105/105`) — **all passed**.
- **M10**: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, and `verify_semantics.py` (`libzstd` + `liblz4`) — **all passed**.

---

## 5. Honest Engineering Comparison vs. SOTA

| Dimension | Hand of Zeus (M15.8) | Frida | WinDbg / TTD | x64dbg | QEMU + GDB |
|---|---|---|---|---|---|
| **Detection & Runtime** | In-vivo `< 40 KB` (`x86_64`) / 3-page (`arm64`) C runtime + `< 100 KB` plan, zero V8/GLib/named-socket artifacts, `ZEUSPRB1` SHM ring + `ARM_DEBUG_STATE64` zero-`.text`-patch stealth | Injects V8/QuickJS `frida-agent.so` + `frida-server` TCP/named pipes (heavily fingerprinted) | Kernel/TTD low-level attach (`DbgEng`), heavy runtime trace recorder | User-mode GUI debugger; anti-debug plugins needed externally | Hypervisor-invisible ring-0 debug, lacks built-in static decompiler |
| **Static↔Dynamic Feedback** | Live `ZEUSPRB1`/TTD/PT/ETMv4 observations + ASLR normalization auto-annotate `zeus_decompile_ssa` & persist in `.zeusdb` | Separate JS scripts; no integrated static IR/SSA decompiler | Manual `!analyze`/scripted export; no SSA C decompiler | Manual comments/x64dbg db; separate from static decompilers | GDB stub only; no integrated SSA decompiler |
| **Offline Crash & Kernel Dumps** | Zero-`unsafe` `MDMP` + `PAGEDU64` + `FDMPDUMP` bitmap dumps + `KDBG` deobfuscation + 4-level x64 CR3 walker + live SSA mounting | Not supported | Gold-standard symbol/PDB/live-kernel dump engine | No native Windows kernel `.dmp` reader | ELF core / memory dump via monitor |
| **Time-Travel & HW Traces** | Pure-Rust CFG-driven Intel PT + `perf.data` `PERFILE2` + ARM IHI 0064 CoreSight ETMv4 + `HZTT` `reverse-step`/`reverse-continue`/`watch_history` | Not built-in | Production WinDbg TTD (x86/x64/ARM64 Windows user-mode) | Trace record view, limited reverse memory diff | Record/replay in TCG mode only (slow under KVM) |

### Known Scope Boundaries (Honest Engineering Notes)
1. **Host-Executed vs. Cross-Target / Protocol-Verified Backends**: Because this host runs macOS Apple Silicon (`arm64` + Rosetta 2 `x86_64`) without local `qemu-system-*`, Windows, Linux, or FreeBSD/OpenBSD kernels, live native process execution, `libzeus_probe` `DYLD_INSERT_LIBRARIES` injection (`arm64` `inline` + `ARM_DEBUG_STATE64` `stealth`, `x86_64` `inline`), and `zeus-stub --attach` were verified directly on macOS. Note: on Rosetta 2 `x86_64`, JIT-translated code prevents `mprotect(PROT_NONE)` page-guard trapping on `__TEXT`, whereas `mode=inline` works natively under Rosetta 2. Windows (`windows-sys` 0.61.2), Linux (`PTRACE_GETREGSET` + `/proc/<pid>/maps`), and FreeBSD/OpenBSD (`PT_*`) backends are audited and implemented behind `#[cfg(target_os = ...)]` gates; Minidump/PAGEDU64/FDMPDUMP+KDBG, Microsoft KDNet v2 (OpenSSL 4.1.0), QEMU QMP TCP+`AF_UNIX`, ADB/`usbmuxd`, Intel PT/`perf.data`, CoreSight ETMv4, and `zeus-stub` were verified end-to-end against deterministic fixtures and live loopback servers.
2. **macOS `task_for_pid` Host Entitlements**: On stock macOS with SIP enabled, attaching via `task_for_pid` to external PIDs requires `com.apple.security.get-task-allow` on the target (or `com.apple.security.cs.debugger` / root); HoZ enforces `validate_live_attach_consent` and surfaces clear diagnostic errors when OS entitlements are absent.
3. **Production Multi-CPU Kernel Sideband & Mobile Unprivileged Injection**: Full multi-CPU Linux `perf.data` sample-time TSC/CPU interleaving across >1 core and unprivileged ART/ObjC runtime injection on non-jailbroken mobile devices remain out-of-scope beyond `zeus-stub` / `adb` / `usbmuxd` debuggable transports.
