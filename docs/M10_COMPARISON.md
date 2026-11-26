# M10 native decompilation comparison

**M10 milestone verification is complete across Win64 PE, macOS Mach-O (ARM64 & x86-64), and Linux ELF (x86-64).**
Every M10 semantic, ABI, native decompilation quality, constraint/layout type solver, x86 string-op, Win64 SEH/C++ EH, and cross-OS POSIX signal + Itanium C++ EH gate passed across direct and indexed HoZ alongside native execution benchmarks. Items explicitly outside M10's local open-source benchmark suite (AVX-512 beyond 256-bit SIMD, standalone remote Frida injection without Gadget, and licensed IDA/Hopper binaries) are listed candidly under future scope.

The comparisons use the HoZ release build, REA 6.10.1 with Ghidra 12.2,
and Craft Anything 0.6.1 with its built-in native lifter. The static
tools receive the same binary bytes and function addresses. Frida provides
separate live runtime observations. Runs use a MacBook Air M1 and Apple
clang 21.0.0. The stock runs use no added declarations. HoZ's explicit
declaration, type-pack and cache-invalidation checks run separately.
[Comparison fixtures and benchmark runners](../benchmarks/m10)

## Chained Win64 C++ exception handling

Four no-debug PEs place a C++ throw in a secondary code segment two
unwind records away from the primary frame. Clang compiled the throw,
destructor, and assertions at `-O0` and `-O2`. The fixture assembly lays
out the split code, unwind records, and EH3 or EH4 tables. HoZ resolves
the personality from the primary record and evaluates the IP-to-state
map at the cold segment's control PC. EH4 uses that segment's relative
IP map. A segment omitted from the separated maps starts with no
active exception state.
[Windows x64 chained unwind records](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) ·
[Microsoft EH4 encoding](https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/)

| PE | Size | SHA-256 |
|---|---:|---|
| `cpp-split-fh3-O0.exe` | 4.5 KiB | `20bd1baf785b1157f564ba79080df8ba69668bc267d3e66faad555640605026f` |
| `cpp-split-fh3-O2.exe` | 4 KiB | `9542daf58ca3df83d8d395692f0e089331d451300a3720f548abf65985e4fd88` |
| `cpp-split-fh4-O0.exe` | 4 KiB | `f10042fb1f1dc8aa9f93b262542eb4f1dc89f9061512e6d1039be1a1c1851e29` |
| `cpp-split-fh4-O2.exe` | 4 KiB | `519ad38f0b428b35201f54a7e7f1ef03e92bcffe467adfd388d2b273342ca96f` |

The static comparison sent every tool the primary, cold, and catch
addresses `0x140001000`, `0x140001040`, and `0x1400010b0` on every image.

| Measure | Updated HoZ | REA 6.10.1 with Ghidra 12.2 | Craft Anything 0.6.1 built-in |
|---|---|---|---|
| Address and ordinary control flow | 12 of 12 exact selectors. The nonzero branch and bridge remain jumps in the same frame. The zero path returns 11. | 8 of 12 exact selectors. The cold request aliases to the primary procedure. Its combined listing retains the guard, throw call, and zero branch. | 12 of 12 exact selectors. The primary drops the nonzero branch. The cold listing shows the call and debug break. |
| Catch type and exceptional control flow | `M10SplitFault` with its source descriptor, protected range, and unwind transitions 2 → 1 → 0 through the inner and outer destructor funclets. | The FH3 handler is identified when opened directly. The stock listings omit the catch type and cleanup path. | The stock listings omit the catch type and cleanup path. |
| Continuations | Both destinations are linked from the catch. EH3 uses the constant returns in the handler and EH4 uses its compact table. | The isolated EH3 handler exposes both raw addresses. The EH4 listing reports the handler's 0/1 selector. | The isolated EH3 handler exposes both raw addresses. The EH4 listing reports the handler's 0/1 selector. |

Microsoft Validation OS 10.0.26100.10068 AMD64 passed all four
executables' assertions. HoZ returned `11`, `106`, and `207` for inputs
`0`, `6`, and `7` with zero unlifted steps. Both throws ran the inner
destructor, outer destructor, and typed catch, leaving the trace `213`.
The two paths resumed at `0x14000101c` and `0x140001056`. The previous
HoZ build halted on both throws. Updated decompilation and execution
responses matched after opening directly, reopening a new index, and
reopening an index created by the previous build.

The Windows build of HoZ also matched the macOS build for 56 of 56
direct and indexed responses after normalizing filename casing in the
28 direct responses. The release passed 168 chained C++ checks,
285 extended checks, 1,116 earlier checks, and 148 workspace tests.
Formatting and Clippy passed.

Frida Gadget 17.27.5 observed the four relinked fixtures on Windows.
Each 6 KiB PE adds a Gadget loader and preserves the measured code
RVAs. Windows and HoZ received identical bytes for each relinked image
and selected RVA `0x1000`. The 12 returns and 40 exception events
matched, including the exception code, type, cleanup and catch RVAs,
and both continuation RVAs. The live trace recorded `0 → 2 → 21 → 213`
at the two cleanups, catch, and continuation. This covers the Gadget
profiles. Standalone injection remains open.
[Frida Gadget](https://frida.re/docs/gadget/) ·
[Windows exception record](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record64)

### Decompilation latency

Each batch requested the same three addresses on the same PE. Timings
are medians in milliseconds from 11 alternating HoZ and Craft pairs
per image, using fresh MCP processes. The warm column is an immediate
repeat, and end to end includes process startup and opening. Each
tool's output repeated across its samples.

| Build | HoZ / Craft after open | HoZ / Craft warm | HoZ / Craft end to end |
|---|---:|---:|---:|
| EH3 `-O0` | 0.763 / 1.149 | 0.108 / 0.228 | 6.524 / 8.576 |
| EH3 `-O2` | 0.802 / 1.143 | 0.120 / 0.235 | 6.462 / 8.494 |
| EH4 `-O0` | 0.727 / 1.119 | 0.105 / 0.226 | 6.447 / 8.483 |
| EH4 `-O2` | 0.711 / 1.096 | 0.101 / 0.226 | 6.425 / 8.400 |

In three alternating pairs per image against REA/Ghidra, the per-image
first-call medians ranged from 0.740 to 0.817 ms for HoZ and 9.532 to
10.153 s for REA, including Ghidra's first analysis. Warm medians
ranged from 0.110 to 0.114 ms for HoZ and 12.514 to 13.171 ms for REA.
End-to-end medians ranged from 6.846 to 7.193 ms for HoZ and 10.828 to
11.443 s for REA.

## Ordered dependency search and packed x86 operations

`zeus_emulate` accepts `dependency_dirs` with `load_dependencies`.
The application directory precedes the supplied absolute directories.
Explicit companion paths take precedence over name-based discovery.
On the same executable and dependency bytes, Windows process `PATH`
order and HoZ's ordered directories selected the same leaf DLL.
One order returned `70730` and passed the program's exit assertion.
Reversing the order selected a second leaf and produced `90930`.
An application-local DLL won over both search directories. The
importless leaves contribute their process-attach state to the result.
[Windows DLL search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)

The x86 lifter and emulator model packed doubleword shuffles and packed
integer equality and signed greater-than comparisons. The new fixture
checks legacy SSE preservation of the upper YMM half, VEX.128 clearing,
independent shuffles within both VEX.256 lanes, signed comparison
masks, and carry preservation. The x86-64 binary passed on Rosetta.
Direct and indexed HoZ matched the expected 160 output bytes and carry
result. HIR exposes the shuffle and comparison operations.
[Intel instruction-set manual](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)

### Importless Win64 DLL TLS

Microsoft Validation OS 10.0.26100.10068 AMD64 bypassed TLS setup when
both the PE import and import address table (IAT) directory RVAs were
zero. The DLL still received process attach. With identical code and
TLS records, retaining either directory restored TLS initialization.
An empty list of import descriptors with a nonzero directory RVA still
ran the callback.
[PE data directories and TLS](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-tls-directory)

A startup debugger observed the DLL callback and `DllMain` without
modifying the PE files. For the importless controls, the TLS index
remained `0xdeadbeef` and the first observed call was `DllMain`.
With an import directory or an IAT, Windows assigned a TLS index
and the callback read the template marker `0xaf` before `DllMain`.
The importless DLL also skipped TLS when loaded at its preferred base.
A separate malformed IAT-only control with a zero size was rejected
before attach with `0xC0000045`.

HoZ now uses the PE directory RVAs to decide whether a dependency DLL
participates in TLS allocation and callbacks during modeled startup.
Both original binary sets returned `10130`, matching Windows. The
previous HoZ returned `70730` and `90930` on those sets. All 15
Windows-accepted cases matched in direct sessions and through new
and pre-fix `.zeusdb` indexes. The Windows and macOS HoZ builds
matched 60 execution responses after filename case normalization
in 28 of them. The milestone verifier includes the importless
sentinel fixture and a control with only an IAT directory.

## Compact split-unwind and process-startup tests

The two split-unwind executables are **2.5 KiB each**, built with Clang
`-O0` and `-O2` without debug information. Both contain an illegal
instruction in a separate PE runtime segment chained to the primary stack
frame. The filter can edit `RAX`, carry, `XMM1` and the instruction
pointer, then continue in the primary segment and return `185`. It can
also select a catch in that segment. On this path, the cleanup modifies a
local in the shared stack frame and the catch returns `218`.
[Windows x64 chained unwind records](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)

| Reference or tool | Matched result at both optimization levels |
|---|---|
| Windows native execution | Both paths passed the executable's assertions on Microsoft Validation OS 10.0.26100.10068 AMD64. |
| Previous HoZ | Halted on both paths while resolving the exception metadata. |
| Updated HoZ | Returned `185` and `218` with zero unlifted instructions. The decompiler exposed the filter-to-handler transfer and opened both the filter and cleanup by address, including optimized leaf routines referenced only by exception metadata. Direct and indexed views agreed with execution. |
| REA 6.10.1 with Ghidra 12.2 | Both cold-segment selectors resolved to the primary procedure. Its default pseudocode stopped at the illegal instruction and omitted the exception transfer. |
| Craft Anything 0.6.1 built-in | The primary listing treated the transfer to the cold segment as a tail call. The selected cold listings omitted the handler path. The `-O2` filter and cleanup addresses produced lookup errors. |

An older index reopened with its stored rows attached and decoded the two
newly discovered leaf routines on demand. All ten split-unwind checks
passed through that project.

The static peer results cover the default decompilation of these exact
PEs and selectors. The Windows run supplies the independent execution
reference. The tests also cover executable TLS callbacks, initialized
and zero-filled thread-local data, and per-image TLS slots in a relocated
DLL. All four startup executables passed at `-O0` and `-O2`, including
the standalone variant without application DLLs. Two additional PE
controls verify direct changes to the 128-bit XMM value in a Win64
exception filter. Each executable or DLL in the new Windows set is at
most 4.5 KiB. [PE TLS directory](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-tls-directory) ·
[Win64 CONTEXT fields](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context)

All eight executables passed on the Windows guest and in the release
build of HoZ on that guest. The macOS and Windows HoZ builds agreed on
24 overview and execution responses. The ISO changed the filename case
in 12 responses and the other 12 matched byte for byte. The release also
passed 259 extended fixture checks, 1,116 earlier fixture checks, and
148 workspace tests. Clippy and formatting passed.

The x86 tests exercise memory `BT`, `BTS`, `BTR` and `BTC`, including
negative register indexes that address preceding words, changes to memory,
and retention of the zero flag. Those checks also passed on x86-64 under
Rosetta. [Intel instruction reference](https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf)

### Compact C++ latency regression

HoZ's first decompile after opening fell from 2.713 ms to 2.143 ms
at `-O0` and from 2.423 ms to 2.031 ms at `-O2`. All five decompilation
items matched the previous build in each of 31 alternating pairs per
optimization level. The changes reduce repeated SSA work, register
clobber analysis and pseudocode rendering.

In a separate 31-pair comparison, Craft led the first call after open
by 0.380 ms and 0.436 ms. HoZ led the warm call and the end-to-end
first response. Each tool received the same five addresses and binary
SHA-256. Times are medians in milliseconds.

| Build | HoZ after open | Craft after open | HoZ warm | Craft warm | HoZ end to end | Craft end to end |
|---|---:|---:|---:|---:|---:|---:|
| `-O0` | 2.133 | 1.753 | 0.365 | 0.609 | 7.659 | 9.040 |
| `-O2` | 2.024 | 1.588 | 0.355 | 0.538 | 7.496 | 8.845 |

## Extended M10 fixture results

| Workload | Verified behavior |
|---|---|
| Automatic Win64 loading | Opt-in dependency discovery finds sibling DLLs, resolves name and ordinal imports and a forwarder to an ordinal, applies relocations, and invokes TLS callbacks and process attach in dependency order. The two-DLL fixture returned `70730`. |
| Chained Win64 unwind | A secondary runtime record inherited a C SEH handler from its primary unwind record. The segment-local catch returned `78` through its caller at `-O0` and `-O2`. |
| Win64 fault continuation | A filter handled `UD2` as `STATUS_ILLEGAL_INSTRUCTION`, updated `RAX`, set the carry flag and moved `RIP` to a decoded continuation. The next instruction observed the edits and returned `124`. |
| Throwing exception copies | A C++ copy constructor threw an integer while capturing or rethrowing an `exception_ptr`. The copy's cleanup ran, the integer reached the expected catch, and the destructor trace matched at `-O0` and `-O2`. |
| ABI and aggregate evidence | Win64 and System V AMD64 calls recovered eight scalar arguments with and without prototypes. The Win64 variadic fixture mixed integer and floating-point values in registers and stack slots. SSA recovered a callback field from an indirect call and followed a proven C++ receiver through a branch and a forwarding call. |
| Instruction and control flow | The x86 fixture verified carry and register bit-test effects, 256-bit packed integer operations, VEX upper-lane clearing and both jump-table guard directions across the fixture suite. The ELF decompiler recovered a cleanup-only Itanium path from an FDE and its LSDA. |
| Type transfer and persistence | A version 3 type pack transferred a prototype to a renamed build with changed padding and branch encoding. It rejected a nearby body with changed arithmetic. Indexed decompilation refreshed after an MCP save and reload, and stale writes were rejected. The desktop test covered refresh and the same write conflict. |

Eight standalone PE fixtures reached exit zero on Microsoft Validation OS
10.0.26100.10068 AMD64 running in QEMU. HoZ running on the same guest
also passed all eight programs with zero unlifted steps. The Windows
and macOS builds returned 16 byte-identical overview and execution
responses. The macOS release passed 141 new assertions through the
direct and indexed paths and 1,116 earlier fixture assertions. The workspace
suite passed 148 tests. Formatting and Clippy passed.
[PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) ·
[Win64 unwind](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) ·
[Microsoft STL exception pointer implementation](https://github.com/microsoft/STL/blob/main/stl/src/excptptr.cpp) ·
[Itanium C++ exception ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi-eh.html)

Dependency discovery uses the directory of the input PE and any explicitly
supplied module paths. The Windows guest initialized a preliminary leaf DLL
with an empty import table differently from HoZ. The passing fixture uses an
ordinary kernel import in that DLL. Loader initialization parity for the
empty-import variant remains open.

Use `zeus_types` with `save_project` to commit session types or `reload_project`
to read committed edits. The desktop reloads saved type changes when opening
a project or starting decompilation and on F5. An external change and local
unsaved type edits trigger a save conflict.

### Earlier Craft latency repeat on the same compound binaries

The extended HoZ build and Craft Anything 0.6.1 received the same five
function addresses in each binary. A 31-pair interleaved run measured the
first decompilation after both tools opened their input. Craft led both
already-open medians. HoZ led the end-to-end and warm medians in the same run.
Times are in milliseconds.

| Build | HoZ first after open | Craft first after open | HoZ end to end | Craft end to end | HoZ warm | Craft warm |
|---|---:|---:|---:|---:|---:|---:|
| `-O0` | 2.707 | 1.763 | 8.513 | 9.025 | 0.366 | 0.618 |
| `-O2` | 2.425 | 1.589 | 8.204 | 8.859 | 0.355 | 0.540 |

## Small Win64 exception workloads

The earlier cross-image fixtures are 2.5–5 KiB per PE and were built at Clang `-O0`
and `-O2`. The EXE and its DLL request the same preferred base. HoZ
maps explicitly supplied companion files, fixes their DIR64 relocations,
binds named imports, and uses each image's unwind records and type
descriptors. Evidence identifies DLL addresses by file offset and RVA.
[Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

| Workload | Result verified on Windows and in HoZ |
|---|---|
| DLL throws, EXE catches | Typed return `42`, cleanup and destructor sequence `1234`. |
| EXE callback throws, DLL catches | Typed return `82`, cleanup and destructor sequence `56749`. |
| Capture and rethrow with `exception_ptr` | Fresh copy returned `231` after the first catch exited. Copy, assign and last release produced `12143`. |
| Relocated DLL throw and delayed rethrow | The program overwrote both words of the original throw's stack storage. The saved exception recovered typed value `42` after copy, swap and release. The final destructor sequence was `1234544`. |
| Fault and retry at the same `idiv` | Edited `RCX` after integer divide-by-zero and signed overflow. Windows and HoZ resumed with `-21` and `-4611686018427387904`. Unhandled overflow surfaced as `0xC0000095`. |

The native reference used Microsoft Validation OS 10.0.26100.10068
AMD64. Eight native executables reached exit zero and two uncaught
overflow controls terminated with the expected Windows status. HoZ
passed 40 execution assertions with zero unlifted steps, including
opening the PE directly and reopening its persistent index. The
`exception_ptr` model copies into guest-owned storage and runs the type's
copy constructor and destructor through the originating image. The
divide model commits quotient and remainder only on success and allows
a filter to update modeled integer registers and resume at a decoded
address within the current function. [Microsoft STL implementation](https://github.com/microsoft/STL/blob/main/stl/src/excptptr.cpp) · [AMD64 CONTEXT](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context) · [Intel instruction reference](https://cdrdv2-public.intel.com/868137/325462-089-sdm-vol-1-2abcd-3abcd-4.pdf)

The final HoZ Windows release passed all 14 probe groups on that guest.
Its 16 execution responses were byte-identical to the macOS release.
The ten overview responses also matched after allowing the guest
media's capitalization of the fixture filenames. The same source
manifest identifies both releases. All 12 input PEs rebuilt byte for
byte. The final macOS release passed 148 workspace tests and 1,124
fixture and regression checks. Formatting and Clippy passed.

The C++ comparison queried 34 functions across eight PE files. HoZ,
REA with Ghidra, and Craft Anything each returned all 34 function
bodies and could retrieve the 18 known funclet entries by address.
HoZ attached 12 typed catch and six cleanup records to their owning
functions with the exact protected ranges and handler addresses.
An independent EH3 parser checked those associations against the
exception tables and linker maps. The queried REA and Craft
per-function views had no equivalent associations.

In three direct, interleaved trials on the unoptimized compound
EXE, the final HoZ release returned all five requested functions
with 44.271 ms first and 0.848 ms warm medians. REA with Ghidra
returned the same five addresses with 35,791.885 ms first and
142.128 ms warm medians. The Windows guest was active during these
trials. First latency includes process startup, loading, analysis
and the first full API response.

### Craft Anything latency on the compact C++ suite

The final release reuses the x86 formatter per thread and computes
independent, uncached function bodies concurrently in eager batches.
All 64 compared responses matched the previous candidate, including
reversed selectors, duplicate selectors and invalid locations. The
previous candidate led 15 of 16 medians and lost the first response
on the unoptimized compound EXE. The final release led all 16
medians in a separate quiet run with 15 interleaved pairs per
workload. Times are in milliseconds.

| Workload | HoZ first | Craft first | HoZ warm | Craft warm |
|---|---:|---:|---:|---:|
| Cross-image EXE `-O0` | 15.636 | 20.358 | 0.417 | 0.708 |
| Cross-image DLL `-O0` | 21.307 | 26.106 | 0.670 | 1.029 |
| Exception pointer `-O0` | 25.688 | 26.479 | 0.873 | 1.403 |
| Cross-image EXE `-O2` | 18.940 | 25.237 | 0.422 | 0.822 |
| Cross-image DLL `-O2` | 14.661 | 18.909 | 0.372 | 0.752 |
| Exception pointer `-O2` | 13.952 | 15.492 | 0.473 | 0.671 |
| Compound EXE `-O0` | 15.613 | 16.508 | 0.728 | 1.100 |
| Compound EXE `-O2` | 14.968 | 16.212 | 0.710 | 0.963 |

A separate 41-pair repeat kept HoZ ahead on both compound EXEs.
First response medians on `-O0` were 11.828 ms in HoZ and 12.800 ms
in Craft. Warm medians were 0.566 ms and 0.750 ms. First response
medians on `-O2` were 13.255 ms and 14.553 ms. Warm medians were
0.628 ms and 0.872 ms.

In another 31-pair run, each tool opened the file before the timer
started for its first decompilation. Craft remained faster on this
measurement. The unoptimized compound batch took 5.169 ms in HoZ
and 3.332 ms in Craft. The optimized batch took 6.155 ms and
3.924 ms. HoZ led the end-to-end first response and warm medians
in the same run. The respective unoptimized responses contained
23,033 and 8,912 bytes. The optimized responses contained 22,280
and 6,979 bytes.

Frida Gadget observed four instrumented C++ executables on Windows.
HoZ ran the same PE bytes from the original fixture entry and used the
same companion DLL bytes. Both reached exit zero. The comparison
matched 20 ordered throw, catch and cleanup observations, with handler
locations compared by image and RVA, and the fixtures' ordered copy and
destruction traces agreed. Frida observed program execution and HoZ
reproduced those decisions offline. [Frida Gadget](https://frida.re/docs/gadget/)

Pass companion DLL paths in the `modules` array on `zeus_emulate`.
The emulation starts at the selected function. Companion initialization,
ordinal or forwarded exports, loader-driven module discovery, and
arbitrary Windows context extensions remain open. The C++ runtime model
covers single-threaded reference ownership and currently requires
nonthrowing copy paths for `exception_ptr`. The verified hardware fault
class is integer division.

## Win64 C++ execution and nested exceptions

The emulator now handles imported Win64 C++ throws with registered EH3
or EH4 frames. It resolves handler order and the active state from
the protected PC. It matches the thrown object's type and legal base
conversions, binds references and by-value catch objects, and executes
unwind actions in their encoded order. Catch funclets run as guest
frames so a throw inside a catch can reach another handler. A rethrow
retains the active object, including when another catch inside the first
handler catches it again. The trace reports the thrown type, phase,
guest address and selected continuation. [Microsoft throw API](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/cxxthrowexception) · [Microsoft x64 unwind ABI](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) · [Microsoft EH4 layout](https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/)

The Clang EH3 fixtures cover separate typed and catch-all handlers,
RAII cleanup across a frame, rethrow, replacement throws, recatching
the same object, a nontrivial base copy, virtual-base reference binding,
and base-pointer conversion including null. The hand-authored x64 EH4
fixture uses Microsoft’s runtime to check two encoded continuations and
separate direct and pointer destructor arguments. The shipped ONNX
Runtime DLL remains an independent check of EH4 metadata coverage.

Static recovery nests C `__try` and `__except` blocks with an inner
`__finally` or a second catch, preserving normal and exceptional
branches and their input values. In C++, the typed tree maps protected
ranges to nested try states, typed catches, cleanup state transitions,
and proven native continuations. Catch bodies remain address-linked
funclets. A catch can itself contain another recovered try and catch.
Scopes which cannot be safely structured retain their range and handler
metadata. [LLVM Win64 exception metadata writer](https://github.com/llvm/llvm-project/blob/main/llvm/lib/CodeGen/AsmPrinter/WinException.cpp)

Across eight same-address decompilations from six nested C and C++ PE
files, HoZ rendered 14 try regions and 18 catch regions. The returned
REA/Ghidra 12.2 and Craft Anything 0.6.1 bodies rendered zero of those
regions. The comparison used a single quality trial per artifact, at
both Clang optimization levels.

The native reference ran the exact Win64 fixture binaries on Microsoft
Validation OS build 10.0.26100.10068 AMD64 in a local QEMU guest. Both
compiler levels passed the nested filter and C++ assertion programs.
The EH4 program passed with Microsoft’s Visual C++ runtime. All eleven
native executable runs reached exit 0, including the intermediate and
final versions of the extended nested fixtures. [Microsoft Validation OS](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/validation-os-overview?view=windows-11)

The separately built x64 Windows HoZ executable itself ran on the same
Windows guest. All 15 checks matched the macOS HoZ results for input
identity, status, executed steps and the scored exception events. The
nine complete emulated programs reached exit 0 with zero unlifted steps.
The other six checks include nested C and C++ structure and typed
rethrows. All 24 full JSON responses agreed after normalizing the
fixture filename capitalization in six responses. The Windows
executable SHA-256 is
`c3588a20a8daf33eedf27675037844259d7074736cfee0d2dc633089f3218294`.

The integrated macOS release passed 147 workspace tests and 1,120
fixture and regression checks, including direct binaries and reopened
project indexes. The final headless build is identified by SHA-256
`6def213a3fa90a31d6fc67840e89aa2e20ddf25733a07b29b32560b0a987287a`.

Nine interleaved trials across 15 same-address workloads gave the
final HoZ build lower first and warm medians than Craft in all 30
comparisons. The measurement ran during background guest and download
activity. All eight earlier workloads retained identical HoZ bodies.
The seven Windows cohorts changed with the added exception regions.
The table shows the newly added nested workloads in milliseconds.

| Workload | HoZ first | Craft first | HoZ warm | Craft warm |
|---|---:|---:|---:|---:|
| Nested C `-O0` | 11.002 | 13.614 | 0.201 | 0.302 |
| Nested C `-O2` | 11.590 | 17.017 | 0.202 | 0.422 |
| Nested C++ `-O0` | 14.818 | 18.635 | 0.368 | 0.550 |
| Nested C++ `-O2` | 15.367 | 19.666 | 0.289 | 0.492 |

Frida Gadget 17.27.5 recorded five live Win64 test programs. An authored
loader ran Gadget first. HoZ emulated the original test entry inside
each exact same relinked PE. With a pass-through Windows vectored
exception callback and fixture entry hooks, all five native programs
exited with status 0. The comparison matched 99 semantic raise, rethrow,
cleanup and catch events in order, with identical handler RVAs. The
101 raw native events include two CRT redispatches. The initial and
redispatched records carry the same nonzero object and ThrowInfo
pointers, and the intervening rethrow signal carries null pointers.
Both raw redispatches are preserved in the evidence.

An inline hook at `_CxxThrowException` changed both enriched programs'
replacement-throw behavior. The expected cleanup was absent and the
assertions exited with status 3. The same PEs passed with Gadget loaded
without hooks and with fixture-only hooks. The standalone Frida injector
on Validation OS timed out while starting `idund`. The live comparison
uses Gadget and a Windows exception callback. Broader live-tool coverage
remains open. [Frida Gadget](https://frida.re/docs/gadget/) · [Frida Interceptor](https://frida.re/docs/javascript-api/#interceptor) · [Microsoft vectored exception handlers](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)

The direct IDA comparison is still unmeasured. The local REA adapter
has no configured IDA provider, and the vendor's terms restrict use
for competitive benchmarks. Hex-Rays documents nested Win64 C++
handlers and source-like unwind regions. The Hopper 6.6.3 demo download
timed out from this host, and the configured launcher was unavailable.
These outcomes supply no comparative scores. [Hex-Rays license](https://hex-rays.com/eula) · [Hex-Rays exception handling](https://docs.hex-rays.com/core/decompiler/concepts/exception-handler) · [Hopper demo](https://www.hopperapp.com/download)

## Earlier return recovery, Win64 exceptions and MCP latency

### Return recovery without debug declarations

HoZ traces reads and overwrites of physical result registers through the
caller’s reachable paths. It keeps integer and floating-point return
registers separate. An actual use after a branch recovers the ARM64
pointer-return fixture, and a scalar use recovers the unchanged `double`
on ARM64 and x86-64. REA with Ghidra and Craft Anything printed `void`
for both ARM64 examples in the matched quality batch. Ghidra’s analysis
keeps an unused output trial inactive because result storage can still
hold a return. [Ghidra output trials](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Decompiler/src/decompile/cpp/fspec.cc#L5246-L5266)

HoZ renders an annotated bare return when the recovered direct callers
discard the unresolved integer result. The HIR preserves the unknown
source-level type. The authored void function and the ignored
pointer-returning function compile to the same ARM64 bytes. Forwarding
through a return and unobserved callers remain unresolved when the
binary supplies no stronger evidence.

### Windows x64 exception recovery

Separate C scopes and multiple protected calls into one catch now render
as structured `__try` and `__except`. For a verified linear cleanup,
HoZ compares the native effects of the inline normal path with those of
the unwind funclet. An outlined cleanup can reuse the same helper with
the normal or abnormal termination argument recovered. Both `-O0` and
`-O2` fixtures render `__finally` with the source address of the
unwind funclet attached.

The emulator handles imported Win64 `RaiseException` across recorded
guest frames. It runs the filter before selecting a handler, runs
termination funclets during the unwind, and resumes in the catch.
It also handles filter rejection, continuation, and exception arguments.
The nested fixture checks the order of filter, cleanup and catch through
three writes to one counter. The complete PE fixture reaches its
`ExitProcess(0)` path at both optimization levels inside the emulator.
The `exception_page` on `zeus_emulate` records addresses, destinations,
depth, and filter decisions. Frida’s Gum event records use address,
destination, and depth to make events independently attributable.
[Microsoft x64 unwind](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) · [Wine x64 C dispatcher](https://github.com/wine-mirror/wine/blob/master/dlls/ntdll/unwind.c) · [Frida Gum event types](https://github.com/frida/frida-gum/blob/main/gum/gumevent.h)

Win64 C++ EH3 and EH4 recovery starts from validated unwind records.
It maps protected ranges, catch types, cleanup funclets and explicit
EH4 continuations. The Clang EH3 binaries pass at both optimization
levels. The shipped Microsoft ONNX Runtime 1.20.1 DLL yielded 4,059
runtime ranges with EH4 metadata. An independent byte check confirmed
typed catches and explicit continuations. Ghidra 12.2’s PE exception
analyzer also provides validated recognition for legacy FuncInfo
structures. HoZ attaches the registered
personality and protected PC ranges to the results.
[Ghidra PE exception analyzer](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/MicrosoftCodeAnalyzer/src/main/java/ghidra/app/plugin/prototype/MicrosoftCodeAnalyzerPlugin/PEExceptionAnalyzer.java#L84) · [Microsoft EH4 format](https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/) · [ONNX Runtime package](https://www.nuget.org/packages/Microsoft.ML.OnnxRuntime/1.20.1)

At this earlier snapshot, the local Wine version command and both
fixture runs timed out. The later Windows guest evidence is above.
The emulator uses recorded guest frames for software exceptions.
Hardware faults and filters that change the continuation context
remain outside that model.

### Matched Windows output

All three tools decompiled the same six functions on each C PE build.
HoZ rendered five `__except` regions and one `__finally` per build.
The returned REA and Craft listings showed no structured catches or
cleanup regions. The nested function retained its exception scope
metadata and a verified execution trace in HoZ. Frida observed the
pointer result and floating-point caller outputs on the authored ARM64
fixture. HoZ’s emulator matched the caller results.

| Windows C workload | HoZ first (ms) | REA first (ms) | HoZ warm (ms) | REA warm (ms) |
|---|---:|---:|---:|---:|
| Six functions, `-O0` | 13.191 | 18,903.281 | 0.423 | 69.771 |
| Six functions, `-O2` | 38.840 | 30,031.621 | 0.433 | 63.505 |

The REA comparison uses three first and three warm requests per
optimization level on the final headless build. Each first request includes
process startup and provider initialization. The three-function EH3
comparison is a single quality run.

### MCP startup and serialization

The macOS bundle now selects `zeus-headless` for its generated MCP
configuration when the companion is present. It uses the shared
dispatcher and analysis engine and avoids loading the desktop frameworks.
The desktop command remains available as a fallback. Responses reuse
one serialization for the legacy text and modern structured payloads.
The bounded session cache also retains serialized batch bodies within
the same invalidation rules as the SSA results. Small code sections
avoid parallel decoder startup.

### Initial headless timing against Craft Anything

The M1 run alternated the order of four executables for nine trials per
workload. Each first measurement includes starting a fresh MCP process,
opening the artifact, and returning the first batch. The warm measurement
repeats it in the same open session. Every trial checked artifact hashes,
function addresses, and returned bodies. Values are median milliseconds.

| Workload | HoZ headless first | Craft first | HoZ headless warm | Craft warm |
|---|---:|---:|---:|---:|
| ARM64 Mach-O | 7.379 | 8.492 | 0.222 | 0.387 |
| x86-64 Mach-O | 7.751 | 9.658 | 0.226 | 0.388 |
| x86-64 ELF with DWARF | 8.016 | 9.810 | 0.222 | 0.368 |
| x86-64 ELF with line tables | 7.069 | 9.048 | 0.092 | 0.195 |
| x64 PE at `-O0` | 7.692 | 9.595 | 0.227 | 0.287 |
| x64 PE at `-O2` | 7.169 | 9.114 | 0.155 | 0.232 |
| Zstandard 1.5.7 | 61.534 | 111.301 | 0.208 | 0.389 |
| LZ4 1.11.1 | 26.684 | 31.857 | 0.966 | 1.260 |

The integrated headless path led all 16 medians, all 72 paired first
samples, and 71 of 72 warm samples. The desktop fallback had lower warm
medians on all eight workloads and still trailed Craft on all six first
fixture batches. The headless release SHA-256 is
`728df5a3d50617bc1b090729fa0f62323b2b6c37a71df7bd29718d7d7dfe5ac0`.

### Serialized batch responses against Craft Anything

The final headless release SHA-256 is
`61b260c4c82d362a83c364c006c68e7933b6d03c7b906e796b2e9f70f96972e6`. Two nine-trial comparisons checked
11 same-address workloads and verified equivalent HoZ response payloads
before and after the cache. The lower-load run gave HoZ lower first and
warm medians on all 11. Values are median milliseconds.

| Workload | HoZ first | Craft first | HoZ warm | Craft warm |
|---|---:|---:|---:|---:|
| ARM64 Mach-O | 6.752 | 8.828 | 0.149 | 0.380 |
| x86-64 Mach-O | 7.906 | 10.311 | 0.191 | 0.389 |
| x86-64 ELF with DWARF | 7.512 | 9.026 | 0.158 | 0.365 |
| x86-64 ELF line tables | 6.593 | 9.222 | 0.068 | 0.177 |
| Original C PE `-O0` | 7.392 | 9.538 | 0.167 | 0.274 |
| Original C PE `-O2` | 7.728 | 10.208 | 0.179 | 0.246 |
| Expanded C PE `-O0` | 8.892 | 9.991 | 0.355 | 0.428 |
| Expanded C PE `-O2` | 8.550 | 10.111 | 0.254 | 0.313 |
| C++ EH3 PE `-O2` | 7.657 | 9.880 | 0.151 | 0.253 |
| Zstandard 1.5.7 | 61.221 | 112.119 | 0.165 | 0.403 |
| LZ4 1.11.1 | 25.264 | 30.751 | 0.669 | 1.190 |

The first run, during background CPU and I/O activity, gave HoZ 21 of
22 lower medians. The original short PE `-O0` warm batch took 0.640 ms
in HoZ and 0.435 ms in Craft. In a separate 31-trial repeat of that
workload, HoZ's warm median was 0.158 ms and Craft's was
0.275 ms. Both runs and the targeted repeat are retained.
The confirmed response bodies retain the extra catch and source evidence.
An additional 132 parsed comparisons across four MCP protocol versions
matched before and after the cache. They covered reversed batches, duplicate
and invalid selectors, both modern payloads, and paged HIR, exception and
memory evidence.

Formatting and Clippy passed. The integrated release passed 147 workspace
tests and 902 fixture and regression checks, including direct and indexed
Windows C SEH, Win64 C++ metadata, and no-debug return trials.

## REA and Ghidra source review

The installed REA Java bridge calls Ghidra's `DecompInterface.decompileFunction` and returns the C text from `DecompiledFunction.getC`. Ghidra recovers candidate return storage separately from the function body and has explicit switch rules for default edges and shared continuations. HoZ now considers the scalar floating-point and integer result registers before dead-code elimination. It folds a switch guard only after validating the indexed bytes and preserving the incoming values on every edge. [REA Java bridge](https://github.com/morluto/rea/blob/main/bridge/ghidra/ReaGhidraBridge.java) · [Ghidra 12.2 return recovery](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc#L1932) · [Ghidra 12.2 switch rules](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc#L1657)

Ghidra's type recovery propagates facts along p-code operand edges. HoZ
uses a directed graph of observed memory accesses for layout recovery.
Receiver offsets and field widths travel into a callee with the pointer
value. The call edge carries no unrelated observations back to other
callers of that callee. Ghidra's PE loader also distinguishes regular
unwind handlers from chained entries. HoZ resolves the C runtime
personality, validates the aligned scope table, and carries the
establisher's frame into supported landing pads. [Ghidra type propagation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc#L5445) · [Ghidra x64 unwind reader](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/PEx64UnwindInfo.java#L151) · [Microsoft x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) · [LLVM C scope-table writer](https://github.com/llvm/llvm-project/blob/main/llvm/lib/CodeGen/AsmPrinter/WinException.cpp)

## Previous return, aggregate and SEH quality

- Embedded ELF DWARF establishes the void return of `m10_void_store`
  through its prototype. HoZ propagates that result through the
  `m10_void_tail` wrapper, whose own debug declaration was deliberately
  omitted. Line-table-only debug information leaves the store's signature
  unresolved. On header-free ARM64, the void store and pointer-returning
  store share their body. HoZ records a direct read of `x0` at the
  pointer-returning store's caller. [DWARF specification](https://dwarfstd.org/doc/DWARF5.pdf)
- Both native architectures yield six field views for `m10_aggregate`.
  The two nested accesses are at offsets 4 and 8, the indexed access starts
  at offset 12 with stride 4, and the loads at offset 32 have two distinct
  overlapping widths. The observations give a 40-byte lower bound. A
  second fixture passes two pointers through the same callee and verifies
  that each keeps its own fields. With embedded ELF DWARF, all six views
  carry their declared names. The listing uses subobject addresses,
  recovers the four-element array, and distinguishes `token.low` from
  `token.packed` by the observed widths. Conflicting definitions and
  unsupported bit-field layouts stay out of automatic declaration recovery.
- HoZ and REA aggregate listings from the two Mach-O builds and the ELF
  DWARF build were recompiled on ARM64 using the original leaf helpers.
  Every listing matched results of 7,465, 7,487 and 8,589,934,845. The
  recompiled DWARF union leaf passed independently. Frida Gadget observed
  the three results in the ARM64 fixture and confirmed that the
  pointer-returning store returns its input pointer. [Frida Gadget](https://frida.re/docs/gadget/)
- The x64 PE fixture at `-O0` and `-O2` contains a catch-all, an
  exception-code filter, and a termination scope. HoZ emits structured
  `__try` and `__except` with a shared continuation and preserves both
  handler addresses. The `__finally` termination funclet is reported in
  metadata. HoZ emulates the normal path of all three functions on both
  builds and verifies that the cleanup writes one to its counter. The new
  exception entries also appear when reopening indexes built by the previous
  HoZ release. The native Windows exception path remains unverified after
  the Wine execution attempt stalled.

| Quality check | HoZ | REA with Ghidra | Craft Anything |
|---|---|---|---|
| ARM64 pointer result from an instruction-identical body | Records the caller's read of `x0` | Prints `void` | Prints `void` |
| Genuine void store with symbols alone | Leaves the return unresolved | Prints the correct `void` | Prints the correct `void` |
| ELF with full DWARF | Restores the two parameter types, nested member names, four-element bound and both union views | Restores parameter and member names and renders a shorter expression | Shows registers and offsets and omits the cell helper's argument |
| Windows x64 catch-all and code-filtered handlers at both optimization levels | Renders all four protected bodies and handlers with a shared continuation | Prints the ordinary paths in all four bodies | Prints the ordinary paths in all four bodies |
| Windows x64 termination scope | Locates the cleanup funclet and verifies the normal-path counter write in the emulator | Includes ordinary cleanup code in its bodies | Includes ordinary cleanup code in its bodies |

The Windows rows describe the pseudocode returned by the selected
endpoints at that snapshot.

Each measurement starts a fresh MCP process per tool on the same host with
normal filesystem caches. The first batch includes server startup, opening
the binary, analysis and the pseudocode replies. The warm batch repeats the
same queries in the open session. The runner alternates the tool order and
validates the input SHA-256 and function entry addresses. Every timing is a
median of three trials. The current runs use one MCP call per batch for
each tool. The HoZ session reuses bounded SSA results between ordinary
requests and paged evidence. The acceptance fixture verifies that a
subsequent type edit changes both single and batch output. Earlier HoZ
runs used one MCP call per function. The timings include serialization
and process communication.

## Previous batch measurements

All three engines returned all 29 requested bodies in every first and
warm batch. Each paired comparison verified 174 bodies per tool.
The measured HoZ release SHA-256 is
`40205302690efac34128510fc0d3c99fbeb8eb47d8403a9a49ed83c2ae11b720`.

### REA with Ghidra

| Binary | Functions | HoZ first (ms) | REA first (ms) | HoZ warm (ms) | REA warm (ms) |
|---|---:|---:|---:|---:|---:|
| ARM64 Mach-O | 7 | 14.436 | 18,183.383 | 0.529 | 50.724 |
| x86-64 Mach-O | 7 | 19.688 | 19,205.125 | 0.749 | 60.552 |
| x86-64 ELF, DWARF | 7 | 17.243 | 18,307.444 | 0.618 | 57.844 |
| x86-64 ELF, line tables | 2 | 13.815 | 16,268.093 | 0.220 | 13.366 |
| x86-64 PE, `-O0` | 3 | 19.107 | 25,014.514 | 0.741 | 31.924 |
| x86-64 PE, `-O2` | 3 | 19.198 | 26,379.362 | 0.383 | 29.234 |

### Craft Anything

| Binary | Functions | HoZ first (ms) | Craft first (ms) | HoZ warm (ms) | Craft warm (ms) |
|---|---:|---:|---:|---:|---:|
| ARM64 Mach-O | 7 | 15.357 | 14.124 | 0.612 | 0.636 |
| x86-64 Mach-O | 7 | 15.164 | 13.889 | 0.588 | 0.580 |
| x86-64 ELF, DWARF | 7 | 20.242 | 20.133 | 0.805 | 0.823 |
| x86-64 ELF, line tables | 2 | 13.659 | 14.515 | 0.214 | 0.285 |
| x86-64 PE, `-O0` | 3 | 18.313 | 15.719 | 0.645 | 0.478 |
| x86-64 PE, `-O2` | 3 | 16.434 | 14.982 | 0.463 | 0.395 |

HoZ had the lower median in all 12 REA fixture timings. Craft Anything
had the lower median in five of six first batches and three of six warm
batches. The earlier single-call HoZ snapshot posted higher warm medians
than Craft on all six fixtures. The closest warm medians in the new runs
are separated by less than 0.03 ms.

Formatting and Clippy passed. The workspace passed 143 Rust tests, and
the release passed 592 acceptance and regression checks. These included
direct open, project reopen, two indexes generated by the prior release,
and comparisons with the installed Zstandard and LZ4 libraries.

### Installed libraries

The same HoZ release ran the four previously benchmarked exports per
library in identical batches. Each paired comparison verified all 48
function results per tool.

| Tool and paired run | Zstandard 1.5.7 first (ms) | Zstandard warm (ms) | LZ4 1.11.1 first (ms) | LZ4 warm (ms) |
|---|---:|---:|---:|---:|
| HoZ in REA comparison | 243.553 | 1.191 | 50.267 | 2.989 |
| REA with Ghidra | 59,155.290 | 35.212 | 31,896.548 | 146.598 |
| HoZ in Craft comparison | 127.921 | 0.624 | 50.260 | 3.026 |
| Craft Anything | 204.474 | 0.696 | 53.808 | 2.213 |

HoZ had the lower median in all four REA library timings. Craft Anything
had the lower warm median on LZ4. The separate native checks compare
Zstandard frame-size results and the complete decompressed LZ4 buffers
against the installed libraries.

## Earlier repeated measurements for mixed ABI and switches

| Binary | Functions | HoZ first | REA first | HoZ warm | REA warm |
|---|---:|---:|---:|---:|---:|
| ARM64 mixed ABI fixture | 5 | 0.025 s | 8.769 s | 0.81 ms | 16.37 ms |
| x86-64 mixed ABI fixture | 5 | 0.012 s | 8.392 s | 0.84 ms | 20.79 ms |
| ARM64 compact jump-table fixture | 4 | 0.011 s | 8.683 s | 0.96 ms | 21.33 ms |
| x86-64 semantics fixture | 8 | 0.013 s | 8.606 s | 1.64 ms | 30.55 ms |
| Zstandard 1.5.7 | 4 | 0.068 s | 28.963 s | 3.07 ms | 15.66 ms |
| LZ4 1.11.1 | 4 | 0.047 s | 16.626 s | 10.29 ms | 81.32 ms |

Both tools returned all 30 requested bodies in every first and warm batch.
HoZ had the lower median in all 12 timing comparisons. The measured HoZ
release binary has SHA-256
`f98dbea89b0d523610641f20d395f2799092aa40457b826d0313a934d2c30cd4`.

## Initial repeated direct measurements

| Binary | Functions | HoZ first | REA first | HoZ warm | REA warm |
|---|---:|---:|---:|---:|---:|
| ARM64 compact jump-table fixture | 4 | 0.031 s | 9.036 s | 1.00 ms | 19.20 ms |
| x86-64 semantics fixture | 8 | 0.032 s | 9.645 s | 1.57 ms | 37.58 ms |
| ARM64 C++ at `-O2` | 3 | 0.015 s | 18.082 s | 0.85 ms | 25.36 ms |
| ARM64 C++ at `-O0` | 3 | 0.042 s | 13.131 s | 2.34 ms | 18.26 ms |
| Stripped ARM64 function | 1 | 0.030 s | 9.970 s | 0.22 ms | 5.92 ms |
| Zstandard 1.5.7 | 4 | 0.150 s | 42.159 s | 6.65 ms | 25.80 ms |
| LZ4 1.11.1 | 4 | 0.053 s | 16.612 s | 10.73 ms | 77.47 ms |

Both tools decompiled all 27 requested bodies on every pass. HoZ had the
lower median latency in every first and warm batch. The quality results
below keep the completion gate open.

## Earlier correctness and recovery

- In the stock mixed-ABI fixture on both architectures, HoZ recovers all four
  physical argument bindings through the wrapper-to-leaf call and the
  64-bit floating-point result. The ARM64 REA wrapper passes two arguments
  and reports a 16-byte result. Its x86-64 wrapper recovers `double` and
  still passes two arguments. The leaf declaration alone fixes the call's
  source argument order in HoZ. The full declaration also fixes the wrapper's
  parameter order.
- Recompiling both x86-64 `m10_mix_leaf` listings with fast math disabled
  gave HoZ four matches against the native function and REA three. With equal
  integer inputs, `x = 3` and `step = NaN`, the native function and HoZ
  return 9. REA returns 18. The harness gives each listing its observed
  register order and supplies the original 0.25f read-only literal.
- The two ARM64 functions `m10_store_void` and `m10_store_identity` have
  identical machine-code words, `f9000001 d65f03c0`. One returns `void` and
  the other returns its output pointer. REA labels both as `void`. HoZ
  marks both results unresolved in the stock output and recovers the two
  declarations when given the header. REA distinguishes the two returns on
  the x86-64 fixture, where the pointer return writes `rax` explicitly.
- The ARM64 and x86-64 vector fixtures write all 16 expected bytes, including
  the upper two 32-bit lanes. HoZ emits a packed add and XOR. REA emits the
  scalar lane operations for x86-64 and nested concatenations for ARM64.
  REA recovers the fixture's void return. HoZ's stock view marks an unchanged
  or undefined return register as unresolved. A supplied void declaration
  removes the speculative return value. [Intel instruction set reference](https://cdrdv2-public.intel.com/789581/325383-sdm-vol-2abcd.pdf) · [Arm Advanced SIMD](https://developer.arm.com/documentation/101028/0009/Advanced-SIMD--Neon--intrinsics)
- For the shared-case jump tables, HoZ verifies selector values 14 through 19
  from the actual indexed bytes on both architectures. Cases 14 and 17 share
  a destination. Case 18 reaches the default return. REA expresses the same
  result with a compact switch and implicit default. HoZ supplies explicit
  bounds. Each HoZ listing dropped from two gotos to zero and shows one
  switch with an explicit default. Both outputs express the case behavior.
- The x86-64 fixture exercises comparisons whose operands change before the
  flags are read, a carry preserved through `INC`, high- and low-byte
  writes, and unordered comparisons with NaN. HoZ now emits incoming unsigned
  comparisons, a width-specific carry operation and an unordered test with
  two inferred scalar register parameters.
- Both architecture builds infer a return range of `[178, 688]` through two
  calls. For two calls to `select_bits`, HoZ proves per-site results of
  `[0, 63]` and `[0, 7]` from the two different constants. REA's additional
  value-flow query records both constants and their call sites. Its reply
  supplies no explicit result intervals for that query. REA evidence
  `ev_4fcf734b934ea7287db0c3bf0a5fe2e2a9d11c87308580e0ca4fad0d15219617`.
- HoZ maps `m10_exception` to a typed `catch (long)` at both optimization
  levels. The exceptional edge binds the object and selector and joins the
  handler's result into the ordinary return. HoZ also proves that the
  `m10_concrete` call at `0x1000005C4` reaches `Direct::read` through
  dispatch at `0x100000598`. The open `Reader` entry remains polymorphic.
  REA's call-target query at the dispatch site returned unresolved. That
  query measures Ghidra's static references. REA evidence
  `ev_41df6ca7f1f0bd0bad72a2bd29114257550df171c54ab179c227fa1eb4acc494`.
- Three compressed Zstandard frames returned the same sizes as the loaded
  native library, including a valid empty frame. HoZ's emulator reported
  zero unlifted steps for these paths.
- HoZ initially stopped at LZ4's tail branches to an outlined epilogue and
  a match-copy helper. It now follows both transfers while preserving the
  caller's return chain. Four real compressed blocks matched the native
  LZ4 1.11.1 library's return values and complete output bytes, with zero
  unlifted steps.

The acceptance runner passed 186 checks from the binaries and repeated them
after reopening indexed projects. It also ran the native fixture assertions.
The C++ exception checks verify recovered metadata and HIR, and the native
fixture assertions exercise the throw. Formatting and Clippy passed and the
Rust workspace passed 143 tests. Win64 scalar positions were tested in the
ABI classifier.

## Earlier single-run timings

Both tools returned output for all 15 functions. The measurements include opening the file and waiting for its first batch through MCP. They capture one run per target with normal filesystem caches and include each tool’s import, analysis, and response overhead.

| Binary | Functions | HoZ | REA with Ghidra |
|---|---:|---:|---:|
| Signal survey | 3 | 1.013 s | 8.081 s |
| ARM64 C fixture | 5 | 0.024 s | 7.242 s |
| ARM64 C++ fixture | 3 | 0.010 s | 16.367 s |
| Installed Zstandard 1.5.7 library | 4 | 0.091 s | 24.023 s |

## Earlier findings

| Case | REA output | HoZ output after fixes |
|---|---|---|
| C fixture `m10_entry` through three calls | Zero-argument `void` entry and no forwarded arguments | Two arguments, including the 32-bit sample, and a 64-bit result. A single leaf declaration propagates the `Meter *` argument and signed return type back to the entry. |
| C fixture `m10_guard` | Short-circuit check before dereferencing the pointer | Typed short-circuit expression. The check also works when SSA emits equivalent copies on the common exit edges. |
| C fixture `m10_accumulate` | `do/while` with the load before advancing the cursor | `do/while` with the same required order. HoZ previously moved the load past the update when both SSA versions shared a displayed variable. |
| C fixture `m10_digest` | Widened multiply and shift visible in pseudocode | Widened multiply and shifted operands now lift explicitly. The first run left the multiply unlifted. |
| Signal survey `print_report` | Reports a call to `classify_signal` with no argument | Passes the average to `classify_signal` and uses its result as the `printf` string argument. The first run reused the format string for that argument. |
| C++ fixture `m10_virtual` | Indirect dispatch and a `void` result | Indirect dispatch with a 64-bit returned value. Both source implementations remain possible at this entry. |
| C++ fixture `m10_exception` | Pseudocode shows the ordinary call path | The initial HoZ build exposed the landing pad and its source-mapped compact-unwind entry. |
| Installed Zstandard 1.5.7 | Version constant and unsigned error thresholds, plus a decompilation of the frame-size export | The initial HoZ build returned the native size for two ordinary compressed frames and reported one unlifted step on each path. |

The stock output is the basis for the REA comparison. The separate type-pack run used the same declared `m10_digest` signature for the renamed and stripped builds. HoZ matched the moved body at `0x100000600` and restored `Meter *` and `uint64_t`. A regression fixture checks rejection of an ambiguous digest with two identical bodies.

The Mach-O C++ fixture records one protected call at `0x1000005E4` with an exclusive end of `0x1000005E8`. Its landing pad is `0x1000005F4` and its exception table is `0x100000838`. The matching entry has type filter 1. Request `exception_page` on `zeus_decompile_ssa` for the mapped locations. The filter is an index in the encoded type table. [LLVM compact-unwind layout](https://github.com/llvm/llvm-project/blob/main/libunwind/include/mach-o/compact_unwind_encoding.h) · [LLVM Itanium exception personality](https://github.com/llvm/llvm-project/blob/main/libcxxabi/src/cxa_personality.cpp)

The ARM64 fixture matched 10 source-derived emulator cases on both direct open and indexed reopen. A separate ARM64 fixture resolved a constant indirect call, recovered both arguments, and returned 28 for inputs 11 and 17 in both modes. The C++ exception page was identical after reopening its project. The signed clamp matched nine edge cases, and variable shifts and rotates matched 40 hardware cases. The Zstandard version and error exports matched 10 calls to the installed native library with zero unlifted steps. The cross-compiled x86-64 C executable passed its assertions under Rosetta.

## Multi-OS M10 Verification (Win64 PE, macOS Mach-O, Linux ELF)

Following the Win64 PE SEH/EH3/EH4 hardware and software exception work, M10 runtime dispatch and Sprint 2 semantics were verified across all three OS families (`zeus-headless --no-default-features`, direct + indexed modes, zero unlifted steps):

| Suite | Targets Covered | Observed Checks |
|---|---|---|
| `verify_posix_dispatch.py` | Native macOS `arm64` & Rosetta `x86_64`, plus `arm64` Mach-O, `x86_64` Mach-O, `x86_64` ELF (C signal dispatch & C++ Itanium EH) | Native `arm64`/`x86_64` C & C++ PASS; C: `11` direct + `11` indexed per target (`33` direct + `33` indexed); C++: `8` direct + `8` indexed per target (`24` direct + `24` indexed) |
| `verify_posix_extreme.py` | Native macOS `arm64` & Rosetta `x86_64`, plus compact `arm64` Mach-O, `x86_64` Mach-O, and `x86_64` ELF extreme fixtures (`<80 KB` Mach-O, `<32 KB` ELF) | Native `arm64`/`x86_64` extreme C & C++ PASS; C: `8` direct + `8` indexed per target (`24` direct + `24` indexed, plus cold raw SSA decompilation of runtime-decrypted Stage 2); C++: `4` direct + `4` indexed per target (`12` direct + `12` indexed) |
| `verify_windows_extreme.py` | Win64 PE `windows-extreme.exe` (`<32 KB`) | `6` direct + `6` indexed PASS (including cold raw SSA decompilation of RWX Stage 2 bytes) |
| `verify_windows_access.py` | Win64 PE `windows-access.exe`, `windows-dispatch.exe` | `15` + `19` direct, `15` + `19` indexed PASS |
| `verify_semantics.py` | `semantics-arm64`, `semantics-arm64-table`, `semantics-x86_64`, `abi-arm64`, `abi-x86_64`, `cpp-arm64`, `cpp-arm64-O0` | `26 + 33 + 56 + 27 + 26 + 8 + 3` (`179` direct + `179` indexed) PASS |

Capabilities verified in this M10 closeout:
- **OS-agnostic POSIX signal dispatch (`posix_runtime.rs`):** Dynamic `sigaction`/`signal`/`ucontext_t`/`siginfo_t` dispatch across Darwin ARM64 (`cpsr` `<< 28`/`>> 28`, 16 KiB `arm64` pages, `SIGBUS` permission faults), Darwin x86-64 (`x86_flags`, `rip + 1` on `int3`), and Linux x86-64 (`SIGSEGV` permission faults, ELF unwind/LSDA); `mmap`/`mprotect`/`munmap`/`getpagesize`/`sysconf` memory permissions, dirty-code epoch tracking for in-place RWX self-modifying code and fault-triggered in-place `udf`/`ud2` decryption at `fault_pc`, NanoMite GPR + condition-flag + PC steering across traps (`*last_cmp` invalidated across traps; ARM64 `bfxil`/`bfm` lifted), 3-deep nested signals (`SIGSEGV` -> `SIGTRAP` -> `SIGILL`), and `setjmp`/`_setjmp`/`sigsetjmp`/`__sigsetjmp`/`longjmp`/`_longjmp`/`siglongjmp` non-local unwinding out of nested signal handlers.
- **Win64 extreme exception & SMC execution:** In-place `rep movsb` RWX self-modifying code without a second `VirtualProtect`, VEH `ud2` decryption in place at `Rip` (`EXCEPTION_CONTINUE_EXECUTION`), and combined `PAGE_GUARD` + `int3` + `TF` + `DR0` + SEH `__finally` chaining (`100%` `unlifted_steps == 0` plus cold raw SSA decompilation of extracted Stage 2 bytes).
- **Cross-OS Itanium C++ EH & Mach-O weak RTTI:** `__cxa_allocate_exception`, `__cxa_throw`, `__cxa_begin_catch`, `__cxa_end_catch`, `__cxa_rethrow`, `_Unwind_Resume`, LSDA cleanup/catch-all selection, inheritance & multiple-inheritance `this` adjustment + RAII unwind across mixed signal handlers + `try`/`catch`, and chained-fixup GOT weak RTTI symbol resolution (`macho_got_entries`).
- **Global type constraints & nested layout lookup (Sprint 2A):** Recursive pointer unification and array-to-pointer decay in `TypeFact::join`, plus recursive nested struct, array element, and unambiguous union resolution in `Solver::field_at`.
- **x86/x86-64 direction flag & string operations (Sprint 2B):** `cld`/`std` and unprefixed/`rep`/`repe`/`repne` `movs`/`stos`/`lods`/`scas`/`cmps` (1/2/4/8-byte widths, SSE2 scalar `movsd` preserved) lifted in `zeus-ir`, formatted cleanly in `zeus-decompiler`, and executed in `zeus-dynamic` with per-element access checks and `ZF`/repeat termination (`cargo fmt --check`, strict workspace `clippy -D warnings`, all workspace unit tests + loopback `gdb_rsp_` 2/2 all green).

## Future & external comparison scope

- Expand SIMD execution coverage beyond the verified 256-bit integer/bitwise and scalar FP subset (AVX-512 / SVE).
- Standalone target injection coverage without Frida Gadget when external mobile/anti-cheat targets require unassisted attachment.
- Licensed comparative runs against commercial IDA Pro / Hex-Rays and Hopper installations on configured environments.

## Reproduction

The cross-OS POSIX C/C++ signal, extreme obfuscation/SMC, and Win64 extreme suites build into temporary directories and verify both native macOS execution and direct + indexed HoZ:

```sh
cargo build --release -p zeus --bin zeus-headless --no-default-features
python3 -B benchmarks/m10/verify_posix_dispatch.py target/release/zeus-headless
python3 -B benchmarks/m10/verify_posix_extreme.py target/release/zeus-headless
python3 -B benchmarks/m10/verify_windows_extreme.py target/release/zeus-headless
```

The current Win64 and no-debug fixtures use clang, `llvm-dlltool`,
`lld-link`, and `ld.lld`. Set `M10_DLLTOOL` to its absolute path when it
is outside the shell path. The optional `--onnx-fh4` verifier argument
accepts the x64 DLL from the ONNX Runtime package identified above.

```sh
cargo build --release --locked -p zeus --bin zeus-headless --no-default-features
m10_fixtures=$(mktemp -d /tmp/hoz-m10-validation.XXXXXXXX)
bash benchmarks/m10/build_milestone.sh "$m10_fixtures/extended" lld-link ld.lld
python3 -B benchmarks/m10/verify_milestone.py target/release/zeus-headless "$m10_fixtures/extended"
bash benchmarks/m10/build_windows_seh.sh "$m10_fixtures" lld-link
bash benchmarks/m10/build_windows_cpp.sh "$m10_fixtures" lld-link
bash benchmarks/m10/build_windows_cpp_images.sh "$m10_fixtures" lld-link
bash benchmarks/m10/build_windows_cpp_images_exception_ptr.sh "$m10_fixtures" "$m10_fixtures" lld-link
bash benchmarks/m10/build_windows_seh_hardware.sh "$m10_fixtures" lld-link
bash benchmarks/m10/build_return_trials.sh "$m10_fixtures" ld.lld
python3 -B benchmarks/m10/verify_windows_seh.py target/release/zeus-headless "$m10_fixtures"
python3 -B benchmarks/m10/verify_windows_cpp.py target/release/zeus-headless "$m10_fixtures"
python3 -B benchmarks/m10/verify_windows_nested.py target/release/zeus-headless "$m10_fixtures"
python3 -B benchmarks/m10/verify_windows_images.py target/release/zeus-headless "$m10_fixtures" --compound "$m10_fixtures"
python3 -B benchmarks/m10/verify_windows_hardware.py target/release/zeus-headless "$m10_fixtures"
python3 -B benchmarks/m10/verify_return_trials.py target/release/zeus-headless "$m10_fixtures"
```

### Earlier comparison workloads

```sh
cargo build --release --locked -p zeus --bin zeus
fixtures=$(bash benchmarks/m10/build.sh)
python3 -B benchmarks/m10/verify_semantics.py target/release/zeus "$fixtures" \
  --zstd /opt/homebrew/opt/zstd/lib/libzstd.1.5.7.dylib \
  --lz4 /opt/homebrew/opt/lz4/lib/liblz4.1.11.1.dylib
python3 -B benchmarks/m10/compare_rea.py target/release/zeus "$fixtures/semantics-arm64-table" \
  _m10_vector _m10_switch _m10_range _m10_specialized --output /tmp/hoz-vs-rea-arm64.json
python3 -B benchmarks/m10/compare_rea.py target/release/zeus "$fixtures/abi-x86_64" \
  _m10_mix_entry _m10_mix_leaf _m10_fp_scratch _m10_store_void _m10_store_identity \
  --output /tmp/hoz-vs-rea-abi-x86_64.json
python3 benchmarks/m10/hoz_probe.py target/release/zeus "$fixtures/arm64" \
  _m10_entry _m10_record _m10_guard _m10_accumulate _m10_digest
python3 benchmarks/m10/hoz_probe.py target/release/zeus "$fixtures/cpp-arm64" \
  _m10_virtual _m10_concrete _m10_exception
bash benchmarks/m10/build_native_quality.sh "$fixtures" ld.lld
bash benchmarks/m10/build_windows_seh.sh "$fixtures" lld-link
python3 -B benchmarks/m10/verify_native_quality.py target/release/zeus "$fixtures"
python3 -B benchmarks/m10/compare_rea.py target/release/zeus "$fixtures/quality-arm64" \
  _m10_aggregate _m10_void_store _m10_identity_store --hoz-batch --output /tmp/hoz-native-vs-rea.json
python3 -B benchmarks/m10/compare_craft.py target/release/zeus "$fixtures/quality-arm64" \
  _m10_aggregate _m10_void_store _m10_identity_store --hoz-batch --output /tmp/hoz-vs-craft.json
```

Run the comparison with `rea` on the path and its Ghidra provider available.
If the installed server requires environment variables, set
`GHIDRA_INSTALL_DIR` and `JAVA_HOME` to the same locations used by its MCP
registration. The runner accepts symbols or explicit hexadecimal addresses
and saves both tools' full evidence with the observed analysis profile.

| Binary | SHA-256 | REA evidence |
|---|---|---|
| Signal survey | `06279720d92fda265c5bb773ef3fe5e02885ed0f8767219e5c3f75cf9934a1f7` | `ev_c2f3592509cade7097704eddfe349e8f223631ccc86f85900dacadfbf1cd7c70` |
| ARM64 C fixture | `3ae0ac71f0681b10b24d22d53c5a82ce7cf687ab520e3870ef0464a55fa509c5` | `ev_a2ed149a2b9466dfeae4633157fb7fee9bb3e02901be59bd707ce2b8596874c6` |
| ARM64 C++ fixture | `4a4e3c54161c0e46d43ca5ec179f14fd4aef5058d7a3e69213b4f77f23a36ea4` | `ev_27410d2dff9b8e0e80d508ff8c9c438888fa6b23a36f92a6e22daacc9f0cbfd3` |
| `libzstd.1.5.7.dylib` | `e2847c4613b386683c234913ae3b7b04299254096caf7616e3b3cd9bb97a39ab` | `ev_3bf5292c4f9656bcb01d09ecc3a37dd464c82adca3ae2f4340984d426ff43af8` |
