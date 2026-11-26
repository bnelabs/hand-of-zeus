# Hand of Zeus M9–M16

This roadmap starts from the M8 checkout. HoZ already parses PE `.pdata`, ELF and Mach-O exception-frame data, and Mach-O function starts. It has section-parallel disassembly, localized re-decoding after edits, and a `redb` project database for annotations, patches, and types. The earlier [upgrade plan](UPGRADE_PLAN.md) records that foundation.

## Delivery order

| Milestone | Implementation sequence | Acceptance evidence |
|---|---|---|
| **M9 · Large-file analysis** | Introduce an immutable file-backed byte source. Bound the initial analysis and load code at selected addresses. Build a function directory from symbols, entry points and unwind tables. Move derived records to indexed `redb` tables with a bounded working set. Stream debug types and recover MSVC and Itanium class hierarchies, base layouts and virtual table slots. | Open and navigate sparse and dense native fixtures above 256 MiB. Measure first and repeat CLI open, peak RSS, and index size on real executables. Verify late-offset bytes, call references, patch and undo behavior, and project reopen. Compare class, inheritance and field recovery against compiler-generated fixtures. |
| **M10 · IR and types** | Establish explicit low-level semantics, SSA with memory and frame state, and a structured high-level tree. Migrate one native architecture through all three tiers, preserving source addresses. Add constraint solving and interprocedural propagation, then version local signature packs. | Check instruction semantics and SSA invariants. Compare inferred types and structured output to declared types and expected CFGs across architectures. Reopen signature packs and reject mismatched revisions. |
| **M11 · ISA specifications and loaders** | Separate spec parsing from runtime tables. Validate a SLEIGH subset with one small processor, then grow to big-endian PowerPC and banked ROMs. Add loaders in fixture-backed batches for the retro, console, and embedded formats in the proposal. Integrate lifting once M10 defines the low-level IR contract. | Compare boundaries, operands, branches, endianness, and lifted effects against reference assemblers or interpreters. Measure per-architecture coverage and reject unresolved spec constructs with a diagnostic. |
| **M12 · Multi-image workspaces** | Add image IDs and slide-aware addresses to symbols, references, and persisted selections. Prove cross-image indexing on two small native modules. Add dyld cache maps, split files and pointer fixups, then selective framework mounting and Swift and Objective-C links. Reuse the model for other native bundles. | Verify colliding virtual addresses, cross-image references, missing subcache diagnostics, and bytes and relocation provenance. Measure selective mounting against a real cache. |
| **M13 · Managed code** | Implement DEX and CIL instruction readers with control flow and exception regions. Lower Dalvik registers and the CIL stack through M10. Add AXML and resource names, then metadata-backed JNI, P/Invoke, and IL2CPP links using M12 image IDs. Extend to ART and ReadyToRun variants against fixtures. | Test instructions, stack joins, exception regions, resources, and Java and C# output against authored programs. Verify cross-image links with known build metadata. |
| **M14 · IR simplification and offline traces** | Implement width-aware algebraic simplification, proof-checked branch pruning, and imported-trace overlays on compiler fixtures. Add an optional solver adapter after defining a bounded proof interface. | Check rewrites for equivalence, preserve CFGs on inconclusive proofs, and reproduce trace overlays from saved fixture data and mapping revisions. |
| **M15 · Debugger and trace support** | Add documented native debugger backends and offline dump readers. Integrate trace playback and history navigation with existing debugger controls. | Verify register and memory reads, step and detach behavior on owned test programs, and offline address mapping on recorded fixtures. |
| **M16 · Collaboration and plugins** | Stabilize versioned project mutations and conflict handling. Expand the Wasm and out-of-process plugin interfaces around narrow capabilities. Add reviewable verification of static analysis hypotheses with reproducible local evidence. | Reopen mixed-version projects, replay conflicting edits deterministically, enforce resource limits, and verify evidence against its input hash and mapping revision. |

M9 comes first because loaders, debug metadata, and multi-image workspaces need bounded reads and stable identities. M11 spec parsing and loader work can progress after that foundation. Its lifting and the managed frontends use the M10 IR contract. M12 establishes the address model used by cross-language links in M13. M16 versioning follows the stable analysis and project models.

## Integration work after M9

- **M10** starts at `zeus-ir/src/ir.rs`, `zeus-ir/src/ssa.rs`, and `zeus-decompiler/src/ssa_decompile.rs`. Use explicit low-level operations for flags, sub-registers, endianness, and SIMD lanes. Keep stack and ABI recovery and memory SSA in the middle stage. Run the type constraint solver in `zeus-types` and lower to a structured AST for display.
- **M11** starts with a `zeus-sleigh` parser and table compiler connected to `zeus-arch`. Add PowerPC, m68k, 6502/6510/65C816, Z80/SM83, SuperH, Xtensa, TriCore, 8051, SPARC, s390x, Hexagon, eBPF, and Wasm in validated batches. Add explicit raw byte order and bank mappings in `zeus-core` and `zeus-formats` before expanding Nintendo, PlayStation, Sega, Xbox, Amiga, and Commodore loaders.
- **M12** starts in `zeus-core/src/memory.rs` and `zeus-core/src/db.rs` with image-qualified addresses. Add split cache discovery, slide info, authenticated pointer metadata, stub resolution, and framework mounting in `zeus-formats`. Use the same image identities for Windows DLLs, ELF sysroots, and Android native libraries.
- **M13** extends the existing DEX and .NET metadata paths in `zeus-formats`. Feed managed bytecode into the same IR and type pipeline. Validate artifact links for AXML and Android resources, ART variants, JNI, P/Invoke, IL2CPP, NativeAOT, and ReadyToRun against build fixtures.
- **M14–M16** extend `zeus-ir` and `zeus-dynamic` for offline simplification and trace playback, `zeus-ui/src/debugger_panel.rs` for documented debug and dump views, and `zeus-script/src/wasm_host.rs` and `zeus-agent/src/suite_tools.rs` for versioned, reviewable extensions. `.zeusdb` mutation logs carry mapping revisions through replay and conflict handling.

## M9 implementation checkpoints

1. `zeus-core` byte source and address space, followed by `zeus-analysis::Document` and its desktop, CLI, and MCP callers. Preserve the input digest, file offsets, existing project formats, and copy-on-write editing.
2. `zeus-analysis` initial coverage and individual code queries. Preserve existing full analysis on ordinary inputs and surface coverage limits on large inputs. Reuse loader-discovered entry points and function starts.
3. `zeus-core` analysis indexes and `zeus-analysis` query adapters. Key derived records by input identity, mapping, and analysis revision. Verify transaction rollback, patch invalidation, and stable address ordering before migrating consumers.
4. `zeus-formats` and `zeus-types` debug and C++ metadata. Validate borrowed DWARF sections and file-backed PDB reads. Add ABI-specific class recovery with compiler-grounded fixtures.

The proposed three-second open is a benchmark target. Record the fixture, filesystem, hardware, cache state, and exact operation for every timing. Assess comparisons with other tools only after running the same inputs and measuring the same amount of analysis.

## M9 implementation

- The desktop, CLI, and MCP share an immutable byte source. Files above 32 MiB use a private, file-backed snapshot. HoZ clones the snapshot on filesystems that support it and otherwise copies it through bounded I/O. A full SHA-256 anchors project identity.
- Code opens on demand above 64 MiB of file data or 16 MiB of mapped executable bytes. The initial directory uses symbols, entry points, runtime metadata, and unwind starts. PE x64 `.pdata` and ELF/Mach-O exception frames provide bounds where available. Mach-O compact unwind pages supply additional candidate starts. A session-local `redb` index holds requested function bodies alongside a 16-window working set and explicit user edits. [LLVM compact unwind format](https://github.com/llvm/llvm-project/blob/main/libunwind/include/mach-o/compact_unwind_encoding.h)
- A completed `.zeusdb` index contains the discovered function directory, instructions, CFG blocks, incoming and outgoing references, strings from eligible mapped sections, and recovered types. The build reuses loader seeds and discovers additional direct call targets. `coverage.project_index` reports indexed and capped functions. Open without a persistent index continues to use bounded startup scans and requested code windows.
- `zeus index --output new.zeusdb input` builds beside the destination and publishes after compaction and sync. Use `--project existing.zeusdb` as the input to carry over edits. The index describes the original mapped bytes. Byte patches and explicit code, data, and symbol edits switch queries to live analysis while those edits are active.
- Embedded DWARF is read from borrowed sections, including non-mapped ELF sections. PDB reads use a file-backed snapshot, and the index streams its types from the CodeView records. The RTTI readers recover fixed base offsets, ABI-specific virtual base locations, vtable address points, and individual slot targets or imported symbols. Dynamic virtual dispatch and fields inferred solely from constructor stores remain open. [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html) · [Clang Microsoft ABI implementation](https://clang.llvm.org/doxygen/CodeGen_2MicrosoftCXXABI_8cpp_source.html) · [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [dyld chained fixups](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h)

### M9 verification

The release CLI ran `zeus inspect` on an Apple M1 Mac with APFS, including the full SHA-256 pass. These synthetic x86-64 ELF fixtures each mapped two instructions at the reported end offset. The dense fixtures also mapped a physically allocated read-only data segment. The first run followed fixture creation and the repeat reused the same file. The OS cache was left in its normal state.

| Fixture | First run | Repeat | Peak RSS |
|---|---:|---:|---:|
| 128 MiB dense ELF | 1.05 s | 0.13 s | 21.2 MiB |
| 4 GiB sparse ELF | 2.50 s | 2.39 s | 21.2 MiB |
| 4 GiB dense ELF | 3.70 s | 2.70 s | 21.2 MiB |
| 10 GiB sparse ELF | 6.13 s | — | 21.1 MiB |

The CLI returned the exact code bytes at the 10 GiB file offset. A project over an ELF above 256 MiB reopened with the same SHA-256 and rejected an edited source file. The workspace suite exercises deferred PE `.pdata` functions beyond 256 MiB, indexed CFG and incoming calls after reopen, cache eviction, copy-on-write patch views, and desktop navigation. A stripped Mach-O fixture supplied a function start from `__unwind_info` with the symbol and `LC_FUNCTION_STARTS` absent.

#### Installed executables

Release CLI measurements on a MacBook Air M1 with 16 GiB RAM, macOS 27.2.1 and APFS. The inputs were installed Mach-O binaries and were analyzed as ARM64. The first and repeat timings include process startup, snapshot creation and hashing. The OS cache was left in its normal state. Peak RSS is the larger value of the two runs. These timings measure CLI output availability.

| File | Size | First `inspect` | Repeat `inspect` | Peak RSS | Initial functions | Initial instructions |
|---|---:|---:|---:|---:|---:|---:|
| Xcode 27.2 `swift-frontend` | 166.2 MiB | 4.64 s | 2.63 s | 264.9 MiB | 169,340 | 913 |
| Homebrew LLVM 23.1.4 `libLLVM.23.1.dylib` | 161.5 MiB | 1.47 s | 1.46 s | 271.3 MiB | 149,013 | 1,331 |
| Chrome 158.0.8127.37 framework | 512.8 MiB | 0.50 s | 0.46 s | 64.9 MiB | 105,074 | 2,769 |

| File | Build and compact | Build peak RSS | Final database | Indexed reopen | Reopen peak RSS |
|---|---:|---:|---:|---:|---:|
| LLVM | 175.00 s | 436.2 MiB | 1,785.25 MiB | 1.51 s | 322.0 MiB |
| Chrome | 79.23 s | 482.3 MiB | 2,735.50 MiB | 0.59 s | 118.7 MiB |

| File | Functions | Capped bodies | Instructions | Basic blocks | References | Strings | Types |
|---|---:|---:|---:|---:|---:|---:|---:|
| LLVM | 149,013 | 18 | 16,610,015 | 3,333,958 | 3,883,273 | 341,915 | 9,935 |
| Chrome | 281,361 | 14 | 25,859,332 | 5,000,636 | 6,586,151 | 304,867 | 0 |

Both reopened projects reported the same counts with zero code rows initially loaded in memory. The subsequent two-instruction page came from the project index and took 1.38 s for LLVM and 0.58 s for Chrome, including startup and reopen. Both databases had equal logical and allocated sizes. Neither build reported an undecoded function among the discovered entries. The measured input hashes begin `448457da9a8a` for Swift, `b6290859004e` for LLVM and `a04d264c815c` for Chrome.

```sh
cargo build --release --locked -p zeus --bin zeus
/usr/bin/time -l target/release/zeus inspect "$binary"
/usr/bin/time -l target/release/zeus inspect "$binary"
/usr/bin/time -l target/release/zeus index --output "$new_project" "$binary"
stat -f '%z bytes, %b allocated 512-byte blocks' "$new_project"
/usr/bin/time -l target/release/zeus inspect --project "$new_project"
/usr/bin/time -l target/release/zeus tool zeus_list --args '{"kind":"instructions","page":{"limit":2}}' --project "$new_project"
```

#### Compiler-generated C++ layouts

Apple Clang 21.0.0 compiled a fixture with `Derived : Left, Right`, `Via : virtual Left`, and virtual overrides on each base. The ARM64 Mach-O used the native linker. LLD 23.1.6 linked the cross-compiled x86-64 ELF and PE. The compiler emitted DWARF 5 for ELF and CodeView with a companion PDB for PE. All three files were indexed and reopened. Each `Derived` record recovered the primary base at 0, the secondary base at 16, the secondary vtable offset-to-top at −16, and its callable slots.

| Input | `Via` virtual base evidence | `Derived::attached` offset from debug types | Compiler layout offset |
|---|---|---:|---:|
| ARM64 Mach-O | The vtable entry at −24 bytes | — | — |
| x86-64 ELF | The vtable entry at −24 bytes | 28 | 28 |
| x86-64 PE with PDB | PMD member 0, vbptr 8, vbtable entry 4 | 32 | 32 |

The PE RTTI reader also recovered both `Derived` vtables and bases without its companion PDB. The cross-compiled ELF and PE fixtures were inspected on the Mac. The Mach-O run used embedded RTTI and a separate dSYM remained outside the index.

## M10 progress

The native decompiler now lowers the existing lift through `MiddleIr` before optimization and control-flow structuring. The middle stage retains the pre-rewrite memory operations, including outgoing variadic argument stores. Loads consume a memory version. Stores, calls and unlifted operations define a new version. Memory phi nodes join reachable inputs, including invocation and backedge state when the function entry is a loop header.

`zeus_decompile_ssa` includes a memory SSA summary. Pass `memory_page` to retrieve source-mapped events and their versions. Both decompilers now track the stack and frame pointers relative to function entry. An offset survives a control-flow join when the reachable predecessors agree. When an offset is unknown, loads and stores use the live register. The emulator uses the guest stack pointer at each function’s entry, including nested ARM64 calls. [Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)

Memory SSA follows exact frame offsets and absolute byte ranges on ARM64 and x86. A load has a `reaching_store` when every path in the lifted memory graph leads to the same exact-width store. The query can pass disjoint writes within the same address domain and search up to 4,096 memory versions. An overlapping write, an unknown address, a call, or an unlifted effect can stop the proof. The pseudocode emitter tracks memory dependencies through folded expressions so a load stays before a possible clobber.

The native decompiler traverses reachable callees and solves ABI arguments and types across their bodies. It reads nonresident functions from the project index without adding them to the code cache. The default request allows 128 callee bodies and 64,000 callee instructions, with 8,000 instructions per body. Coverage reports skipped bodies and unresolved indirect calls. An entry sample can still recover arity when a full body is unavailable.

```sh
zeus tool zeus_decompile_ssa --args '{"location":"_frame_pair","memory_page":{"limit":16}}' "$binary"
```

An ARM64 Mach-O compiled with `clang -O1` exercised a conditional call followed by a 4-byte load. The release CLI emitted 11 events over three pages with a four-event page limit. The bypass path contributed memory version 4 and the call path contributed version 5. The load at file offset `0x358` used the phi result, version 6. Opening the binary directly and reopening its `.zeusdb` yielded identical events. The workspace tests cover a native x86-64 store and indirect call on one side of a join and a loop backedge into the function entry.

A second ARM64 Mach-O fixture verified that `LDPSW` reads two 4-byte values and sign-extends both. The two reads traced back to their stores across a disjoint byte write. The fixture also covered post-index writeback, conflicting stack adjustments, a partial overwrite, and a call that updates memory. The partial overwrite and the call left the reaching store unknown. The x86-64 regression covers a byte load widened to a register and checks that pseudocode keeps it before an intervening store. [Intel instruction set reference](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf)

The release CLI produced identical pseudocode and memory evidence for all five functions after indexing and reopening that fixture. It preserved the live SP setup at the ambiguous join and both inferred call arguments. The two ARM64 fixtures ran natively, and eight cases matched in the emulator at both its default and a supplied SP. The large PE integration test also recovered two Win64 arguments from an indexed callee while keeping only the caller’s code resident.

### ARM64 low-level semantics

The native lift defines NZCV for supported flag-setting arithmetic, integer and scalar floating-point comparisons, and conditional compares. Branches and conditional selects use the reaching flag value. Value SSA merges path-specific writers and treats flags as unknown after an ABI call. The emulator uses the state from the executed path. The high-level IR preserves the zero extension of a 32-bit register write feeding a 64-bit read. [Arm A64 instruction set reference](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab)

An assembled ARM64 Mach-O fixture ran 19 cases natively. The emulator matched them on both the binary and the reopened project. The cases covered flags retained after a register overwrite, two flag writers reaching a join, conditional compares, carry and signed overflow, shifted operands, a widened word read and an unordered floating-point comparison.

### Typed high-level IR

The decompiler builds a source-mapped tree of conditionals, loops, switch arms and transfers. Statements refer to a typed expression arena, including operands folded into other expressions. Pseudocode renders from this tree. Control-flow cleanup uses statement kinds and jump targets. A loop header with emitted instructions runs inside the loop before its exit test.

`zeus_decompile_ssa` accepts `hir_page` and `expression_page`. Statement pages follow presentation order and include each node’s parent and branch arm. Expressions use IDs shared with those statements. Type facts track storage widths, concrete types and conflicting evidence. Source locations carry virtual addresses and mapped file offsets.

```sh
zeus tool zeus_decompile_ssa --args '{"location":"_main","hir_page":{"limit":16},"expression_page":{"limit":16}}' "$binary"
```

The constraint solver uses same-width SSA copies and merges, physical ABI registers, and known struct layouts. It propagates width and type evidence through transitive direct calls, including tail calls whose targets are recognized function entries. Declared fixed scalar calls use independent integer and floating-point registers on ARM64 and System V AMD64, and positional registers on Win64. The x64 bindings recover verified incoming and outgoing stack slots, and Win64 mixed variadics use evidence from mirrored registers and outgoing stack writes. A stock scalar leaf can propagate a floating-point result when its exits and the caller's use agree. HIR gives the result-register evidence and identifies mixed parameter lists where the source order is unresolved. Indirect target and receiver proofs retain values that agree across the incoming control-flow paths. An aggregate field can carry evidence that its value reaches an indirect call. General polymorphic inference remains open. [Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst) · [System V AMD64 ABI](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/x86-64-ABI/low-level-sys-info.tex) · [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [Polymorphic Type Inference for Machine Code](https://arxiv.org/abs/1603.05495)

An ARM64 fixture recovered a `uint32_t` return from a sampled callee that reads a declared struct field. A second call propagated a declared pointer parameter and a signed 64-bit result to its otherwise undeclared caller. Four functions produced identical paginated HIR and pseudocode after reopening the project. The fixture also covered branching, declared void returns and a loop header that must run on every iteration.

The release CLI returned statement and expression pages for two exports from the installed 169,352,656-byte LLVM 23.1 library. It built 14 statements and 52 expressions for `LLVMAddFunction` and 25 statements and 84 expressions for `LLVMBuildAdd`.

### Versioned type packs

Version 3 packs store declared types, symbol-keyed prototypes, and fingerprints for eligible self-contained functions. Exact fingerprints take precedence. A unique normalized fingerprint can transfer a prototype across padding and branch-encoding changes. Packs carry the architecture, byte order, bit width, format and default calling convention. Saving publishes a new `redb` file. Loading validates the schema and target before merging. A conflicting definition or prototype aborts the merge. Version 1 and 2 packs remain readable. Decompiler and MCP sessions share the indexed project's committed type library. Saving uses a transaction to reject writes based on stale project types.

```sh
zeus tool zeus_types --args '{"action":"save_pack","path":"decls.zeustypes","header":"uint32_t read_value(void *state);"}' "$binary"
zeus tool zeus_decompile_ssa --args '{"location":"_main","type_pack":"decls.zeustypes","hir_page":{"limit":16}}' "$compatible_binary"
```

`zeus_types` with `load_pack` merges the declarations into the current session. The `type_pack` option applies them for a single decompilation.

The CLI reused a pack containing two prototypes and a struct on two different ARM64 Mach-O builds after the caller address moved. Pack tests cover atomic conflict handling, repeated imports, target mismatch and schema mismatch.

The CLI also transferred a prototype to relocated copies of the same function after renaming and stripping its symbol. It requires a unique exact body match and reports the matched fingerprint and original symbol.

### Competitive verification

The low-level lifter now preserves the high and low bytes of x86 registers and
tracks the supported flags across CFG edges. An unsigned comparison after a
flag join can lower to comparisons on the incoming paths. The ARM64 and
x86-64 lifters and emulator share explicit packed integer operations and
128-bit memory effects for the tested NEON and SSE instructions.

The middle IR specializes integer return ranges by direct call site. It
retains separate facts for calls to one function with different inputs.
The high-level IR records the guard, table width, selector bounds and all
case labels for a verified jump table, including shared destinations. It
can combine a verified out-of-range guard with the switch while preserving
the values entering each arm. The ARM64 and x86-64 fixtures produce one
switch with an explicit default and no gotos.
The ARM64 Mach-O exception path includes a typed catch edge and joins the
handler's definitions with the ordinary return path. A vtable initialized
on the stack can prove the receiver of a subsequent virtual call through
a simple wrapper.

HoZ indexes embedded DWARF prototypes by binary address and binds observed
fields to complete, compatible declarations. Caller-side reads and
overwrites supply integer and floating-point return evidence across
branches. HoZ records discarded integer results while keeping ambiguous
source return types unknown. Native layout evidence carries access
widths, offsets, array stride and overlap across direct calls.
Windows x64 C exception scopes carry the original byte ranges, filter and
landing-pad evidence. Multiple disjoint scopes and calls sharing a scope
can produce structured `__try` and `__except`. A verified match between
the normal cleanup and the unwind funclet produces `__finally`. Nested C
regions now preserve the ordering of cleanup and catch scopes. Windows
C++ EH3 and EH4 recovery retains nested try states, typed catch funclets,
cleanup transitions and proven continuations. The emulator executes
these paths for typed matching, base conversions, unwinding, and throws
or rethrows within a catch. The same PE assertion programs passed on
Microsoft Validation OS AMD64. A Windows build of HoZ passed 15
checks on that guest and matched the macOS release's 24 responses.

The compact Windows fixtures verify cross-image EXE and DLL catches even
when the linker assigns both images the same preferred base. The guest
loader applies DIR64 relocations, follows backed indirect targets and
keeps the source image for exception metadata. The modeled MSVC
`exception_ptr` helpers retain exception copies across unwind and delayed
rethrow with reference-counted destruction. A compound case overwrites
the original DLL throw's stack storage before rethrowing. The x86
`DIV` and `IDIV` lifts retain both results and raise an emulated Win64
fault on divide-by-zero or overflow. A Windows filter can repair the
integer context and resume at the faulting instruction.

The extended Windows fixtures recover a C handler through a chained
unwind record and continue after `UD2` with edits to `RIP`, `RAX` and carry.
The exception-pointer tests cover a copy constructor that throws an integer
during capture and rethrow. Its unwind cleanup runs before the replacement
reaches a catch. Automatic dependency loading resolves named, ordinal and
forwarded exports and invokes TLS callbacks followed by each DLL's process
attach in dependency order. The native fixture and HoZ Windows build passed
the same eight assertion programs.

The x86 lifter and emulator handle register and memory bit tests and edits,
carry control, and selected 256-bit packed integer and bitwise operations.
Switch recovery accepts both guard directions for verified tables. The
decompiler uses ELF unwind records and exception tables to expose
Itanium cleanup landing pads.

Win64 C SEH follows validated chains between separate code segments of
one stack frame. The decompiler shows the transfer to the handler and
the emulator can either resume with edited registers or unwind through
the cleanup. Compact no-debug probes exercise both paths on Windows
and through the HoZ API.

Win64 C++ EH3 and EH4 also follow chained records. A cold segment can
unwind through both destructor funclets and resume in the primary
segment after a typed catch. Four compact fixtures matched Windows
and agreed across direct, indexed, and older-index views. Matched
Frida Gadget runs covered both continuation destinations.

Ordered dependency directories cover application imports beyond the
executable's folder and include process attach for importless DLLs.
Win64 dependency startup follows the observed import and IAT directory
rule for TLS. The original importless fixtures now match Windows,
including when reopened through an older index.
The x86 fixtures also verify packed shuffles and signed comparison
masks with independent 128-bit lanes and VEX upper-half clearing.
[M10 comparison and remaining gates](M10_COMPARISON.md)

Request `range_page`, `virtual_page` or `exception_page` on
`zeus_decompile_ssa` for the corresponding source addresses and evidence.
The high-level tree uses schema version 2. Request `write_page` or
`exception_page` on `zeus_emulate` for changed memory or the modeled
Win64 exception dispatch. Pass absolute DLL paths in `modules` for
explicit companion images. Set `load_dependencies` to discover sibling
DLLs, seed static TLS for the initial guest thread, and run executable
and DLL startup callbacks inside the guest.
Use `zeus_decompile_ssa_batch` for several bodies in a single MCP request.
The session reuses recent SSA results for both pseudocode and paged evidence
and refreshes them after type, mapping, or code changes.

M10 remains open. The comparison tracks performance, correctness, and the
remaining release gates. M11 is on hold. [M10 comparison](M10_COMPARISON.md)
