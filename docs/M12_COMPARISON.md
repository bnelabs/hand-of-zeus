# M12, M12.5 & M12.6 Apple `dyld_shared_cache` & Multi-Image Workspace Engine

**Phase M12 + M12.5 + M12.6 milestone verification is complete.** Hand of Zeus now provides a unified multi-image workspace engine ([`zeus-core`](../crates/zeus-core/src/workspace.rs), [`zeus-analysis`](../crates/zeus-analysis/src/workspace.rs)), a pure-Rust zero-`unsafe` Apple `dyld_shared_cache` loader with selective on-demand mounting ([`dsc.rs`](../crates/zeus-formats/src/dsc.rs), [`dsc_loader.rs`](../crates/zeus-analysis/src/dsc_loader.rs)), cross-cache exported/local symbol & Apple `__objc_stubs` (`objc_msgSend$selector`) stub-island decoding, cross-image ObjC/Swift (ObjC method type encodings including Apple `0x2000_0000` shared-cache `direct_types`, ivar struct overlays, `ObjcStubArm64`/`ObjcStubX64` `x1`/`rsi`-skipping, pure-Rust Swift 5+ demangler & `SwiftArm64`/`SwiftX64` `self`/`swift_error`/`async_ctx` ABI modeling, Swift 5.9+ inline symbolic refs & `vpWvd` field offsets)/ARM64E PAC metadata & zero-clone SSA decompilation ([`metadata.rs`](../crates/zeus-formats/src/metadata.rs), [`swift_demangle.rs`](../crates/zeus-formats/src/swift_demangle.rs), [`objc.rs`](../crates/zeus-types/src/objc.rs), [`suite_tools.rs`](../crates/zeus-agent/src/suite_tools.rs)), cross-platform PE/WinSxS + Windows API-Set schema forwarding + ELF sysroot/`IFUNC`/strong-over-weak + Android APK native `.so` & dynamic `JNI_OnLoad`/`RegisterNatives` ZIR recovery ([`jni_probe.rs`](../crates/zeus-dynamic/src/jni_probe.rs)), full `.zeusdb` project persistence & reopen parity, and dedicated `zeus_workspace` / `zeus_dsc` MCP & CLI tools.

---

## 1. Multi-Image Workspace & Unified Address Space

- **Shared `AddressSpace` & Image Registry**: [`Workspace`](../crates/zeus-analysis/src/workspace.rs) mounts `N` images (`MountedImage`) simultaneously into `zeus-core::memory::AddressSpace` using `Backing::External` zero-copy read-only slices (`Storage::ReadOnlyDirect` via `memmap2` strictly isolated in `crates/zeus-core/src/byte_source.rs`) and `image_id`-tagged segments (`mount_layout` / `unmount_image`).
- **Collision-Free Rebasing**: Shared libraries (`ELF ET_DYN` via `rebase_elf`, `Mach-O` via `rebase_macho`, `PE64` via `rebase_pe64`) are relocated relative to `image_base` (`preferred_base + slide`) at `allocate_base` while rewriting `.rela.dyn`/`.rel.dyn` `RELATIVE` and `DIR64` fixups into `Section::data` overlays and preserving `R_*_IRELATIVE` / `STT_GNU_IFUNC` resolvers across `.zeusdb` reopen.
- **Cross-Image Linking & Precedence**:
  - **Mach-O**: `__stubs`/`__auth_stubs`/`__got` + transitive `LC_DYLD_EXPORTS_TRIE`/`LC_DYLD_INFO_ONLY` (`EXPORT_SYMBOL_FLAGS_REEXPORT`) chains.
  - **Windows PE**: IAT + delay-load (Data Dir 13) + forwarded exports (`DLL.Func`) + Windows API-Set schema resolution (`api-ms-win-*`/`ext-ms-win-*` -> `kernelbase.dll`/`ucrtbase.dll`/etc.) + `WinSxS` sysroot discovery.
  - **Linux / Android ELF**: `DT_SONAME`/`RPATH`/`RUNPATH` (`$ORIGIN`/`${ORIGIN}`), `@GLIBC_*` version suffix stripping, strong-over-weak (`STB_GLOBAL` vs `STB_WEAK`) binding regardless of mount order, `R_*_COPY`, and GNU `IFUNC` (`R_*_IRELATIVE` + `STT_GNU_IFUNC` `JUMP_SLOT`) via static fast-path + ZIR emulation fallback.
- **Zero-Clone Secondary SSA & Prototype/Arity Propagation**: `Case::decompile_ssa` borrows secondary mounted `Analysis` instances directly without cloning, while `effective_workspace_types` merges embedded debug prototypes, ObjC/Swift synthesized types, and inferred cross-image callee arities (`zeus_ir::infer_entry_arity`) into SSA calls.
- **`.zeusdb` Parity**: `WorkspaceManifest`, `CrossImageXref`, `slot_bindings`, and `stub_redirects` persist inside `redb` and restore primary + secondary `File`, `DscDylib`, and `ApkMember` images with identical emulation, decompilation, and recovered JNI/IFUNC symbols.

---

## 2. Pure-Rust Apple `dyld_shared_cache` Loader (`dsc.rs` & `dsc_loader.rs`)

- **Zero `unsafe` in `crates/zeus-formats`**: `dsc.rs` operates strictly on bounded slices and supports:
  - `dyld_v1` headers (`arm64e`, `arm64`, `arm64_32`, `x86_64`, `x86_64h`, `armv7*`).
  - Split subcaches v1 and v2 (`.01`..`.81.dyldlinkedit`, `.symbols`), UUID validation, and `sharedRegionStart` / `subcache_spans` VA mapping.
  - **Slide Info v1, v2, v3, v4, and v5** pointer rebasing & **ARM64E PAC authenticated pointer** decoding (`is_auth`, `PacKey::IA`/`IB`/`DA`/`DB`, `diversity`, `addr_div`).
  - **Lazy Cross-Cache Symbol & Local Symbol Resolution**: On-demand `LC_DYLD_EXPORTS_TRIE` and `.symbols` `nlist_64` lookup (`symbol_at_va` + lazy export/local caches) and on-demand per-function stub resolution in `Case::prepare_function` (`resolve_function_stubs`), resolving unmounted cache targets (e.g. `Security` -> real `_CF*` symbols) without unpacking multi-GB caches.
  - **ObjC & Branch-Pool Stub Islands**: Patterns A–D including Apple `__objc_stubs` / inlined `objc_msgSend$<selector>` (`ADRP X1, page; ADD X1, #off; B objc_msgSend`), `adrp+add+ldr+braa`, `adrp+ldr+br`, direct `b`/`bl`, and `x86_64` `jmp [rip+disp]`.

---

## 3. ObjC & Swift High-Level SSA Semantics (M12.6)

- **ObjC Method Type Encodings & Ivar Structs ([`metadata.rs`](../crates/zeus-formats/src/metadata.rs), [`objc.rs`](../crates/zeus-types/src/objc.rs))**:
  - Parses both pointer method lists and Apple relative method lists (`0x8000_0000` / `0x4000_0000` `direct_sel` / `0x2000_0000` `direct_types` shared-cache coalesced encodings relative to `relative_selector_base`).
  - Synthesizes `FunctionSignature`s for every ObjC IMP (`self`, `_cmd`, typed/selector-named parameters, `void` vs scalar/pointer returns) and for `__objc_stubs` (`CallingConvention::ObjcStubArm64` / `ObjcStubX64`, skipping preloaded selector registers `x1` / `rsi`).
  - Maps ObjC class ivar offsets (`isa` + `_seed`/`_bias`...) onto `TypeKind::Struct` definitions so `self` field accesses lift cleanly in SSA.
- **Swift 5+ Demangler & `swiftcc` Modeling ([`swift_demangle.rs`](../crates/zeus-formats/src/swift_demangle.rs), [`abi.rs`](../crates/zeus-types/src/abi.rs))**:
  - Pure-Rust Swift mangling parser (`$s`/`_$s`/`$S`/`_$S`), wired into [`demangle.rs`](../crates/zeus-formats/src/demangle.rs) and `effective_workspace_types`.
  - Models `CallingConvention::SwiftArm64` (`x20` `self`, `x21` `swift_error`, `x22` `async_ctx`) and `CallingConvention::SwiftX64` (`r13`/`r12`/`r14`) in `ScalarAbi::classify`, `ssa_decompile.rs`, `return_flow.rs`, `call_graph.rs`, `native_types.rs`, and `value_flow.rs`.
  - Extracts Swift direct field offset globals (`*vpWvd` -> `swift_field_offsets`) to lift `self->field` accesses cleanly in Swift methods.

---

## 4. Android APK Native `.so` & Dynamic ZIR `RegisterNatives` Recovery

- **Direct APK Extraction ([`apk.rs`](../crates/zeus-formats/src/apk.rs))**: Reads `lib/<abi>/*.so` directly from compressed `.apk` archives, indexes `JNI_OnLoad`/`JNI_OnUnload`/`Java_*` exports with JNI unmangling, and mounts multi-`.so` dependencies cleanly.
- **Dynamic `JNI_OnLoad` -> `RegisterNatives` Probe ([`jni_probe.rs`](../crates/zeus-dynamic/src/jni_probe.rs))**: Executes `JNI_OnLoad` in `ZirEmulator` with synthetic `JavaVM` (`GetEnv`) and `JNIEnv` (`FindClass`, `RegisterNatives`) vtable hooks, automatically recovering obfuscated/runtime-decrypted class + method strings and stripped/hidden `static` native handlers as `Java_<Class>_<Method>` functions, symbols, and workspace xrefs.

---

## 5. Verification Results (Apple Silicon M1 Air, `release` `--no-default-features`)

### A. Real Host Split `dyld_shared_cache_arm64e` (`verify_m12_real_dsc.py` — **8.633s** total)
Read-only memory-mapped verification against `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e` (`dyld_v1  arm64e`, **4,115 images**, **81 subcaches**):

| Framework / Step | Measured Result | Verdict |
|---|---|---|
| `zeus_dsc info` + `list` (4,115 images, 81 subcaches) | **0.002s** | PASS |
| Selective `Security.framework` mount (`stubs=30`, 20/20 sampled stubs resolved to real symbol names, zero hex fallbacks in `SecKeyCreate*` SSA) | **0.082s** | PASS |
| Selective `Foundation.framework` mount (`objc_classes=891`, `objc_stub_sel='currentThread'`) | **0.640s** | PASS |
| Selective `/usr/lib/swift/libswiftCore.dylib` mount (`swift_nominal=604`, `swift_protocols=107`, `swift_conformances=1366`) | **0.718s** | PASS |
| Selective `CoreFoundation.framework` mount + secondary zero-clone SSA (`0x1846EB9E8`, 13 lines) | **1.489s** | PASS |
| 4-framework `.zeusdb` save/reopen + primary & secondary SSA parity (`images=4`) | **3.026s** reopen (**8.633s** total) | PASS |

### B. Multi-Image Workspace Extreme Suite (`verify_m12_workspace.py` — **5/5 in 3.12s**)
Every target verified direct execution + `unlifted_steps == 0` + `.zeusdb` save/reopen parity:

| Suite | Verified Capabilities | Result |
|---|---|---|
| **1. Synthetic Split DSC** | Primary + `.01` + `.symbols` subcaches, Slide v5 + ARM64E PAC (`IA`/`div`), `_alpha_hidden_internal`, cross-subcache stub island, Swift `__swift5_async` + `__swift5_protos`, `.zeusdb` SSA parity | PASS |
| **2. Real macOS ARM64 + `.dylib`** | `xcrun clang -arch arm64`, `LC_RPATH` `@loader_path/libs/libmathkit.dylib`, cross-image ZIR emulation, SSA decompile, `.zeusdb` parity | PASS |
| **3. Real Win64 EXE + 2 DLLs** | `clang` + `llvm-dlltool` + `lld-link`, `shim.dll` forwarded export `core_v2.core_calc`, `WinSxS/amd64_corev2_1.0/core_v2.dll` auto-discovery, ZIR emulation (`146`), `.zeusdb` parity | PASS |
| **4. Real Linux `aarch64` ELF + `.so`** | `clang` + `ld.lld`, `$ORIGIN/sysroot/lib` `RUNPATH`, `DT_NEEDED` `libcrypto_mini.so`, `ET_DYN` rebasing, GOT/PLT xrefs, ZIR emulation (`0x125b`), `.zeusdb` parity | PASS |
| **5. Real Android `.apk` Bundle** | `lib/arm64-v8a/{libnative,libhelper}.so`, `JNI_OnLoad` + `Java_com_zeus_demo_Bridge_computeToken_v1`, `DT_NEEDED`, ZIR emulation across `.so`s, SSA decompile, `.zeusdb` parity | PASS |

### C. M12.5 Compiled Real-Toolchain Hard-Case Suite (`verify_m12_hard_cases.py` — **4/4 in 2.01s**)
Every target verified direct execution + `unlifted_steps == 0` + `.zeusdb` save/reopen parity:

| Hard Case | Verified Capabilities | Result |
|---|---|---|
| **1. Obfuscated Android `.apk` (`arm64-v8a`)** | `clang --target=aarch64-linux-gnu -O2 -Wl,-s` stripped `.so` with XOR-encrypted class/method strings decrypted at runtime in `JNI_OnLoad` -> dynamic `RegisterNatives` recovery of `Java_com_example_Vault_decrypt` + ZIR (`0x5a5a5a5a5a5b8c56`) + SSA + `.zeusdb` parity | PASS |
| **2. macOS Mach-O Umbrella (`LC_REEXPORT_DYLIB`)** | `app -> libUmbrella.dylib -> libLeaf.dylib`, transitive mount (`3` images), `ExportForward`/`StubCall` to `leaf_mix`, 3-arg cross-image SSA call arity propagation, ZIR (`130`) + `.zeusdb` parity | PASS |
| **3. Linux `aarch64` ELF `IFUNC` + Weak Override** | Conditional `STT_GNU_IFUNC` resolver via ZIR emulation + strong `.so` overriding weak `.so` mounted earlier, ZIR (`105`) + `.zeusdb` parity | PASS |
| **4. Win64 PE API-Set Forwarding** | `client.exe` importing `api-ms-win-crt-math-l1-1-0.dll` auto-resolved to `winsxs_sysroot/ucrtbase.dll` (`ExportForward` xref), ZIR (`104`) + `.zeusdb` parity | PASS |

### D. M12.6 ObjC & Swift High-Level SSA Suite (`verify_m12_objc_swift.py` — **3/3 in 16.87s**)

| Suite | Verified Capabilities | Result |
|---|---|---|
| **1. Real macOS ARM64 ObjC App + `.dylib`** | `xcrun clang -arch arm64 -O2 -fobjc-arc`, `VaultObj` ivars (`_seed`, `_bias`), `objc_method_types_count >= 2`, `void` vs `int64_t` return propagation, `objc_msgSend$computeWithA:scale:` (3 args, skipping `x1`) & `objc_msgSend$resetBias:` (`void`, 2 args) in SSA, `.zeusdb` parity | PASS |
| **2. Real macOS ARM64 Swift 6.4 Library** | `xcrun swiftc -O -emit-library`, `vpWvd` field offsets (`seed`, `mask`), `SwiftArm64` `x20` `self`, `driveSwift` 3-arg `Vault.mix` call, `x21` `swift_error` in `throws` method, `.zeusdb` parity | PASS |
| **3. Live Host ARM64E DSC ObjC + Swift SSA** | `Foundation.framework` (`objc_method_types=10118` via `0x2000_0000` shared-cache `direct_types`, live IMP `0x180EAE74C` signature with `self` & `_cmd`) + `/usr/lib/swift/libswiftCore.dylib` (`0x18080CEA4` SSA) + `.zeusdb` parity | PASS |

### E. Workspace Checks & Regression Suites
- `cargo fmt --check`: **0 diffs**
- `cargo clippy --workspace --all-targets -j 2 -- -D warnings`: **0 warnings**
- `cargo test --workspace -j 2`: **All 14 crates & integration tests passing**
- Unsafe audit (`crates/zeus-formats/src`, `crates/zeus-sleigh/src`): **Zero `unsafe`** (`#![forbid(unsafe_code)]` in `zeus-sleigh`)
- M11 Compiler Gauntlet (`benchmarks/m11/verify_m11_compiler_gauntlet.py`): **60/60 checks passed**
- M11 Extreme (`benchmarks/m11/verify_m11_extreme.py`): **105/105 checks passed**
- M10 Regressions: `verify_posix_dispatch.py`, `verify_posix_extreme.py`, `verify_windows_extreme.py`, `verify_windows_access.py` (15+15, 19+19), and `verify_semantics.py` (26+26, 33+33, 56+56, 27+27, 26+26, 8+8, 3+3) **all passed**
