# Apple Platform Engine: Swift 5/6, ObjC ARC/Blocks & `dyld_shared_cache`

Hand of Zeus ships a **100% pure-Rust, zero-`unsafe` Apple binary analysis engine** (`crates/zeus-formats/src/{dsc.rs,metadata.rs,metadata/swift.rs,metadata/objc_blocks.rs,swift_demangle.rs}`, `crates/zeus-analysis/src/{dsc_loader.rs,dsc_index.rs,objc_blocks.rs}`, and `crates/zeus-decompiler/src/apple_runtime.rs`). It handles standalone thin/fat Mach-O binaries (`arm64`, `arm64e` PAC, `x86_64`) as well as multi-gigabyte **split `dyld_shared_cache` v5** archives (`81+` subcaches).

---

## 1. Deep Swift 5/6 Reflection & Concurrency (`__swift5_*`)

`crates/zeus-formats/src/metadata/swift.rs` (`#![forbid(unsafe_code)]`) recovers rich runtime type and dispatch structures even on `-O` stripped or split-DSC Swift 5/6 binaries:

| Section / Symbol Pattern | Extracted Artifact | Where Surfaced |
|---|---|---|
| `__swift5_types`, `__swift5_types2` | Nominal `Struct`, `Class`, `Enum` descriptors, qualified names, `is_generic`, `num_fields`, access function pointers | `zeus_metadata.swift_nominal_types` |
| `__swift5_fieldmd`, `__swift5_reflstr`, `*vpWvd` | Field names, demangled field types, `var`/`let`/`indirect`/enum-case flags, linear & `*vpWvd` runtime field offsets | `zeus_metadata.swift_field_descriptors`, `TypeLibrary` structs |
| `__swift5_protos`, `*Tq` | Protocol requirement tables (`slot`, `kind`, `is_instance`, `is_async`, `name`, `default_impl`) | `zeus_metadata.swift_protocols` & witness-slot resolution |
| `__swift5_proto`, `*WP` | Static, resilient (`HasResilientWitnesses`), and symbol-backed witness tables (`type_ref_kind` `0..3` + implementation VAs) | `zeus_metadata.swift_conformances` |
| `__swift5_assocty` | Conforming type ↔ Protocol ↔ associated type `(name, demangled_type)` mappings | `zeus_metadata.swift_associated_types` |
| `*WV`, `*VW`, `*Ma` | Value Witness Tables (`size`, `stride`, `flags`, `extra_inhabitant_count`, copy/destroy/enum tag slots) & generic metadata accessors | `zeus_metadata.swift_value_witness_tables`, `swift_metadata_accessors` |
| `__swift5_async`, `*Tu`, `TY0_`–`TY9_`, `TQ0_`–`TQ9_` | Async task context size (`context_size`), split resume continuations, `x22` `async_ctx` frame parameter | `zeus_metadata.swift_async_functions`, `zeus_decompile_ssa.swift_async_links` |

### Swift Decompiler & ABI Intelligence
- **Swift ABI Registers**: Recognizes `x20` (`self`), `x21` (`swift_error` throwing check/propagation), and `x22` (`async_ctx` continuation pointer).
- **Witness & VWT Resolution**: Rewrites opaque indirect and tail-branched slots (`Op::CallInd` / `Op::BranchInd`) into readable calls:
  - `vwt->initializeWithCopy(...)`, `vwt->destroy(...)`, `vwt->getEnumTag(...)`
  - `ProtoName::requirementName(...) /* witness +0x10 */` or `witness_table->slot_N(...)`
  - `type_metadata<T>(...)`, `existential_project(...)`, plus `SwiftExistentialContainer` / `SwiftAsyncContext` type synthesis.

---

## 2. Objective-C ARC Folding & Block (`__block`) Reconstruction

Optimized Clang `-O2 -fobjc-arc -fblocks` binaries mix business logic with reference-counting glue and stack-allocated closure literals.

- **Global, Stack & Nested `__block` Recovery (`crates/zeus-analysis/src/objc_blocks.rs`)**:
  - Static `__NSConcreteGlobalBlock` + `Block_descriptor_1` literals (`objc_blocks.rs`).
  - Function-body scanner for ARM64 & x86-64 stack/heap `__NSConcreteStackBlock` construction, `Block_byref` self-forwarding capture structs (`is_byref`), nested `OuterCapture` `is_byref` propagation, typed `BlockLiteral_*` & `BlockByref` C structs, incoming `ReferenceKind::Call` edges to recovered `invoke_address` functions, and full `.zeusdb` save/reopen persistence.
- **ARC Folding (`fold_arc` Toggle on `zeus_decompile_ssa`)**:
  - Enabled by default (`fold_arc: true`), collapsing `objc_retain`, `objc_release`, `objc_autorelease*`, `objc_claimAutoreleasedReturnValue`, `objc_storeStrong`, `objc_initWeak`, `objc_destroyWeak`, `objc_loadWeakRetained`, and Swift `swift_retain`/`release`, `swift_bridgeObjectRetain`/`Release`, `swift_unknownObjectRetain`/`Release` into clean assignments (`weak_store(...)` / copies).
  - Pass `fold_arc: false` at any time to audit raw retain/release reference-counting paths without altering underlying ZIR semantics.
  - Renders both call and tail-call (`br x16`) block invocations as `block_invoke(...)`.

---

## 3. Bounded Streaming `dyld_shared_cache` Cross-Image Graph (`< 512 MiB` RSS)

Live macOS `dyld_shared_cache_arm64e` caches contain `4,000+` images spread across `80+` subcaches. Hand of Zeus exposes two complementary modes via `zeus_dsc`:

1. **Selective Interactive Mounting (`mount`)**: Maps only the requested framework(s) (with optional `transitive_depth`), applies slide v1–v5 & arm64e PAC pointer stripping, resolves `__auth_stubs` / `__objc_stubs` / stub islands, and extracts cross-subcache ObjC/Swift metadata (e.g., `Foundation.framework` in **`2.630 s`**, `Security.framework` in **`0.132 s`**).
2. **Bounded Streaming Cross-Image Graph Index (`index_build` / `index_open` / `query_*`)**:
   - Indexes N target frameworks in 2 streaming passes (`16,384`-row `redb` batches, `2`-subcache LRU cap during scan, subcache unmapping between passes) into four persistent `.zeusdb` tables: `dsc_index_meta_v1`, `dsc_xref_symbols_v1`, `dsc_xref_selectors_v1`, and `dsc_xref_edges_v1`.
   - Measured on **10 live macOS frameworks** (`CoreFoundation`, `Foundation`, `Security`, `libobjc.A.dylib`, `libswiftCore.dylib`, `libdispatch.dylib`, `CoreGraphics`, `CFNetwork`, `libsystem_c.dylib`, `CoreServices`): **`234,915` symbols**, **`94,523` selectors**, and **`604,872` cross-image edges** built in **`14.68 s`** at **`191.73 MiB` Peak RSS** (`verify_n3_dsc_cross_image_graph.py`).
   - Query instantly across processes with `zeus-headless --mcp --project <idx.zeusdb>` (`query_symbol`, `query_selector`, `query_protocol`, `zeus_references` → `dsc_index_xrefs`, and cross-framework `zeus_call_path`).

---

[← MCP & AI Agents](MCP-and-AI-Agents.md) · [Next: Architectures & SLEIGH →](Architectures-and-SLEIGH.md)
