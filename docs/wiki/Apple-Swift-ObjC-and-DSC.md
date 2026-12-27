# Apple Platform Engine: Swift 5/6, ObjC ARC/Blocks & `dyld_shared_cache`

Hand of Zeus analyzes standalone thin/fat Mach-O binaries (`arm64`, `arm64e` PAC, `x86_64`) and split `dyld_shared_cache` archives.

---

## 1. Swift 5/6 Reflection & Concurrency (`__swift5_*`)

Recovers runtime metadata on stripped and split-DSC Swift 5/6 binaries:

| Section / Symbol Pattern | Extracted Artifact | Where Surfaced |
|---|---|---|
| `__swift5_types`, `__swift5_types2` | Nominal `Struct`, `Class`, `Enum` descriptors and accessors | `zeus_metadata.swift_nominal_types` |
| `__swift5_fieldmd`, `__swift5_reflstr`, `*vpWvd` | Field names, demangled types, flags, and offsets | `zeus_metadata.swift_field_descriptors`, `TypeLibrary` |
| `__swift5_protos`, `*Tq` | Protocol requirement tables | `zeus_metadata.swift_protocols` |
| `__swift5_proto`, `*WP` | Static, resilient, and symbol-backed witness tables | `zeus_metadata.swift_conformances` |
| `__swift5_assocty` | Associated type mappings | `zeus_metadata.swift_associated_types` |
| `*WV`, `*VW`, `*Ma` | Value Witness Tables and metadata accessors | `zeus_metadata.swift_value_witness_tables`, `swift_metadata_accessors` |
| `__swift5_async`, `*Tu`, `TY0_`–`TY9_`, `TQ0_`–`TQ9_` | Async task context size and resume continuations | `zeus_metadata.swift_async_functions`, `zeus_decompile_ssa.swift_async_links` |

The decompiler recognizes Swift ABI registers (`x20` `self`, `x21` `swift_error`, `x22` `async_ctx`) and rewrites resolved witness/VWT indirect slots into readable calls where metadata is present.

---

## 2. Objective-C ARC Folding & Block Recovery

- **Block recovery:** Recovers static `__NSConcreteGlobalBlock` literals and scans ARM64/x86-64 function bodies for stack/heap `__NSConcreteStackBlock` and `Block_byref` captures, persisting recovered blocks in `.zeusdb`.
- **ARC folding (`fold_arc`):** Enabled by default (`fold_arc: true`) on `zeus_decompile_ssa` to collapse routine retain/release/autorelease calls into cleaner assignments. Pass `fold_arc: false` to audit raw reference-counting paths.

---

## 3. Streaming `dyld_shared_cache` Indexing

`zeus_dsc` supports two complementary modes:

1. **Selective mounting (`mount`):** Maps only requested frameworks (with optional `transitive_depth`), applies slide v1–v5 and PAC stripping, resolves stubs, and extracts cross-subcache ObjC/Swift metadata.
2. **Cross-image graph index (`index_build` / `index_open` / `query_*`):** Indexes target frameworks in two bounded streaming passes into persistent `.zeusdb` tables (`dsc_index_meta_v1`, `dsc_xref_symbols_v1`, `dsc_xref_selectors_v1`, `dsc_xref_edges_v1`). Reopen later with `zeus-headless --mcp --project <idx.zeusdb>` to query symbols, selectors, protocols, cross-references, and call paths.

---

[← MCP & AI Agents](MCP-and-AI-Agents.md) · [Next: Architectures & SLEIGH →](Architectures-and-SLEIGH.md)
