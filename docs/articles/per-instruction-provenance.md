# Tracking Every Instruction's Fate in a Pure-Rust Decompiler

The worst bug in a decompiler is a silent one: dropping an instruction it cannot lift.

Every real architecture carries a long tail of instructions. Between SIMD variants, pointer-authentication hints, system registers, and vendor extensions, no lifter covers an entire ISA on day one. In a desktop workflow, a reverse engineer glancing between assembly and pseudocode can sometimes spot a missing step.

When an AI agent reads decompiled C through MCP, nobody is glancing at the disassembly beside it. If the decompiler skips an unmodeled instruction and returns tidy C, the agent trusts the page and builds an audit or rewrite on top of an omission.

While building [Hand of Zeus (`HoZ`)](https://github.com/bnelabs/hand-of-zeus) (v0.5.6), a standalone reverse-engineering toolkit in pure Rust (`#![forbid(unsafe_code)]` across the SLEIGH engine, binary parsers, IR passes, and decompiler), we made per-instruction accounting a pipeline invariant rather than a debug log.

## 1. Treating unmodeled instructions as explicit barriers (`Op::Opaque`)

The lifter in `zeus-ir` is not allowed to turn an unmodeled instruction into a silent no-op. When a decoder recognizes the bytes or address of an instruction whose semantics are not modeled yet, the lifter emits an explicit `Op::Opaque` node:

```rust
pub enum Op {
    // ... arithmetic, memory, control-flow, SIMD, flags ...
    Clobber,
    Unimplemented,
    /// Unmodeled instruction whose explicit read/write operand hints
    /// and memory clobber are preserved.
    Opaque,
}
```

Because Rust checks enum matches across the middle-end, `Op::Opaque` acts as a conservative fence wherever an optimizer could otherwise erase evidence:

- **Sparse Conditional Constant Propagation (`sccp.rs`):** `Op::Opaque` marks its outputs `Overdefined`, preventing downstream branches from folding on partial knowledge.
- **Partitioned Memory SSA (`middle.rs`):** `Op::Opaque` maps to `SideEffect::Unlifted`. Dead-store elimination on local stack slots checks for unlifted effects and leaves stores intact rather than deleting writes an opaque instruction might read.
- **Value-range analysis (`range.rs`):** hitting `Op::Opaque` or `Op::Unimplemented` aborts optimistic range proofs for that function.

This costs some neatness. Extra temporaries and surviving stack stores show up around rare instructions, which is a fair price for refusing to fabricate behavior.

## 2. Assigning every decoded instruction an explicit `Fate`

Keeping `Op::Opaque` in the IR prevents silent mis-optimization, but callers still need to know which machine instructions made it into C and why the rest did not.

In `zeus-decompiler/src/provenance.rs`, every decoded instruction in a function receives a `Fate` after lifting, SSA passes, expression folding, SAILR structuring, and C emission:

```rust
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EliminationReason {
    Dead,
    Forwarded,
    NeverExecuted,
    Unobserved,
    Structured,
    OutputLimit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fate", rename_all = "snake_case")]
pub enum Fate {
    Lowered,
    NoEffect,
    Opaque,
    Unreachable,
    Eliminated { reason: EliminationReason },
}
```

Three small choices kept the accounting practical:

1. **A dedicated `Fate::NoEffect` bucket.** Modern x86_64 and ARM64 code is full of `nop`, `endbr64`, `bti`, `paciasp`, `autiasp`, `hint`, and `yield`. Marking them `Opaque` cries wolf on every prologue; dropping them breaks the sum.
2. **Bidirectional address-to-line maps.** Each HIR expression carries its originating instruction address (`expr.address`). Walking the final structured HIR produces `address_to_lines` (`BTreeMap<u64, Vec<usize>>`) and `line_to_addresses` (`Vec<Vec<u64>>`), letting both the UI and MCP tools trace any emitted C line back to its bytes.
3. **An `unaccounted: usize` invariant.** `ProvenanceSummary` counts every fate bucket plus `unaccounted`. If a new pass drops an address without recording a reason, tests fail on `unaccounted > 0`.

## 3. Real output on stripped Apple Silicon `arm64e` `/usr/bin/ssh`

Running `zeus-headless` v0.5.6 on the stripped OpenSSH subprocess handler (`sub_100069D00`, `2040 B`), the MCP decompiler returns both the C11 output and a full accounting summary:

```json
{
  "function": "sub_100069D00",
  "function_origin": "inferred",
  "provenance": {
    "origin": "inferred",
    "summary": {
      "total_instructions": 510,
      "lowered": 168,
      "no_effect": 0,
      "opaque": 0,
      "unreachable": 0,
      "eliminated_dead": 29,
      "eliminated_forwarded": 8,
      "eliminated_never_executed": 264,
      "eliminated_structured": 15,
      "eliminated_unobserved": 26,
      "eliminated_output_limit": 0,
      "unaccounted": 0
    }
  }
}
```

Whenever `opaque > 0`, the response also lists `opaque_addresses` and serves a paginated `provenance_page` so a person or an agent can inspect the exact raw instructions instead of guessing around them.

Running `zeus export-c --verify-compile --function 0x100069D00 /usr/bin/ssh` rebuilt a `271 KB` ARM64 binary (`compile_ok: true`, `991` relocations, `2,985` strings) while marking `status: "partial"` because `8` callees sat outside the single-function export.

## 4. What Rust gave us, and what still belongs to older tools

Maintaining `#![forbid(unsafe_code)]` across the decompiler, SSA passes, and SLEIGH loader nudged the design toward flat arena indices (`ExprId`, `BTreeSet<u64>`) and closed enums (`Op`, `ExpressionKind`, `StatementKind`, `Fate`). Adding a new IR or HIR variant immediately flags every pass and provenance walker at compile time.

Across a 9-target benchmark suite (desktop binaries, embedded ARM/RISC-V/MIPS, raw ESP32, and OpenWrt SquashFS), this kept the binaries small (`28 MiB` headless, `35 MiB` desktop) and quick (`3.0 ms` MCP boot, `23-29 ms` cold triage on `sqlite3` and `ssh`, `38-46 MiB` RAM on embedded sweeps). We also carry the same rule into differential testing (`zeus certify`): self-referential matches against our own ZIR emulator are tagged `tentative_zir_agrees`, reserving full agreement for independent oracles (`ET_DYN`, QEMU user-mode, or `wasmi`).

Hand of Zeus is still young. Decades-old commercial suites still produce cleaner manual C with fewer casts, and speed-focused native sweep engines still finish mainstream x86 and PE scans faster. Where we fall short, we try to mark it in plain light so nobody has to read blind.

*Hand of Zeus is source-available under MITNC-1.1 (MIT-style permissions for individuals and companies, with a no-capture clause against asymmetric AI model labs): https://github.com/bnelabs/hand-of-zeus*
