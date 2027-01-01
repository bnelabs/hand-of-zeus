//! Forward ZIR Taint Propagation & Bounded Bitvector Interval Analyzer.

use crate::emu::{canonical_reg, lift_analysis_function};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_ir::{Op, Space, VarNode, ZirFunction};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintSource {
    /// Register name (e.g., `"rdi"`, `"x0"`), stack slot (e.g., `"local_8"`), or constant address.
    pub location: String,
    /// Human-readable provenance tag (e.g., `"network_packet"`, `"argv1"`).
    pub label: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TaintSinkKind {
    MemoryWriteAddress,
    MemoryWriteValue,
    CallArgument,
    IndirectCallTarget,
    IndirectBranchTarget,
    BranchCondition,
    ReturnValue,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintSinkHit {
    pub address: u64,
    pub block_id: usize,
    pub kind: TaintSinkKind,
    pub labels: Vec<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaintReport {
    pub function: String,
    pub sources: Vec<TaintSource>,
    pub tainted_locations: BTreeMap<String, Vec<String>>,
    pub sink_hits: Vec<TaintSinkHit>,
}

fn var_key(arch: Architecture, node: &VarNode) -> Option<String> {
    match node.space {
        Space::Constant => None,
        Space::Temp => Some(format!("t{}", node.offset)),
        Space::Stack => Some(
            node.name
                .clone()
                .unwrap_or_else(|| format!("stack_{:x}", node.offset)),
        ),
        Space::Ram => Some(format!("ram_{:x}", node.offset)),
        Space::Register => node.name.as_deref().map(|n| canonical_reg(arch, n)),
    }
}

fn collect_expr_taint(
    arch: Architecture,
    node: &VarNode,
    taint: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(key) = var_key(arch, node) {
        if let Some(labels) = taint.get(&key) {
            out.extend(labels.iter().cloned());
        }
        // Handle composite memory expressions like `"rdi + rcx"`
        if node.space == Space::Register
            && let Some(raw) = &node.name
            && raw.contains(['+', '-', '*', ','])
        {
            for tok in raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$') {
                if !tok.is_empty() {
                    let c = canonical_reg(arch, tok);
                    if let Some(labels) = taint.get(&c) {
                        out.extend(labels.iter().cloned());
                    }
                }
            }
        }
    }
    out
}

fn call_arg_regs(arch: Architecture) -> &'static [&'static str] {
    match arch {
        Architecture::X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Architecture::Arm64 => &["x0", "x1", "x2", "x3", "x4", "x5"],
        Architecture::Arm | Architecture::Thumb => &["r0", "r1", "r2", "r3"],
        Architecture::RiscV32 | Architecture::RiscV64 => &["a0", "a1", "a2", "a3"],
        _ => &["eax", "ecx", "edx"],
    }
}

fn parse_taint_source_va(loc: &str) -> Option<(u64, Option<&str>)> {
    let trimmed = loc.trim();
    let (addr_s, reg_s) = match trimmed.split_once(':') {
        Some((a, r)) => (a.trim(), Some(r.trim()).filter(|s| !s.is_empty())),
        None => (trimmed, None),
    };
    let hex = addr_s
        .strip_prefix("0x")
        .or_else(|| addr_s.strip_prefix("0X"))?;
    let va = u64::from_str_radix(hex, 16).ok()?;
    Some((va, reg_s))
}

/// Propagate taint labels to fixed point across a lifted `ZirFunction`.
pub fn analyze_taint(func: &ZirFunction, sources: &[TaintSource]) -> TaintReport {
    let arch = func.architecture;
    let mut taint: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut addr_sources: BTreeMap<u64, Vec<(Option<String>, String)>> = BTreeMap::new();
    for src in sources {
        if let Some((va, reg_opt)) = parse_taint_source_va(&src.location) {
            addr_sources
                .entry(va)
                .or_default()
                .push((reg_opt.map(|r| canonical_reg(arch, r)), src.label.clone()));
            if let Some(r) = reg_opt {
                let _ = r;
            } else {
                taint
                    .entry(format!("0x{va:x}"))
                    .or_default()
                    .insert(src.label.clone());
            }
        } else {
            let key = canonical_reg(arch, &src.location);
            taint.entry(key).or_default().insert(src.label.clone());
        }
    }

    // Seed instruction-address taint sources onto the outputs/written vars of matching ZIR insns.
    if !addr_sources.is_empty() {
        for block in &func.blocks {
            for insn in &block.insns {
                if let Some(entries) = addr_sources.get(&insn.address) {
                    for (reg_opt, label) in entries {
                        if let Some(reg_name) = reg_opt {
                            taint
                                .entry(reg_name.clone())
                                .or_default()
                                .insert(label.clone());
                        } else {
                            if let Some(out) = &insn.output
                                && let Some(key) = var_key(arch, out)
                            {
                                taint.entry(key).or_default().insert(label.clone());
                            }
                            if insn.op == Op::Store
                                && let Some(dst) = insn.inputs.first()
                                && let Some(key) = var_key(arch, dst)
                            {
                                taint.entry(key).or_default().insert(label.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    // Fixed-point propagation over the CFG (bounded by 16 rounds for loops)
    for _ in 0..16 {
        let mut changed = false;
        for block in &func.blocks {
            for insn in &block.insns {
                let mut combined = BTreeSet::new();
                for input in &insn.inputs {
                    combined.extend(collect_expr_taint(arch, input, &taint));
                }
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    for &r in call_arg_regs(arch) {
                        if let Some(labels) = taint.get(r) {
                            combined.extend(labels.iter().cloned());
                        }
                    }
                }
                if combined.is_empty() {
                    continue;
                }
                if let Some(out) = &insn.output
                    && let Some(key) = var_key(arch, out)
                {
                    let entry = taint.entry(key).or_default();
                    let before = entry.len();
                    entry.extend(combined.iter().cloned());
                    if entry.len() > before {
                        changed = true;
                    }
                }
                if insn.op == Op::Store
                    && insn.inputs.len() >= 2
                    && let Some(dst_key) = var_key(arch, &insn.inputs[0])
                {
                    let val_taint = collect_expr_taint(arch, &insn.inputs[1], &taint);
                    if !val_taint.is_empty() {
                        let entry = taint.entry(dst_key).or_default();
                        let before = entry.len();
                        entry.extend(val_taint);
                        if entry.len() > before {
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Collect sink hits after convergence
    let mut sink_hits = Vec::new();
    for block in &func.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Store if insn.inputs.len() >= 2 => {
                    let addr_t = collect_expr_taint(arch, &insn.inputs[0], &taint);
                    if !addr_t.is_empty() {
                        sink_hits.push(TaintSinkHit {
                            address: insn.address,
                            block_id: block.id,
                            kind: TaintSinkKind::MemoryWriteAddress,
                            labels: addr_t.into_iter().collect(),
                            detail: format!("store to tainted address {}", insn.inputs[0]),
                        });
                    }
                    let val_t = collect_expr_taint(arch, &insn.inputs[1], &taint);
                    if !val_t.is_empty() {
                        sink_hits.push(TaintSinkHit {
                            address: insn.address,
                            block_id: block.id,
                            kind: TaintSinkKind::MemoryWriteValue,
                            labels: val_t.into_iter().collect(),
                            detail: format!(
                                "store tainted value {} -> {}",
                                insn.inputs[1], insn.inputs[0]
                            ),
                        });
                    }
                }
                Op::CallInd => {
                    if let Some(target) = insn.inputs.first() {
                        let t = collect_expr_taint(arch, target, &taint);
                        if !t.is_empty() {
                            sink_hits.push(TaintSinkHit {
                                address: insn.address,
                                block_id: block.id,
                                kind: TaintSinkKind::IndirectCallTarget,
                                labels: t.into_iter().collect(),
                                detail: format!("tainted indirect call target {target}"),
                            });
                        }
                    }
                }
                Op::BranchInd => {
                    if let Some(target) = insn.inputs.first() {
                        let t = collect_expr_taint(arch, target, &taint);
                        if !t.is_empty() {
                            sink_hits.push(TaintSinkHit {
                                address: insn.address,
                                block_id: block.id,
                                kind: TaintSinkKind::IndirectBranchTarget,
                                labels: t.into_iter().collect(),
                                detail: format!("tainted indirect branch target {target}"),
                            });
                        }
                    }
                }
                Op::CBranch => {
                    if let Some(cond) = insn.inputs.first() {
                        let t = collect_expr_taint(arch, cond, &taint);
                        if !t.is_empty() {
                            sink_hits.push(TaintSinkHit {
                                address: insn.address,
                                block_id: block.id,
                                kind: TaintSinkKind::BranchCondition,
                                labels: t.into_iter().collect(),
                                detail: format!("tainted branch condition {cond}"),
                            });
                        }
                    }
                }
                Op::Call => {
                    // Check if any standard ABI arg register is tainted at call site
                    let arg_regs = call_arg_regs(arch);
                    let mut call_t = BTreeSet::new();
                    let mut tainted_args = Vec::new();
                    for &r in arg_regs {
                        if let Some(labels) = taint.get(r)
                            && !labels.is_empty()
                        {
                            call_t.extend(labels.iter().cloned());
                            tainted_args.push(r);
                        }
                    }
                    if !call_t.is_empty() {
                        sink_hits.push(TaintSinkHit {
                            address: insn.address,
                            block_id: block.id,
                            kind: TaintSinkKind::CallArgument,
                            labels: call_t.into_iter().collect(),
                            detail: format!(
                                "tainted call args [{}] at {}",
                                tainted_args.join(", "),
                                insn.note.as_deref().unwrap_or("call")
                            ),
                        });
                    }
                }
                Op::Return => {
                    let mut ret_t = BTreeSet::new();
                    for input in &insn.inputs {
                        ret_t.extend(collect_expr_taint(arch, input, &taint));
                    }
                    if !ret_t.is_empty() {
                        sink_hits.push(TaintSinkHit {
                            address: insn.address,
                            block_id: block.id,
                            kind: TaintSinkKind::ReturnValue,
                            labels: ret_t.into_iter().collect(),
                            detail: "tainted value flows into function return".into(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    let tainted_locations = taint
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    TaintReport {
        function: func.name.clone(),
        sources: sources.to_vec(),
        tainted_locations,
        sink_hits,
    }
}

pub fn analyze_taint_on_analysis(
    analysis: &Analysis,
    address: u64,
    sources: &[TaintSource],
) -> Result<TaintReport, String> {
    let mut func = lift_analysis_function(analysis, address)?;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            if insn.op == Op::Call
                && insn.note.is_none()
                && let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
                && let Some(sym) = analysis.display_name(target.offset)
            {
                insn.note = Some(sym.to_owned());
            }
        }
    }
    Ok(analyze_taint(&func, sources))
}

/// Unsigned 64-bit closed bitvector interval `[min, max]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    pub min: u64,
    pub max: u64,
}

impl Interval {
    pub const TOP: Self = Self {
        min: 0,
        max: u64::MAX,
    };

    pub const fn singleton(v: u64) -> Self {
        Self { min: v, max: v }
    }

    pub const fn range(min: u64, max: u64) -> Self {
        if min <= max {
            Self { min, max }
        } else {
            Self { min: max, max: min }
        }
    }

    pub const fn is_singleton(self) -> Option<u64> {
        if self.min == self.max {
            Some(self.min)
        } else {
            None
        }
    }

    pub const fn join(self, other: Self) -> Self {
        Self {
            min: if self.min < other.min {
                self.min
            } else {
                other.min
            },
            max: if self.max > other.max {
                self.max
            } else {
                other.max
            },
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, other: Self) -> Self {
        match (
            self.min.checked_add(other.min),
            self.max.checked_add(other.max),
        ) {
            (Some(lo), Some(hi)) => Self { min: lo, max: hi },
            _ => Self::TOP,
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, other: Self) -> Self {
        if self.min >= other.max {
            Self {
                min: self.min - other.max,
                max: self.max.saturating_sub(other.min),
            }
        } else {
            Self::TOP
        }
    }

    pub fn and(self, other: Self) -> Self {
        if let (Some(a), Some(b)) = (self.is_singleton(), other.is_singleton()) {
            return Self::singleton(a & b);
        }
        Self {
            min: 0,
            max: self.max.min(other.max),
        }
    }

    pub fn or(self, other: Self) -> Self {
        if let (Some(a), Some(b)) = (self.is_singleton(), other.is_singleton()) {
            return Self::singleton(a | b);
        }
        Self {
            min: self.min.max(other.min),
            max: self.max | other.max,
        }
    }

    pub fn xor(self, other: Self) -> Self {
        if let (Some(a), Some(b)) = (self.is_singleton(), other.is_singleton()) {
            return Self::singleton(a ^ b);
        }
        Self::TOP
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpaquePredicate {
    pub address: u64,
    pub always_taken: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntervalReport {
    pub var_ranges: BTreeMap<String, Interval>,
    pub opaque_predicates: Vec<OpaquePredicate>,
}

/// Bounded bitvector interval analysis to discover value ranges and opaque predicates.
pub fn analyze_intervals(
    func: &ZirFunction,
    initial: &BTreeMap<String, Interval>,
) -> IntervalReport {
    let arch = func.architecture;
    let mut env: BTreeMap<String, Interval> = initial
        .iter()
        .map(|(k, &v)| (canonical_reg(arch, k), v))
        .collect();

    let eval = |env: &BTreeMap<String, Interval>, node: &VarNode| -> Interval {
        match node.space {
            Space::Constant => Interval::singleton(node.offset),
            _ => var_key(arch, node)
                .and_then(|k| env.get(&k).copied())
                .unwrap_or(Interval::TOP),
        }
    };

    let mut opaque_predicates = Vec::new();
    for block in &func.blocks {
        let mut subtract_flags = None;
        for insn in &block.insns {
            let a = insn
                .inputs
                .first()
                .map(|v| eval(&env, v))
                .unwrap_or(Interval::TOP);
            let b = insn
                .inputs
                .get(1)
                .map(|v| eval(&env, v))
                .unwrap_or(Interval::TOP);
            let res = match insn.op {
                Op::X86Flags(kind) => {
                    subtract_flags =
                        (kind == zeus_ir::x86::FlagOperation::Subtract).then_some((a, b));
                    Some(Interval::TOP)
                }
                Op::X86Condition(condition) => {
                    let proof = subtract_flags
                        .zip(condition.subtraction_comparison())
                        .and_then(|((left, right), (operation, swap))| {
                            let (a, b) = if swap { (right, left) } else { (left, right) };
                            match operation {
                                Op::ULt if a.max < b.min => Some(true),
                                Op::ULt if a.min >= b.max => Some(false),
                                Op::ULe if a.max <= b.min => Some(true),
                                Op::ULe if a.min > b.max => Some(false),
                                Op::Eq if a.max < b.min || b.max < a.min => Some(false),
                                Op::Ne if a.max < b.min || b.max < a.min => Some(true),
                                _ => None,
                            }
                        });
                    Some(proof.map_or(Interval::range(0, 1), |value| {
                        Interval::singleton(u64::from(value))
                    }))
                }
                Op::Call | Op::CallInd => {
                    subtract_flags = None;
                    insn.output.as_ref().map(|_| Interval::TOP)
                }
                Op::Copy | Op::ZExt | Op::Trunc => Some(a),
                Op::Add => Some(a.add(b)),
                Op::Sub => Some(a.sub(b)),
                Op::And => Some(a.and(b)),
                Op::Or => Some(a.or(b)),
                Op::Xor => Some(a.xor(b)),
                Op::Eq => {
                    if let (Some(x), Some(y)) = (a.is_singleton(), b.is_singleton()) {
                        Some(Interval::singleton(u64::from(x == y)))
                    } else if a.max < b.min || b.max < a.min {
                        Some(Interval::singleton(0))
                    } else {
                        Some(Interval::range(0, 1))
                    }
                }
                Op::Ne => {
                    if let (Some(x), Some(y)) = (a.is_singleton(), b.is_singleton()) {
                        Some(Interval::singleton(u64::from(x != y)))
                    } else if a.max < b.min || b.max < a.min {
                        Some(Interval::singleton(1))
                    } else {
                        Some(Interval::range(0, 1))
                    }
                }
                Op::ULt => {
                    if a.max < b.min {
                        Some(Interval::singleton(1))
                    } else if a.min >= b.max {
                        Some(Interval::singleton(0))
                    } else {
                        Some(Interval::range(0, 1))
                    }
                }
                Op::ULe => {
                    if a.max <= b.min {
                        Some(Interval::singleton(1))
                    } else if a.min > b.max {
                        Some(Interval::singleton(0))
                    } else {
                        Some(Interval::range(0, 1))
                    }
                }
                Op::Select => {
                    let c = insn
                        .inputs
                        .get(2)
                        .map(|v| eval(&env, v))
                        .unwrap_or(Interval::TOP);
                    match a.is_singleton() {
                        Some(0) => Some(c),
                        Some(_) => Some(b),
                        None => Some(b.join(c)),
                    }
                }
                Op::CBranch => {
                    if let Some(cond_val) = a.is_singleton() {
                        opaque_predicates.push(OpaquePredicate {
                            address: insn.address,
                            always_taken: cond_val != 0,
                            detail: format!(
                                "condition {} resolves statically to {}",
                                insn.inputs[0],
                                if cond_val != 0 { "true" } else { "false" }
                            ),
                        });
                    }
                    None
                }
                _ => insn.output.as_ref().map(|_| Interval::TOP),
            };
            if let (Some(out), Some(val)) = (&insn.output, res)
                && let Some(key) = var_key(arch, out)
            {
                env.entry(key)
                    .and_modify(|prev| *prev = prev.join(val))
                    .or_insert(val);
            }
        }
    }

    IntervalReport {
        var_ranges: env,
        opaque_predicates,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::RawOptions;

    #[test]
    fn taint_tracks_input_through_arithmetic_to_return_and_store() {
        // x86-64:
        //   mov rax, rdi      ; 48 89 F8
        //   add rax, 0x10     ; 48 83 C0 10
        //   mov [rsi], rax    ; 48 89 06
        //   ret               ; C3
        let code: &[u8] = &[
            0x48, 0x89, 0xF8, 0x48, 0x83, 0xC0, 0x10, 0x48, 0x89, 0x06, 0xC3,
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();

        let report = analyze_taint_on_analysis(
            &analysis,
            0x4000,
            &[TaintSource {
                location: "rdi".into(),
                label: "attacker_input".into(),
            }],
        )
        .unwrap();

        assert!(
            report
                .sink_hits
                .iter()
                .any(|h| h.kind == TaintSinkKind::MemoryWriteValue
                    && h.labels.contains(&"attacker_input".into()))
        );
        assert!(
            report
                .sink_hits
                .iter()
                .any(|h| h.kind == TaintSinkKind::ReturnValue
                    && h.labels.contains(&"attacker_input".into()))
        );
    }

    #[test]
    fn interval_analyzer_detects_opaque_predicate() {
        // x86-64:
        //   and edi, 0x0F     ; 83 E7 0F  -> rdi in [0, 15]
        //   cmp edi, 0x20     ; 83 FF 20
        //   jb  +2            ; 72 02     -> ALWAYS TAKEN since max(15) < 32!
        //   xor eax, eax      ; 31 C0
        //   ret               ; C3
        let code: &[u8] = &[
            0x83, 0xE7, 0x0F, 0x83, 0xFF, 0x20, 0x72, 0x02, 0x31, 0xC0, 0xC3,
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x5000,
                endian: None,
            }),
        )
        .unwrap();
        let func = lift_analysis_function(&analysis, 0x5000).unwrap();
        let report = analyze_intervals(&func, &BTreeMap::new());
        assert!(
            report.opaque_predicates.iter().any(|p| p.always_taken),
            "expected always-taken opaque predicate, got {:?}",
            report
        );
    }

    #[test]
    fn taint_propagates_from_instruction_address_source_to_call_arg_sink() {
        use zeus_ir::{VarNode, ZirBlock, ZirFunction, ZirInsn};
        let func = ZirFunction {
            name: "va_src_test".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdx", 8)),
                        inputs: vec![VarNode::reg("rsi", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x2000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1009,
                        op: Op::Return,
                        output: None,
                        inputs: vec![],
                        note: None,
                    },
                ],
            }],
        };
        let report = analyze_taint(
            &func,
            &[TaintSource {
                location: "0x1000".into(),
                label: "req_len".into(),
            }],
        );
        assert!(
            report.sink_hits.iter().any(|h| {
                h.address == 0x1004
                    && h.kind == TaintSinkKind::CallArgument
                    && h.labels.iter().any(|l| l == "req_len")
            }),
            "expected VA-seeded taint to reach CallArgument sink, got {:?}",
            report.sink_hits
        );
    }
}
