#![forbid(unsafe_code)]
//! Per-instruction provenance tracking (`Fate`) across lifting, SSA optimization,
//! expression folding, SAILR structuring, and C emission.

use crate::Pseudocode;
use crate::hir::{ExprId, ExpressionKind, HirExpression, HirFunction, StatementKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    Unaccounted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionProvenance {
    pub address: u64,
    pub mnemonic: String,
    pub fate: Fate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSummary {
    pub total_instructions: usize,
    pub lowered: usize,
    pub no_effect: usize,
    pub opaque: usize,
    pub unreachable: usize,
    pub eliminated_dead: usize,
    pub eliminated_forwarded: usize,
    pub eliminated_never_executed: usize,
    pub eliminated_unobserved: usize,
    pub eliminated_structured: usize,
    pub eliminated_output_limit: usize,
    pub unaccounted: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionProvenance {
    pub instructions: Vec<InstructionProvenance>,
    pub summary: ProvenanceSummary,
    pub address_to_lines: BTreeMap<u64, Vec<usize>>,
    pub line_to_addresses: Vec<Vec<u64>>,
}

#[derive(Debug, Default)]
pub(crate) struct ProvenanceInput {
    pub decoded_insns: Vec<(u64, String)>,
    pub pre_opt_reachable_addrs: BTreeSet<u64>,
    pub non_nop_lifted_addrs: BTreeSet<u64>,
    pub opaque_addrs: BTreeSet<u64>,
    pub post_opt_reachable_addrs: BTreeSet<u64>,
    pub post_opt_surviving_addrs: BTreeSet<u64>,
    pub boilerplate_addrs: BTreeSet<u64>,
    pub inlined_addrs: BTreeSet<u64>,
    pub dce_elided_addrs: BTreeSet<u64>,
    pub control_addrs: BTreeSet<u64>,
    pub output_truncated: bool,
}

fn is_no_effect_mnemonic(mnem: &str) -> bool {
    let lower = mnem.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "nop"
            | "nopw"
            | "nopl"
            | "endbr64"
            | "endbr32"
            | "hint"
            | "bti"
            | "yield"
            | "paciasp"
            | "pacibsp"
            | "xpaclri"
            | "fnop"
    ) || lower.starts_with("nop ")
}

fn collect_expr_addresses(
    expressions: &[HirExpression],
    id: ExprId,
    decoded_set: &BTreeSet<u64>,
    out: &mut BTreeSet<u64>,
    depth: usize,
) {
    if depth >= 32 {
        return;
    }
    let Some(expr) = expressions.get(id) else {
        return;
    };
    if decoded_set.contains(&expr.address) {
        out.insert(expr.address);
    }
    match &expr.kind {
        ExpressionKind::Operation { operands, .. }
        | ExpressionKind::Call { args: operands, .. } => {
            for &op in operands {
                collect_expr_addresses(expressions, op, decoded_set, out, depth + 1);
            }
        }
        ExpressionKind::LogicalNot { operand }
        | ExpressionKind::Cast { operand, .. }
        | ExpressionKind::FieldAccess { base: operand, .. }
        | ExpressionKind::AddrOf { operand } => {
            collect_expr_addresses(expressions, *operand, decoded_set, out, depth + 1);
        }
        ExpressionKind::LogicalAnd { left, right }
        | ExpressionKind::LogicalOr { left, right }
        | ExpressionKind::ArrayIndex {
            base: left,
            index: right,
        } => {
            collect_expr_addresses(expressions, *left, decoded_set, out, depth + 1);
            collect_expr_addresses(expressions, *right, decoded_set, out, depth + 1);
        }
        ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            collect_expr_addresses(expressions, *cond, decoded_set, out, depth + 1);
            collect_expr_addresses(expressions, *then_val, decoded_set, out, depth + 1);
            collect_expr_addresses(expressions, *else_val, decoded_set, out, depth + 1);
        }
        _ => {}
    }
}

fn collect_statement_addr_map(
    hir: &HirFunction,
    decoded_set: &BTreeSet<u64>,
) -> BTreeMap<usize, Vec<u64>> {
    let mut by_stmt: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for (stmt_id, _, _) in hir.walk() {
        let mut addrs = BTreeSet::new();
        let stmt = &hir.statements[stmt_id];
        if decoded_set.contains(&stmt.address) {
            addrs.insert(stmt.address);
        }
        match &stmt.kind {
            StatementKind::Instruction { instruction } => {
                if let Some(res) = instruction.result {
                    collect_expr_addresses(&hir.expressions, res, decoded_set, &mut addrs, 0);
                }
                for &op in &instruction.operands {
                    collect_expr_addresses(&hir.expressions, op, decoded_set, &mut addrs, 0);
                }
            }
            StatementKind::ConditionalJump { test, .. } => {
                collect_expr_addresses(
                    &hir.expressions,
                    test.expression,
                    decoded_set,
                    &mut addrs,
                    0,
                );
            }
            StatementKind::Region {
                header,
                alternative,
                post_test,
                ..
            } => {
                if let Some(alt) = alternative
                    && alt.address != 0
                    && decoded_set.contains(&alt.address)
                {
                    addrs.insert(alt.address);
                }
                match header {
                    crate::hir::Region::If { test } | crate::hir::Region::While { test } => {
                        collect_expr_addresses(
                            &hir.expressions,
                            test.expression,
                            decoded_set,
                            &mut addrs,
                            0,
                        );
                    }
                    crate::hir::Region::For { init, test, step } => {
                        if init.op != crate::hir::ForAssignOp::Nop {
                            collect_expr_addresses(
                                &hir.expressions,
                                init.target,
                                decoded_set,
                                &mut addrs,
                                0,
                            );
                            collect_expr_addresses(
                                &hir.expressions,
                                init.value,
                                decoded_set,
                                &mut addrs,
                                0,
                            );
                        }
                        collect_expr_addresses(
                            &hir.expressions,
                            test.expression,
                            decoded_set,
                            &mut addrs,
                            0,
                        );
                        if step.op != crate::hir::ForAssignOp::Nop {
                            collect_expr_addresses(
                                &hir.expressions,
                                step.target,
                                decoded_set,
                                &mut addrs,
                                0,
                            );
                            collect_expr_addresses(
                                &hir.expressions,
                                step.value,
                                decoded_set,
                                &mut addrs,
                                0,
                            );
                        }
                    }
                    crate::hir::Region::Switch { selector, .. } => {
                        collect_expr_addresses(
                            &hir.expressions,
                            *selector,
                            decoded_set,
                            &mut addrs,
                            0,
                        );
                    }
                    _ => {}
                }
                if let Some(pt) = post_test {
                    collect_expr_addresses(
                        &hir.expressions,
                        pt.expression,
                        decoded_set,
                        &mut addrs,
                        0,
                    );
                }
            }
            _ => {}
        }
        if !addrs.is_empty() {
            by_stmt.insert(stmt_id, addrs.into_iter().collect());
        }
    }
    by_stmt
}

pub(crate) fn build_provenance(
    input: ProvenanceInput,
    hir: &HirFunction,
    pseudocode: &Pseudocode,
) -> FunctionProvenance {
    let mut seen_addrs = BTreeSet::new();
    let mut unique_insns = Vec::with_capacity(input.decoded_insns.len());
    for (addr, mnem) in input.decoded_insns {
        if seen_addrs.insert(addr) {
            unique_insns.push((addr, mnem));
        }
    }

    let decoded_set: BTreeSet<u64> = unique_insns.iter().map(|(a, _)| *a).collect();
    let stmt_addrs = collect_statement_addr_map(hir, &decoded_set);

    let mut expr_addr_set = BTreeSet::new();
    for expr in &hir.expressions {
        if decoded_set.contains(&expr.address) {
            expr_addr_set.insert(expr.address);
        }
    }

    let mut line_to_addresses: Vec<Vec<u64>> = Vec::with_capacity(pseudocode.lines.len());
    let mut address_to_lines: BTreeMap<u64, Vec<usize>> = BTreeMap::new();

    for (line_idx, line) in pseudocode.lines.iter().enumerate() {
        let mut line_addrs = BTreeSet::new();
        if line.address != 0 && (decoded_set.contains(&line.address) || unique_insns.is_empty()) {
            line_addrs.insert(line.address);
        }
        // Attach expression provenance addresses referenced via token stmt_id on this line.
        for tok in &line.tokens {
            if let Some(sid) = tok.statement_id
                && let Some(extra) = stmt_addrs.get(&sid)
            {
                line_addrs.extend(extra.iter().copied());
            }
        }
        let ordered: Vec<u64> = line_addrs.into_iter().collect();
        for &a in &ordered {
            address_to_lines.entry(a).or_default().push(line_idx);
        }
        line_to_addresses.push(ordered);
    }

    // Fallback: if some line did not carry tokens with statement_id, still propagate
    // folded sub-expression provenance to any line matching that statement's address.
    for (&stmt_id, extra) in &stmt_addrs {
        let anchor = hir
            .statements
            .get(stmt_id)
            .map(|s| s.address)
            .filter(|a| address_to_lines.contains_key(a))
            .or_else(|| {
                extra
                    .iter()
                    .copied()
                    .find(|a| address_to_lines.contains_key(a))
            });
        if let Some(stmt_addr) = anchor
            && let Some(stmt_lines) = address_to_lines.get(&stmt_addr).cloned()
        {
            for &ea in extra {
                for &li in &stmt_lines {
                    if !line_to_addresses[li].contains(&ea) {
                        line_to_addresses[li].push(ea);
                    }
                    let entry = address_to_lines.entry(ea).or_default();
                    if !entry.contains(&li) {
                        entry.push(li);
                    }
                }
            }
        }
    }

    let mut instructions = Vec::with_capacity(unique_insns.len());
    let mut summary = ProvenanceSummary {
        total_instructions: unique_insns.len(),
        ..ProvenanceSummary::default()
    };

    for (addr, mnemonic) in unique_insns {
        let mapped_lines = address_to_lines.get(&addr).cloned().unwrap_or_default();
        let (fate, detail) = if !input.pre_opt_reachable_addrs.contains(&addr) {
            summary.unreachable += 1;
            (
                Fate::Unreachable,
                Some("unreachable from entry before optimization".into()),
            )
        } else if input.opaque_addrs.contains(&addr) {
            summary.opaque += 1;
            (Fate::Opaque, Some("modeled as opaque side effect".into()))
        } else if !mapped_lines.is_empty() {
            summary.lowered += 1;
            (Fate::Lowered, None)
        } else if !input.non_nop_lifted_addrs.contains(&addr) || is_no_effect_mnemonic(&mnemonic) {
            summary.no_effect += 1;
            (
                Fate::NoEffect,
                Some("padding / CET / no-effect instruction".into()),
            )
        } else if !input.post_opt_reachable_addrs.contains(&addr) {
            summary.eliminated_never_executed += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::NeverExecuted,
                },
                Some("pruned by SCCP/branch folding".into()),
            )
        } else if input.boilerplate_addrs.contains(&addr) {
            summary.eliminated_unobserved += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::Unobserved,
                },
                Some("ABI prologue/epilogue or callee-saved stack boilerplate".into()),
            )
        } else if input.inlined_addrs.contains(&addr) || expr_addr_set.contains(&addr) {
            summary.eliminated_forwarded += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::Forwarded,
                },
                Some("folded/forwarded into downstream expression".into()),
            )
        } else if input.control_addrs.contains(&addr) {
            summary.eliminated_structured += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::Structured,
                },
                Some("absorbed into structured control-flow region or condition".into()),
            )
        } else if !input.post_opt_surviving_addrs.contains(&addr)
            || input.dce_elided_addrs.contains(&addr)
        {
            summary.eliminated_dead += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::Dead,
                },
                Some("dead, self-copy, or zero-effect extension elided during lowering".into()),
            )
        } else if input.output_truncated {
            summary.eliminated_output_limit += 1;
            (
                Fate::Eliminated {
                    reason: EliminationReason::OutputLimit,
                },
                Some("omitted due to output line budget".into()),
            )
        } else {
            summary.unaccounted += 1;
            (
                Fate::Unaccounted,
                Some("surviving post-optimization instruction not mapped to emitted C".into()),
            )
        };

        instructions.push(InstructionProvenance {
            address: addr,
            mnemonic,
            fate,
            lines: mapped_lines,
            detail,
        });
    }

    let accounted = summary.lowered
        + summary.no_effect
        + summary.opaque
        + summary.unreachable
        + summary.eliminated_dead
        + summary.eliminated_forwarded
        + summary.eliminated_never_executed
        + summary.eliminated_unobserved
        + summary.eliminated_structured
        + summary.eliminated_output_limit;
    summary.unaccounted = summary.total_instructions.saturating_sub(accounted);
    debug_assert_eq!(accounted + summary.unaccounted, summary.total_instructions);

    FunctionProvenance {
        instructions,
        summary,
        address_to_lines,
        line_to_addresses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hir::{ParameterOrder, ReturnEvidence};
    use crate::{Line, LineKind};
    use zeus_types::TypeFact;

    #[test]
    fn accounts_for_every_fate_category_with_zero_unaccounted() {
        let input = ProvenanceInput {
            decoded_insns: vec![
                (0x1000, "endbr64".into()),
                (0x1004, "push".into()),
                (0x1008, "mov".into()),
                (0x100c, "add".into()),
                (0x1010, "jz".into()),
                (0x1014, "cpuid".into()),
                (0x1018, "xor".into()),
                (0x101c, "nop".into()),
                (0x1020, "ret".into()),
            ],
            pre_opt_reachable_addrs: [
                0x1000, 0x1004, 0x1008, 0x100c, 0x1010, 0x1014, 0x1018, 0x1020,
            ]
            .into_iter()
            .collect(),
            non_nop_lifted_addrs: [0x1004, 0x1008, 0x100c, 0x1010, 0x1014, 0x1018, 0x1020]
                .into_iter()
                .collect(),
            opaque_addrs: [0x1014].into_iter().collect(),
            post_opt_reachable_addrs: [0x1004, 0x1008, 0x100c, 0x1010, 0x1014, 0x1020]
                .into_iter()
                .collect(),
            post_opt_surviving_addrs: [0x1004, 0x1008, 0x1010, 0x1014, 0x1020]
                .into_iter()
                .collect(),
            boilerplate_addrs: [0x1004].into_iter().collect(),
            inlined_addrs: [0x1008].into_iter().collect(),
            control_addrs: [0x1010].into_iter().collect(),
            ..Default::default()
        };

        let hir = HirFunction {
            name: "f".into(),
            address: 0x1000,
            parameters: vec![],
            return_type: TypeFact::Bits(64),
            declared_signature: false,
            parameter_order: ParameterOrder::RegisterOrder,
            return_evidence: ReturnEvidence::Unresolved { register: None },
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![],
            statements: vec![],
            expressions: vec![],
        };
        let pseudo = Pseudocode {
            lines: vec![Line {
                address: 0x1020,
                indent: 1,
                text: "return arg0;".into(),
                kind: LineKind::Control,
                tokens: vec![],
            }],
            instructions: 9,
            blocks: 1,
            review: 0,
            signature: None,
        };
        let prov = build_provenance(input, &hir, &pseudo);
        assert_eq!(prov.summary.total_instructions, 9);
        assert_eq!(prov.summary.unaccounted, 0);
        assert_eq!(prov.summary.no_effect, 1); // 0x1000 endbr64
        assert_eq!(prov.summary.unreachable, 1); // 0x101c nop unreachable
        assert_eq!(prov.summary.opaque, 1); // 0x1014 cpuid
        assert_eq!(prov.summary.eliminated_unobserved, 1); // 0x1004 push
        assert_eq!(prov.summary.eliminated_forwarded, 1); // 0x1008 mov
        assert_eq!(prov.summary.eliminated_structured, 1); // 0x1010 jz
        assert_eq!(prov.summary.eliminated_dead, 1); // 0x100c add
        assert_eq!(prov.summary.eliminated_never_executed, 1); // 0x1018 xor
        assert_eq!(prov.summary.lowered, 1); // 0x1020 ret
    }

    #[test]
    fn unmapped_surviving_instruction_reports_unaccounted() {
        let input = ProvenanceInput {
            decoded_insns: vec![(0x2000, "add".into()), (0x2004, "ret".into())],
            pre_opt_reachable_addrs: [0x2000, 0x2004].into_iter().collect(),
            non_nop_lifted_addrs: [0x2000, 0x2004].into_iter().collect(),
            post_opt_reachable_addrs: [0x2000, 0x2004].into_iter().collect(),
            post_opt_surviving_addrs: [0x2000, 0x2004].into_iter().collect(),
            ..Default::default()
        };
        let hir = HirFunction {
            name: "f".into(),
            address: 0x2000,
            parameters: vec![],
            return_type: TypeFact::Bits(64),
            declared_signature: false,
            parameter_order: ParameterOrder::RegisterOrder,
            return_evidence: ReturnEvidence::Unresolved { register: None },
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![],
            statements: vec![],
            expressions: vec![],
        };
        let pseudo = Pseudocode {
            lines: vec![Line {
                address: 0x2004,
                indent: 1,
                text: "return arg0;".into(),
                kind: LineKind::Control,
                tokens: vec![],
            }],
            instructions: 2,
            blocks: 1,
            review: 0,
            signature: None,
        };
        let prov = build_provenance(input, &hir, &pseudo);
        assert_eq!(prov.summary.total_instructions, 2);
        assert_eq!(prov.summary.lowered, 1);
        assert_eq!(prov.summary.unaccounted, 1);
        assert_eq!(prov.instructions[0].fate, Fate::Unaccounted);
    }

    #[test]
    fn trap_and_pac_auth_are_not_no_effect_and_dropped_return_is_unaccounted() {
        assert!(!is_no_effect_mnemonic("int3"));
        assert!(!is_no_effect_mnemonic("autiasp"));
        assert!(!is_no_effect_mnemonic("autibsp"));
        let input = ProvenanceInput {
            decoded_insns: vec![
                (0x3000, "int3".into()),
                (0x3004, "autiasp".into()),
                (0x3008, "autibsp".into()),
                (0x300c, "ret".into()),
            ],
            pre_opt_reachable_addrs: [0x3000, 0x3004, 0x3008, 0x300c].into_iter().collect(),
            non_nop_lifted_addrs: [0x3000, 0x3004, 0x3008, 0x300c].into_iter().collect(),
            post_opt_reachable_addrs: [0x3000, 0x3004, 0x3008, 0x300c].into_iter().collect(),
            post_opt_surviving_addrs: [0x3000, 0x3004, 0x3008, 0x300c].into_iter().collect(),
            ..Default::default()
        };
        let hir = HirFunction {
            name: "f".into(),
            address: 0x3000,
            parameters: vec![],
            return_type: TypeFact::Bits(64),
            declared_signature: false,
            parameter_order: ParameterOrder::RegisterOrder,
            return_evidence: ReturnEvidence::Unresolved { register: None },
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![],
            statements: vec![],
            expressions: vec![],
        };
        let pseudo = Pseudocode {
            lines: Vec::new(),
            instructions: 4,
            blocks: 1,
            review: 0,
            signature: None,
        };
        let prov = build_provenance(input, &hir, &pseudo);
        assert_eq!(prov.summary.no_effect, 0);
        assert_eq!(prov.summary.unaccounted, 4);
        assert!(
            prov.instructions
                .iter()
                .all(|ins| ins.fate == Fate::Unaccounted)
        );
    }

    #[test]
    fn reachable_opaque_instruction_with_emitted_line_stays_opaque() {
        let input = ProvenanceInput {
            decoded_insns: vec![(0x4000, "mips16".into()), (0x4002, "restore".into())],
            pre_opt_reachable_addrs: [0x4000, 0x4002].into_iter().collect(),
            non_nop_lifted_addrs: [0x4000, 0x4002].into_iter().collect(),
            opaque_addrs: [0x4000].into_iter().collect(),
            post_opt_reachable_addrs: [0x4000, 0x4002].into_iter().collect(),
            post_opt_surviving_addrs: [0x4000, 0x4002].into_iter().collect(),
            ..Default::default()
        };
        let hir = HirFunction {
            name: "f".into(),
            address: 0x4000,
            parameters: vec![],
            return_type: TypeFact::Bits(32),
            declared_signature: false,
            parameter_order: ParameterOrder::RegisterOrder,
            return_evidence: ReturnEvidence::Unresolved { register: None },
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![],
            statements: vec![],
            expressions: vec![],
        };
        let pseudo = Pseudocode {
            lines: vec![
                Line {
                    address: 0x4000,
                    indent: 1,
                    text: "unlifted(\"mips16 0x700a\");".into(),
                    kind: LineKind::Review,
                    tokens: vec![],
                },
                Line {
                    address: 0x4002,
                    indent: 1,
                    text: "return;".into(),
                    kind: LineKind::Control,
                    tokens: vec![],
                },
            ],
            instructions: 2,
            blocks: 1,
            review: 1,
            signature: None,
        };
        let prov = build_provenance(input, &hir, &pseudo);
        assert_eq!(prov.summary.opaque, 1);
        assert_eq!(prov.summary.lowered, 1);
        assert_eq!(prov.instructions[0].fate, Fate::Opaque);
    }
}
