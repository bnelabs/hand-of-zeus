#![forbid(unsafe_code)]

use super::*;
use crate::hir::printer::render_predicate;
use crate::hir::{Comparison, HirExpression};
use zeus_ir::Space;
use zeus_types::{TypeFact, TypeKind};

fn make_cmp_pred(
    expressions: &mut Vec<HirExpression>,
    lhs_name: &str,
    symbol: &'static str,
    rhs_val: u64,
) -> Predicate {
    let lhs = expressions.len();
    expressions.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Bits(32),
        kind: ExpressionKind::Variable {
            name: lhs_name.into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 32,
        },
        format_override: None,
    });
    let rhs = expressions.len();
    expressions.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Bits(32),
        kind: ExpressionKind::Constant { value: rhs_val },
        format_override: None,
    });
    let op = match symbol {
        "==" => Op::Eq,
        "!=" => Op::Ne,
        "<" => Op::SLt,
        _ => Op::SLe,
    };
    let expr = expressions.len();
    expressions.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Operation {
            op,
            operands: vec![lhs, rhs],
            note: None,
        },
        format_override: None,
    });
    Predicate {
        expression: expr,
        comparison: Some(Comparison {
            left: lhs,
            right: rhs,
            symbol,
            signed: true,
            width: 4,
            left_unsigned: false,
            right_unsigned: false,
        }),
        tree: None,
    }
}

fn invert_test(expressions: &mut Vec<HirExpression>, addr: u64, mut p: Predicate) -> Predicate {
    if let Some(cmp) = &mut p.comparison {
        cmp.symbol = crate::hir::printer::invert_cmp_sym(cmp.symbol);
    }
    let expr = expressions.len();
    expressions.push(HirExpression {
        address: addr,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::LogicalNot {
            operand: p.expression,
        },
        format_override: None,
    });
    p.expression = expr;
    p
}

fn ret_const(expressions: &mut Vec<HirExpression>, indent: usize, val: u64) -> Event {
    let c = expressions.len();
    expressions.push(HirExpression {
        address: 0x100,
        ty: TypeFact::Bits(32),
        kind: ExpressionKind::Constant { value: val },
        format_override: None,
    });
    Event::new(
        0x100,
        indent,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Return,
                note: None,
                result: None,
                operands: vec![c],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    )
}

#[test]
fn duplicates_trivial_tails_and_structures_forward_gotos() {
    let mut exprs = Vec::new();
    let pred = make_cmp_pred(&mut exprs, "arg0", "==", 0);
    let r1 = ret_const(&mut exprs, 1, 1);
    let r0 = ret_const(&mut exprs, 1, 0);
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred,
                jump: Jump::Block(3),
            }),
        ),
        r1,
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 3 }),
        ),
        r0,
    ];
    cleanup_control_flow(&mut events, &mut exprs, true, None, None, invert_test);
    assert!(
        !events.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(
                StatementKind::Jump { .. } | StatementKind::ConditionalJump { .. }
            )
        )),
        "expected all gotos eliminated, len={}",
        events.len()
    );
}

#[test]
fn normalizes_bottom_tested_while_into_do_while() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x12,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "sum".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
    ];
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let rem_pred = make_cmp_pred(&mut exprs, "rem", "==", 0);
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Add,
                    note: None,
                    result: Some(1),
                    operands: vec![1, 0],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: rem_pred,
                jump: Jump::Break,
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
    ];
    cleanup_control_flow(&mut events, &mut exprs, true, None, None, invert_test);
    assert!(matches!(events[0].kind, EventKind::Open(Region::DoWhile)));
    match &events.last().unwrap().kind {
        EventKind::Close(Some(p)) => assert_eq!(render_predicate(&exprs, p), "rem != 0"),
        _ => panic!("expected Close(Some) after bottom-tested while normalization"),
    }
}

fn nop_assign(exprs: &mut Vec<HirExpression>, addr: u64, text: &str, indent: usize) -> Event {
    let eid = exprs.len();
    exprs.push(HirExpression {
        address: addr,
        ty: TypeFact::Bits(64),
        kind: ExpressionKind::Variable {
            name: "x".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 64,
        },
        format_override: None,
    });
    Event::new(
        addr,
        indent,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Copy,
                note: None,
                result: Some(eid),
                operands: vec![eid],
                format_override: Some(text.to_owned()),
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    )
}

#[test]
fn forward_break_continue_inline_and_if_end_gotos() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    }];
    let c_pred = make_cmp_pred(&mut exprs, "c", "!=", 0);
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };

    // 1. forward_break_continue_labels: goto label before While Close(None) -> continue;
    let mut ev1 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: one_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred.clone(),
                jump: Jump::Block(42),
            }),
        ),
        nop_assign(&mut exprs, 0x14, "x = 2;", 2),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Label { block: 42 }),
        ),
        Event::new(0x18, 1, EventKind::Close(None)),
    ];
    assert!(forward_break_continue_labels(&mut ev1, &exprs));
    assert!(matches!(
        ev1[1].kind,
        EventKind::Statement(StatementKind::ConditionalJump {
            jump: Jump::Continue,
            ..
        })
    ));

    // 2. inline_single_use_blocks with Close(None) -> break; continuation
    let mut ev2 = vec![
        Event::new(0x20, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x22,
            2,
            EventKind::Open(Region::If {
                test: c_pred.clone(),
            }),
        ),
        Event::new(
            0x24,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(77),
            }),
        ),
        Event::new(0x26, 2, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x28, "x = 1;", 2),
        Event::new(
            0x2a,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x2c,
            2,
            EventKind::Statement(StatementKind::Label { block: 77 }),
        ),
        nop_assign(&mut exprs, 0x2e, "x = 9;", 2),
        Event::new(0x30, 1, EventKind::Close(None)),
    ];
    assert!(inline_single_use_blocks(&mut ev2, &exprs));
    // Label 77 and trailing goto must be gone, and loop should still close cleanly.
    assert!(
        !ev2.iter()
            .any(|e| e.goto() == Some(77) || e.label() == Some(77))
    );

    // 3. structure_if_end_forward_gotos Cases 1, 2, and 3
    // Case 1: if (c) { x = 1; goto L; } x = 2; L: x = 3;
    let mut ev_c1 = vec![
        Event::new(
            0x40,
            1,
            EventKind::Open(Region::If {
                test: c_pred.clone(),
            }),
        ),
        nop_assign(&mut exprs, 0x42, "x = 1;", 2),
        Event::new(
            0x44,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(90),
            }),
        ),
        Event::new(0x46, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x48, "x = 2;", 1),
        Event::new(
            0x4a,
            1,
            EventKind::Statement(StatementKind::Label { block: 90 }),
        ),
        nop_assign(&mut exprs, 0x4c, "x = 3;", 1),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_c1, &exprs));
    assert!(ev_c1.iter().any(|e| matches!(e.kind, EventKind::Else)));
    assert!(!ev_c1.iter().any(|e| e.goto() == Some(90)));

    // Case 2: if (c) { x = 1; goto L; } else { x = 2; } x = 4; L: x = 3;
    let mut ev_c2 = vec![
        Event::new(
            0x50,
            1,
            EventKind::Open(Region::If {
                test: c_pred.clone(),
            }),
        ),
        nop_assign(&mut exprs, 0x52, "x = 1;", 2),
        Event::new(
            0x54,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(91),
            }),
        ),
        Event::new(0x56, 1, EventKind::Else),
        nop_assign(&mut exprs, 0x58, "x = 2;", 2),
        Event::new(0x5a, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x5c, "x = 4;", 1),
        Event::new(
            0x5e,
            1,
            EventKind::Statement(StatementKind::Label { block: 91 }),
        ),
        nop_assign(&mut exprs, 0x60, "x = 3;", 1),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_c2, &exprs));
    assert!(
        !ev_c2
            .iter()
            .any(|e| e.goto() == Some(91) || e.label() == Some(91))
    );

    // Case 3: if (c) { x = 1; } else { x = 2; goto L; } x = 4; L: x = 3;
    let mut ev_c3 = vec![
        Event::new(0x70, 1, EventKind::Open(Region::If { test: c_pred })),
        nop_assign(&mut exprs, 0x72, "x = 1;", 2),
        Event::new(0x74, 1, EventKind::Else),
        nop_assign(&mut exprs, 0x76, "x = 2;", 2),
        Event::new(
            0x78,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(92),
            }),
        ),
        Event::new(0x7a, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x7c, "x = 4;", 1),
        Event::new(
            0x7e,
            1,
            EventKind::Statement(StatementKind::Label { block: 92 }),
        ),
        nop_assign(&mut exprs, 0x80, "x = 3;", 1),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_c3, &exprs));
    assert!(
        !ev_c3
            .iter()
            .any(|e| e.goto() == Some(92) || e.label() == Some(92))
    );
}

#[test]
fn wrap_forward_cleanup_do_while_zero_allows_minority_continue() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    }];
    let c_pred = make_cmp_pred(&mut exprs, "c", "!=", 0);
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(
            0x1c,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(
            0x20,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(
            0x24,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: c_pred,
                jump: Jump::Continue,
            }),
        ),
        nop_assign(&mut exprs, 0x28, "x = 1;", 2),
        Event::new(
            0x2c,
            2,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        nop_assign(&mut exprs, 0x30, "x = 2;", 2),
        Event::new(0x34, 1, EventKind::Close(None)),
    ];
    assert!(wrap_forward_cleanup_do_while_zero(&mut events, &mut exprs));
    assert!(!events.iter().any(|e| e.goto() == Some(50)));
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, EventKind::Open(Region::DoWhile)))
    );
}

#[test]
fn hoist_switch_no_default_with_breaks_and_fallthrough_joins() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Bits(32),
        kind: ExpressionKind::Variable {
            name: "sel".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 32,
        },
        format_override: None,
    }];
    let a_pred = make_cmp_pred(&mut exprs, "a", "!=", 0);
    let b_pred = make_cmp_pred(&mut exprs, "b", "!=", 0);

    // 1. z6_v9_hoist_switch_no_default_with_breaks: 2 break;s + 6 goto block_99 -> hoisted!
    let mut ev_sw = vec![Event::new(
        0x10,
        1,
        EventKind::Open(Region::Switch {
            selector: 0,
            bounds: crate::switches::Bounds {
                guard: 0x10,
                table: 0x200,
                entry_bytes: 4,
                first_case: 0,
                last_case: 7,
                index_bits: 32,
                out_of_range_target: 0x180,
            },
        }),
    )];
    for case_v in 0u64..8 {
        ev_sw.push(Event::new(
            0x20 + case_v * 4,
            2,
            EventKind::Open(Region::Case {
                values: vec![case_v as i64],
                target: 0x20 + case_v * 4,
                is_default: false,
            }),
        ));
        let jump = if case_v < 2 {
            Jump::Break
        } else {
            Jump::Block(99)
        };
        ev_sw.push(Event::new(
            0x22 + case_v * 4,
            3,
            EventKind::Statement(StatementKind::Jump { jump }),
        ));
        ev_sw.push(Event::new(0x23 + case_v * 4, 2, EventKind::Close(None)));
    }
    ev_sw.push(Event::new(0x180, 1, EventKind::Close(None)));
    ev_sw.push(nop_assign(&mut exprs, 0x184, "x = 1;", 1));
    ev_sw.push(Event::new(
        0x188,
        1,
        EventKind::Statement(StatementKind::Label { block: 99 }),
    ));
    ev_sw.push(nop_assign(&mut exprs, 0x18c, "x = 2;", 1));

    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw, &exprs, false));
    // Only 1 `goto block_99;` should remain after the switch, plus default case jumping to after_lbl.
    let gotos_99 = ev_sw.iter().filter(|e| e.goto() == Some(99)).count();
    assert_eq!(gotos_99, 1, "expected 1 hoisted goto block_99");
    assert!(ev_sw.iter().any(|e| matches!(
        e.kind,
        EventKind::Open(Region::Case {
            is_default: true,
            ..
        })
    )));

    // 2. duplicate_sibling_fallthrough_joins
    let mut ev_ft = vec![
        Event::new(
            0x300,
            1,
            EventKind::Open(Region::If {
                test: a_pred.clone(),
            }),
        ),
        Event::new(
            0x304,
            2,
            EventKind::Statement(StatementKind::Label { block: 41 }),
        ),
        nop_assign(&mut exprs, 0x308, "x = 1;", 2),
        Event::new(0x30c, 1, EventKind::Else),
        Event::new(
            0x310,
            2,
            EventKind::Open(Region::If {
                test: b_pred.clone(),
            }),
        ),
        nop_assign(&mut exprs, 0x314, "x = 2;", 3),
        Event::new(0x318, 2, EventKind::Else),
        Event::new(
            0x31c,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(41),
            }),
        ),
        Event::new(0x320, 2, EventKind::Close(None)),
        Event::new(0x324, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x328, "x = 3;", 1),
    ];
    assert!(duplicate_sibling_fallthrough_joins(&mut ev_ft));
    assert!(
        !ev_ft
            .iter()
            .any(|e| e.goto() == Some(41) || e.label() == Some(41))
    );

    // 3. inline_single_use_blocks with Else -> break; continuation
    let mut ev_else_brk = vec![
        Event::new(
            0x400,
            1,
            EventKind::Open(Region::While {
                test: a_pred.clone(),
            }),
        ),
        Event::new(0x404, 2, EventKind::Open(Region::If { test: b_pred })),
        Event::new(
            0x408,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x40c, 2, EventKind::Close(None)),
        Event::new(
            0x410,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x414, 2, EventKind::Open(Region::If { test: a_pred })),
        Event::new(
            0x416,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x418,
            3,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        nop_assign(&mut exprs, 0x41c, "x = 1;", 3),
        Event::new(0x420, 2, EventKind::Else),
        nop_assign(&mut exprs, 0x424, "x = 2;", 3),
        Event::new(0x428, 2, EventKind::Close(None)),
        Event::new(
            0x42c,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x430, 1, EventKind::Close(None)),
    ];
    assert!(inline_single_use_blocks(&mut ev_else_brk, &exprs));
    assert!(
        !ev_else_brk
            .iter()
            .any(|e| e.goto() == Some(50) || e.label() == Some(50))
    );
}

#[test]
fn if_else_absorb_and_single_site_dw0_wrap() {
    let mut exprs = Vec::new();
    let a_pred = make_cmp_pred(&mut exprs, "a", "!=", 0);
    let b_pred = make_cmp_pred(&mut exprs, "b", "!=", 0);
    let mut invert = |_: &mut Vec<HirExpression>, _: u64, p: Predicate| p;

    // 1. structure_if_else_absorb Form A:
    //    if (a) { if (b) { x = 1; goto L10; } else { break; } } x = 2; L10:
    let mut ev_form_a = vec![
        Event::new(
            0x100,
            1,
            EventKind::Open(Region::If {
                test: a_pred.clone(),
            }),
        ),
        Event::new(
            0x104,
            2,
            EventKind::Open(Region::If {
                test: b_pred.clone(),
            }),
        ),
        nop_assign(&mut exprs, 0x108, "x = 1;", 3),
        Event::new(
            0x10c,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(10),
            }),
        ),
        Event::new(0x110, 2, EventKind::Else),
        Event::new(
            0x114,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x116, 2, EventKind::Close(None)),
        Event::new(0x118, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x11c, "x = 2;", 1),
        Event::new(
            0x120,
            0,
            EventKind::Statement(StatementKind::Label { block: 10 }),
        ),
    ];
    assert!(structure_if_else_absorb(
        &mut ev_form_a,
        &mut exprs,
        &mut invert
    ));
    assert!(!ev_form_a.iter().any(|e| e.goto() == Some(10)));
    assert!(ev_form_a.iter().any(|e| matches!(e.kind, EventKind::Else)));

    // 2. structure_if_else_absorb Form B:
    //    if (a) { if (b) goto L11; goto L99; } goto L98; L11:
    let mut ev_form_b = vec![
        Event::new(
            0x200,
            1,
            EventKind::Open(Region::If {
                test: a_pred.clone(),
            }),
        ),
        Event::new(
            0x204,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: b_pred.clone(),
                jump: Jump::Block(11),
            }),
        ),
        Event::new(
            0x208,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ),
        Event::new(0x20c, 1, EventKind::Close(None)),
        Event::new(
            0x210,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(98),
            }),
        ),
        Event::new(
            0x214,
            0,
            EventKind::Statement(StatementKind::Label { block: 11 }),
        ),
    ];
    assert!(structure_if_else_absorb(
        &mut ev_form_b,
        &mut exprs,
        &mut invert
    ));
    assert!(!ev_form_b.iter().any(|e| e.goto() == Some(11)));
    assert!(ev_form_b.iter().any(|e| matches!(e.kind, EventKind::Else)));

    // 3. wrap_forward_cleanup_do_while_zero: 1 forward site + 1 later backward site (total refs == 2).
    let mut ev_dw = vec![
        Event::new(0x300, 1, EventKind::Open(Region::If { test: a_pred })),
        Event::new(
            0x304,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(30),
            }),
        ),
        Event::new(0x308, 1, EventKind::Close(None)),
        nop_assign(&mut exprs, 0x30c, "x = 1;", 1),
        Event::new(
            0x310,
            0,
            EventKind::Statement(StatementKind::Label { block: 30 }),
        ),
        nop_assign(&mut exprs, 0x314, "x = 2;", 1),
        Event::new(
            0x318,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: b_pred,
                jump: Jump::Block(30),
            }),
        ),
    ];
    assert!(wrap_forward_cleanup_do_while_zero(&mut ev_dw, &mut exprs));
    assert!(matches!(ev_dw[0].kind, EventKind::Open(Region::DoWhile)));
    assert_eq!(ev_dw.iter().filter(|e| e.goto() == Some(30)).count(), 1);
}

#[test]
fn hoist_switch_step_continue() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(32),
            kind: ExpressionKind::Variable {
                name: "sel".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "v".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 24 },
            format_override: None,
        },
    ];
    let one_pred = make_cmp_pred(&mut exprs, "cond", "!=", 0);
    let step_ev = Event::new(
        0x200,
        2,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Add,
                note: None,
                result: Some(1),
                operands: vec![1, 2],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );

    let mut ev = vec![Event::new(
        0x08,
        1,
        EventKind::Open(Region::While { test: one_pred }),
    )];
    ev.push(Event::new(
        0x10,
        2,
        EventKind::Open(Region::Switch {
            selector: 0,
            bounds: crate::switches::Bounds {
                guard: 0x10,
                table: 0x200,
                entry_bytes: 4,
                first_case: 0,
                last_case: 5,
                index_bits: 32,
                out_of_range_target: 0x180,
            },
        }),
    ));
    for case_v in 0u64..6 {
        ev.push(Event::new(
            0x20 + case_v * 4,
            3,
            EventKind::Open(Region::Case {
                values: vec![case_v as i64],
                target: 0x20 + case_v * 4,
                is_default: false,
            }),
        ));
        let jump = if case_v == 0 {
            Jump::Break
        } else {
            Jump::Block(99)
        };
        ev.push(Event::new(
            0x22 + case_v * 4,
            4,
            EventKind::Statement(StatementKind::Jump { jump }),
        ));
        ev.push(Event::new(0x23 + case_v * 4, 3, EventKind::Close(None)));
    }
    ev.push(Event::new(
        0x170,
        3,
        EventKind::Open(Region::Case {
            values: Vec::new(),
            target: 0x180,
            is_default: true,
        }),
    ));
    ev.push(Event::new(
        0x174,
        4,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Block(88),
        }),
    ));
    ev.push(Event::new(0x178, 3, EventKind::Close(None)));
    ev.push(Event::new(0x180, 2, EventKind::Close(None)));
    ev.push(step_ev);
    ev.push(Event::new(
        0x204,
        2,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Continue,
        }),
    ));
    ev.push(Event::new(0x210, 1, EventKind::Close(None)));

    assert!(hoist_switch_dominant_exit_goto(&mut ev, &exprs, true));
    let gotos_99 = ev.iter().filter(|e| e.goto() == Some(99)).count();
    assert_eq!(gotos_99, 1, "expected 5 goto block_99 hoisted to 1");
    assert!(
        ev.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue
            })
        )),
        "existing break must become step + continue"
    );
}

#[test]
fn fold_consecutive_gotos_and_fallthrough_inline() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Variable {
                name: "a".into(),
                space: Space::Temp,
                offset: 1,
                version: 1,
                bits: 8,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x14,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Variable {
                name: "b".into(),
                space: Space::Temp,
                offset: 2,
                version: 1,
                bits: 8,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x18,
            ty: TypeFact::Bits(32),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
    ];
    let pred_a = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let pred_b = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    // Consecutive same-target same-indent conditional jumps fold into `Or`,
    // while differing targets stay separate.
    let mut ev_or = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(10),
            }),
        ),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_b.clone(),
                jump: Jump::Block(10),
            }),
        ),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_b,
                jump: Jump::Block(20),
            }),
        ),
    ];
    assert!(fold_consecutive_same_target_gotos(&mut ev_or, &mut exprs));
    assert_eq!(ev_or.len(), 2);
    match &ev_or[0].kind {
        EventKind::Statement(StatementKind::ConditionalJump { test, jump }) => {
            assert_eq!(*jump, Jump::Block(10));
            assert!(matches!(test.tree, Some(PredicateTree::Or(ref items)) if items.len() == 2));
        }
        _ => panic!("expected combined Or jump"),
    }

    // Single-use block falling through to `Label(20)` inlines when caller falls through to `Label(20)`.
    let stmt_assign = Event::new(
        0x24,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Copy,
                note: None,
                result: Some(0),
                operands: vec![2],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    let ret_0 = Event::new(
        0x30,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Return,
                note: None,
                result: None,
                operands: vec![2],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    let mut ev_ft = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: pred_a.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(10),
            }),
        ),
        Event::new(0x14, 1, EventKind::Else),
        ret_0.clone(),
        Event::new(
            0x20,
            2,
            EventKind::Statement(StatementKind::Label { block: 10 }),
        ),
        stmt_assign.clone(),
        Event::new(0x26, 1, EventKind::Close(None)),
        Event::new(
            0x28,
            1,
            EventKind::Statement(StatementKind::Label { block: 20 }),
        ),
        ret_0.clone(),
    ];
    assert!(inline_single_use_blocks(&mut ev_ft, &exprs));
    assert!(
        ev_ft
            .iter()
            .all(|e| e.goto().is_none() && e.label() != Some(10))
    );
    assert!(ev_ft.iter().any(|e| e.label() == Some(20)));

    // WS4-B: hoist dominant external exit gotos out of `do { ... } while (0);`
    // both when body terminates (`extra_exits == 0`) and when body falls through (`extra_exits == 1`),
    // while never touching a real `do { ... } while (cond);` loop.
    let pred_zero = Predicate {
        expression: 2,
        comparison: None,
        tree: None,
    };
    let mut ev_dw_term = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        ret_0.clone(),
        Event::new(0x18, 1, EventKind::Close(Some(pred_zero.clone()))),
        ret_0.clone(),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0.clone(),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut ev_dw_term, &exprs));
    assert_eq!(
        ev_dw_term.iter().filter(|e| e.goto() == Some(99)).count(),
        1
    );

    let mut ev_dw_fall = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        stmt_assign,
        Event::new(0x18, 1, EventKind::Close(Some(pred_zero))),
        ret_0.clone(),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0.clone(),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut ev_dw_fall, &exprs));
    assert_eq!(
        ev_dw_fall.iter().filter(|e| e.goto() == Some(99)).count(),
        1
    );
    assert_eq!(ev_dw_fall.iter().filter(|e| e.goto().is_some()).count(), 2);

    let mut ev_dw_real = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        ret_0.clone(),
        Event::new(0x18, 1, EventKind::Close(Some(pred_a.clone()))),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0.clone(),
    ];
    assert!(!hoist_while_one_dominant_exit_goto(&mut ev_dw_real, &exprs));

    // WS4-C: wrap a terminating sub-range right before `Label(99)` into `do { ... } while (0);` (2 -> 0 gotos),
    // and when separated from `Label(99)` by another label, wraps the `if` branch (2 -> 1 gotos).
    let mut ev_sub_dw = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: pred_a.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        ret_0.clone(),
        Event::new(0x18, 1, EventKind::Close(None)),
        ret_0.clone(),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0.clone(),
    ];
    assert!(wrap_same_target_subrange_do_while_zero(
        &mut ev_sub_dw,
        &mut exprs
    ));
    assert_eq!(ev_sub_dw.iter().filter(|e| e.goto().is_some()).count(), 0);

    let mut ev_sub_dw_if = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: pred_a.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        ret_0.clone(),
        Event::new(0x18, 1, EventKind::Close(None)),
        Event::new(
            0x1a,
            1,
            EventKind::Statement(StatementKind::Label { block: 88 }),
        ),
        ret_0.clone(),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0.clone(),
    ];
    assert!(wrap_same_target_subrange_do_while_zero(
        &mut ev_sub_dw_if,
        &mut exprs
    ));
    assert_eq!(
        ev_sub_dw_if.iter().filter(|e| e.goto() == Some(99)).count(),
        0
    );
    assert_eq!(
        ev_sub_dw_if.iter().filter(|e| e.goto().is_some()).count(),
        0
    );

    // WS4-D: wrap a sub-range inside a `while` loop containing 3 `goto L_99;` and 1 outer `break;`
    // (forwards the 1 `break` to an after-loop label, reducing 3 -> 2 total gotos).
    let pred_one = Predicate {
        expression: exprs.len(),
        comparison: None,
        tree: None,
    };
    exprs.push(HirExpression {
        address: 0x30,
        ty: TypeFact::Bits(1),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    });
    let mut ev_sub_fwd_brk = vec![
        Event::new(0x30, 1, EventKind::Open(Region::While { test: pred_one })),
        Event::new(
            0x32,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x34,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Break,
            }),
        ),
        Event::new(
            0x36,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x38,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred_a,
                jump: Jump::Block(99),
            }),
        ),
        ret_0.clone(),
        Event::new(0x3a, 1, EventKind::Close(None)),
        ret_0.clone(),
        Event::new(
            0x40,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        ret_0,
    ];
    assert!(wrap_same_target_subrange_do_while_zero(
        &mut ev_sub_fwd_brk,
        &mut exprs
    ));
    assert_eq!(
        ev_sub_fwd_brk
            .iter()
            .filter(|e| e.goto() == Some(99))
            .count(),
        1
    );
    assert_eq!(
        ev_sub_fwd_brk.iter().filter(|e| e.goto().is_some()).count(),
        2
    );
}

#[test]
fn simplify_redundant_casts_preserves_semantics() {
    let mut vars = BTreeMap::new();
    vars.insert("u32".into(), "uint32_t".into());
    vars.insert("u64".into(), "uint64_t".into());
    vars.insert("i32".into(), "int32_t".into());
    vars.insert("p".into(), "uint8_t *".into());
    vars.insert("s".into(), "struct Foo *".into());
    let mut fields = BTreeMap::new();
    fields.insert(("struct Foo".into(), "field_0".into()), "uint8_t *".into());

    let empty_ext = BTreeSet::new();
    let empty_int_ext = BTreeSet::new();
    let empty_unp = BTreeSet::new();
    let mut custom_ext = BTreeSet::new();
    custom_ext.insert("custom_alloc".to_owned());

    // Nested sign-flip & same-type identity casts collapse cleanly.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint64_t)((int32_t)((uint32_t)u64)) << 5",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(uint64_t)((int32_t)u64) << 5"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint8_t *)(s->field_0)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "s->field_0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)(u32) + (uint32_t)0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 + 0"
    );
    // Null pointer check unwraps (uintptr_t).
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)(p) != 0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "p != 0"
    );
    // Hard invariants: preserve narrowing truncation and signed comparison casts.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)u64",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(uint32_t)u64"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "i32 <= (uint32_t)0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "i32 <= (uint32_t)0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)((uint8_t *)s + 8)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint32_t *)((uint8_t *)s + 8)"
    );
    // Single-identifier parens collapse cleanly without touching calls.
    assert_eq!(
        simplify_casts_in_c_text(
            "((p) + 0x10)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(p + 0x10)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "foo(p)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "foo(p)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "((void (*)())(ptr[0]))(p)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "((void (*)())(ptr[0]))(p)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint8_t *)p",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*p"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u32 = (uint32_t)u64;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 = u64;"
    );
    // Rule E & Rule F + binary int propagation.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)(*(uint64_t *)p)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint32_t *)p"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "s = (struct Foo *)malloc(0x20);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "s = malloc(0x20);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "s = (struct Foo *)custom_alloc(8);",
            &vars,
            &fields,
            None,
            &custom_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "s = custom_alloc(8);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "return (struct Foo *)custom_alloc(8);",
            &vars,
            &fields,
            Some("struct Foo *"),
            &custom_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "return custom_alloc(8);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)(((uint32_t)u32 >> 2) & 1)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(u32 >> 2) & 1"
    );
    // Rule H & Rule I (64-bit zext of u32 & implicit void* stdlib call args).
    assert_eq!(
        simplify_casts_in_c_text(
            "((uint64_t)(*(uint32_t *)p) >> 3) & 1",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "((*(uint32_t *)p) >> 3) & 1"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "memset((uint8_t *)s, 0, 0x10);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "memset(s, 0, 0x10);"
    );
    // Rules J, K, L: same-width eq sign cast, 64-bit partner widening, return cast.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)i32 == 0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "i32 == 0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u64 + (uint64_t)u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "u64 + u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u64 + (uint64_t)u32 * 8",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "u64 + u32 * 8ULL"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "return (uint32_t)u64;",
            &vars,
            &fields,
            Some("uint32_t"),
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "return u64;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "return (uint32_t)u64;",
            &vars,
            &fields,
            Some("uint64_t"),
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "return (uint32_t)u64;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "return (uint8_t *)s;",
            &vars,
            &fields,
            Some("void *"),
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "return s;"
    );
    // Rule J/K edge case: empty `before` before `<` / `>` must not panic, and Rule N collapses double-cast ptr arith.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint64_t)u32 + u64",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "u32 + u64"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint8_t *)(((u64 * 0x60) + (uintptr_t)(s)) + 0x68)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true,
        ),
        "(uint8_t *)s + (u64 * 0x60) + 0x68"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint8_t *)((u64 + (uintptr_t)(p)) + 0x10)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true,
        ),
        "p + u64 + 0x10"
    );
    // Rule P: pointer-vs-pointer comparisons drop symmetric (uintptr_t) casts safely.
    vars.insert("q".into(), "uint8_t *".into());
    vars.insert("vptr".into(), "void *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)p == (uintptr_t)q",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "p == q"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)s == (uintptr_t)vptr",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "s == vptr"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)p < (uintptr_t)q",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "p < q"
    );
    // Mismatched non-void pointer types and chained comparisons stay preserved.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)s == (uintptr_t)p",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "(uintptr_t)s == (uintptr_t)p"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u64 == (uintptr_t)p == (uintptr_t)q",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "u64 == (uintptr_t)p == (uintptr_t)q"
    );
    // WS3-B rules: Rule Q, Rule G2, Rule A2, Rule B2, Rule M, Rule R, Rule F (uintptr_t).
    let unp_ext = BTreeSet::from(["sub_1000".to_owned()]);
    let int_ext = BTreeSet::from(["sub_int".to_owned()]);
    vars.insert("chp".into(), "char *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "sub_1000((uint32_t)i32, (uint8_t *)s, (uint32_t)u64);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &unp_ext,
            8,
            true,
            true
        ),
        "sub_1000(i32, s, (uint32_t)u64);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u32 = (uint32_t)sub_int(p);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 = sub_int(p);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "vptr = (uintptr_t)s;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "vptr = s;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint8_t *)(uintptr_t)u64",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(uint8_t *)u64"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint64_t *)&u64 = 1;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u64 = 1;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(const char *)chp",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "chp"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "((uint32_t)u64 & 0xFF) == 0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(u64 & 0xFF) == 0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "memchr(p, 0x2F, (uintptr_t)q - (uintptr_t)p)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "memchr(p, 0x2F, q - p)"
    );
    // WS3-D rules: B2-ext (1D array idx 0 & LHS punned store), F0 null pointer, F-ext void*, Rule U bool-cmp/logic.
    vars.insert("arr8".into(), "uint8_t[64]".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint8_t *)&arr8",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "arr8[0]"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)&i32 = 7;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "i32 = 7;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "s = (struct Foo *)0;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "s = 0;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "s == (struct Foo *)0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "s == 0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "return (struct Foo *)0;",
            &vars,
            &fields,
            Some("struct Foo *"),
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "return 0;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u32 = (uint8_t)(u32 == 0);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 = u32 == 0;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u32 = (uint32_t)(!(u64));",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 = !u64;"
    );
    // WS3-E: Rule V (usual arithmetic conversions) + inline if/else assign cleanup.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint32_t)i32 > u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "i32 > u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if (u32 == 0) u32 = (uint32_t)sub_int(p); else s = (struct Foo *)0;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "if (u32 == 0) u32 = sub_int(p); else s = 0;"
    );
    // WS3-F: paren-wrapped cast unwrap, if..else {, small-int ternary, Rule M shift-mask.
    assert_eq!(
        simplify_casts_in_c_text(
            "if (((uint32_t)i32) > u32)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "if (i32 > u32)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if (u32 == 0) u32 = (uint32_t)sub_int(p); else {",
            &vars,
            &fields,
            None,
            &empty_ext,
            &int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "if (u32 == 0) u32 = sub_int(p); else {"
    );
    vars.insert("i64".into(), "int64_t".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "i64 = (uint32_t)((u32 <= 0x41) ? 0 : 1);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "i64 = (u32 <= 0x41) ? 0 : 1;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(((uint32_t)u64 >> 4) & 0xF) <= 1",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "((u64 >> 4) & 0xF) <= 1"
    );
    // WS3-G: Rule B2-ext3 (`*(T *)(&g_HEX) -> g_HEX[0]`), Rule B2-ext2 (RHS same-width punning).
    vars.insert("g_121FF0".into(), "uint32_t *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)(&g_121FF0) == 0",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "g_121FF0[0] == 0"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u64 = *(uint64_t *)&i64;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u64 = i64;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)&i32 |= 1;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint32_t *)&i32 |= 1;"
    );

    // WS3-H.3: string-literal cast operands.
    vars.insert("vptr".into(), "void *".into());
    vars.insert("cptr".into(), "const char *".into());
    vars.insert("u8ptr".into(), "uint8_t *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "(const char *)\"abc\"",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "\"abc\""
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "vptr = (uint8_t *)\"abc\";",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "vptr = \"abc\";"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "memcpy(vptr, (uint8_t *)\"a\\\"b\\\\c\", 5);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "memcpy(vptr, \"a\\\"b\\\\c\", 5);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "sub_1000((uint8_t *)\"abc\");",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &unp_ext,
            8,
            true,
            true
        ),
        "sub_1000(\"abc\");"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u8ptr = (uint8_t *)\"abc\";",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u8ptr = (uint8_t *)\"abc\";"
    );

    // WS3-I: Preserve non-comparison string casts on integer targets; strip binop/strlen/const-ptr-diff casts.
    assert_eq!(
        simplify_casts_in_c_text(
            "u64 = (uintptr_t)\"<stdin>\";",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u64 = (uintptr_t)\"<stdin>\";"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if (i64 == 0) i64 = (int64_t)\"<unknown OID>\";",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "if (i64 == 0) i64 = (int64_t)\"<unknown OID>\";"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u32 = (uint32_t)(u32 - 1);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 = u32 - 1;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "strlen((const char *)vptr);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "strlen(vptr);"
    );
    vars.insert("cchp".into(), "const char *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)chp - (uintptr_t)cchp",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "chp - cchp"
    );

    // WS4-H: Rule P-double, Rule H-32, Rule K +=/%/, and deref LHS scalar assign elision.
    vars.insert("u8v".into(), "uint8_t".into());
    vars.insert("i8v".into(), "int8_t".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "u8ptr = (uint8_t *)(uintptr_t)u8ptr;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u8ptr = u8ptr;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if ((uint32_t)u8v == 7 && sub_x((int32_t)i8v) > 0)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "if (u8v == 7 && sub_x(i8v) > 0)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if ((uint32_t)u8v - 0x30 <= 7)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true
        ),
        "if ((uint32_t)u8v - 0x30 <= 7)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "u8ptr += (uint64_t)u32; j = u64 % (uint64_t)u32;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u8ptr += u32; j = u64 % u32;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)u8ptr = (uint32_t)u64;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint32_t *)u8ptr = u64;"
    );

    // WS4-I Step 1: Rule K object pointers + balanced/deref/cast LHS + safe (void *)/(const char *) stripping.
    vars.insert("objp".into(), "uint64_t *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "objp + (uint64_t)u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "objp + u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uintptr_t)((&u8v)) + (uint64_t)u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(uintptr_t)(&u8v) + u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint64_t *)(u8ptr + 8) + (uint64_t)u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint64_t *)(u8ptr + 8) + u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "**(uint64_t **)(u8ptr + 8) + (uint64_t)u32",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "**(uint64_t **)(u8ptr + 8) + u32"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if ((void *)objp == 0 || (const char *)vptr == \"ok\") return (void *)objp;",
            &vars,
            &fields,
            Some("void *"),
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            false,
            true,
        ),
        "if (objp == 0 || vptr == \"ok\") return objp;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "snprintf(chp, 16, (const char *)vptr, 1); memcpy((void *)malloc(8), (void *)objp, 8);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true,
        ),
        "snprintf(chp, 16, vptr, 1); memcpy(malloc(8), objp, 8);"
    );

    // WS3-I.2: Comparison `left_unsigned`/`right_unsigned` sync elides print-time `(uint64_t)(...)` & preserves truncation.
    let cmp_exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "u64".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "i64".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(32),
            kind: ExpressionKind::Variable {
                name: "u32".into(),
                space: Space::Register,
                offset: 16,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(32),
            kind: ExpressionKind::Variable {
                name: "i32".into(),
                space: Space::Register,
                offset: 20,
                version: 1,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let pred64 = Predicate {
        expression: 0,
        comparison: Some(Comparison {
            left: 0,
            right: 1,
            symbol: "<",
            signed: false,
            width: 8,
            left_unsigned: false,
            right_unsigned: false,
        }),
        tree: None,
    };
    let pred32_u64 = Predicate {
        expression: 0,
        comparison: Some(Comparison {
            left: 0,
            right: 2,
            symbol: "<",
            signed: false,
            width: 4,
            left_unsigned: false,
            right_unsigned: false,
        }),
        tree: None,
    };
    let pred32_mixed = Predicate {
        expression: 2,
        comparison: Some(Comparison {
            left: 2,
            right: 3,
            symbol: "<",
            signed: false,
            width: 4,
            left_unsigned: false,
            right_unsigned: false,
        }),
        tree: None,
    };
    let mut cmp_hir = HirFunction {
        name: "test".into(),
        address: 0x10,
        parameters: vec![],
        return_type: TypeFact::Unknown,
        declared_signature: false,
        parameter_order: crate::hir::ParameterOrder::Declared,
        return_evidence: crate::hir::ReturnEvidence::Declared,
        aggregate_layouts: vec![],
        stack_var_offsets: BTreeMap::new(),
        body: vec![0, 1, 2],
        statements: vec![
            crate::hir::HirStatement {
                address: 0x10,
                indent: 0,
                kind: StatementKind::ConditionalJump {
                    test: pred64,
                    jump: Jump::Block(1),
                },
            },
            crate::hir::HirStatement {
                address: 0x14,
                indent: 0,
                kind: StatementKind::ConditionalJump {
                    test: pred32_u64,
                    jump: Jump::Block(2),
                },
            },
            crate::hir::HirStatement {
                address: 0x18,
                indent: 0,
                kind: StatementKind::ConditionalJump {
                    test: pred32_mixed,
                    jump: Jump::Block(3),
                },
            },
        ],
        expressions: cmp_exprs,
    };
    simplify_redundant_casts(
        &mut cmp_hir,
        &vars,
        &fields,
        "void",
        &empty_ext,
        &empty_int_ext,
        &empty_unp,
        8,
        true,
    );
    if let StatementKind::ConditionalJump { test, .. } = &cmp_hir.statements[0].kind {
        assert_eq!(render_predicate(&cmp_hir.expressions, test), "u64 < i64");
    } else {
        panic!("expected conditional jump");
    }
    if let StatementKind::ConditionalJump { test, .. } = &cmp_hir.statements[1].kind {
        assert_eq!(
            render_predicate(&cmp_hir.expressions, test),
            "(uint32_t)(u64) < u32"
        );
    } else {
        panic!("expected conditional jump");
    }
    if let StatementKind::ConditionalJump { test, .. } = &cmp_hir.statements[2].kind {
        assert_eq!(render_predicate(&cmp_hir.expressions, test), "u32 < i32");
    } else {
        panic!("expected conditional jump");
    }

    // WS3-J unit tests: ULL masks, (unsigned __int128)(uint64_t), Rule Q, CHAR_SPECS, Rule N, Rule H subscript, Rule D narrow cmp.
    assert_eq!(
        simplify_casts_in_c_text(
            "((uint64_t)u32 & ~0xFFULL)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(u32 & ~0xFFULL)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "((uint64_t)i32 & 0xFFFFFFFF00ULL)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(i32 & 0xFFFFFFFF00ULL)"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(unsigned __int128)(uint64_t)u64",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(unsigned __int128)u64"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "sub_1000((uint8_t *)u64, (uintptr_t)u8ptr + 3);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &unp_ext,
            8,
            true,
            true
        ),
        "sub_1000(u64, u8ptr + 3);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "((int64_t (*)())(fn))((uint8_t *)u64);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "((int64_t (*)())(fn))(u64);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "strncmp(chp, (int8_t *)\"TZ=\", 3);",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "strncmp(chp, \"TZ=\", 3);"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint32_t *)((uintptr_t)u8ptr + 4) = 1;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(uint32_t *)(u8ptr + 4) = 1;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "*(uint8_t *)(((uintptr_t)u8ptr + 4) - 1) = 1;",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "*(u8ptr + 4 - 1) = 1;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "arr8[(uint64_t)u32]",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "arr8[u32]"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint8_t)(u32 > 0)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "u32 > 0"
    );

    // WS3-L unit tests: Rule U1 AST comparison & byte-ptr sub (+ negative uint32_t * sub), Rule U2, Rule U3.
    assert_eq!(
        simplify_casts_in_c_text(
            "(uint64_t)(i32 & 0xFFFFFFFF) << 5",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(i32 & 0xFFFFFFFFULL) << 5"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "((uint64_t)((uint8_t)u64 >> 5) * 4)",
            &vars,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true
        ),
        "(((uint8_t)u64 >> 5) * 4)"
    );
    use crate::hir::{HirStatement, Instruction};
    let mut vars_u1 = vars.clone();
    vars_u1.insert("p1".into(), "uint8_t *".into());
    vars_u1.insert("p2".into(), "const uint8_t *".into());
    vars_u1.insert("ip1".into(), "uint32_t *".into());
    vars_u1.insert("ip2".into(), "uint32_t *".into());
    let mk_var = |name: &str| HirExpression {
        address: 0x10,
        ty: TypeFact::Bits(64),
        kind: ExpressionKind::Variable {
            name: name.into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 64,
        },
        format_override: None,
    };
    let exprs_u1 = vec![
        mk_var("p1"),
        mk_var("p2"),
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Cast {
                target_type: "uintptr_t".into(),
                operand: 0,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Cast {
                target_type: "uintptr_t".into(),
                operand: 1,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Operation {
                op: Op::Sub,
                note: None,
                operands: vec![2, 3],
            },
            format_override: None,
        },
        mk_var("ip1"),
        mk_var("ip2"),
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Cast {
                target_type: "uintptr_t".into(),
                operand: 5,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Cast {
                target_type: "uintptr_t".into(),
                operand: 6,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Operation {
                op: Op::Sub,
                note: None,
                operands: vec![7, 8],
            },
            format_override: None,
        },
    ];
    let u1_cmp = Predicate {
        expression: 2,
        comparison: Some(Comparison {
            left: 2,
            right: 3,
            symbol: "<",
            signed: false,
            width: 8,
            left_unsigned: false,
            right_unsigned: false,
        }),
        tree: None,
    };
    let mut u1_hir = HirFunction {
        name: "u1_test".into(),
        address: 0x8000,
        parameters: vec![],
        return_type: TypeFact::Unknown,
        declared_signature: false,
        parameter_order: crate::hir::ParameterOrder::Declared,
        return_evidence: crate::hir::ReturnEvidence::Declared,
        aggregate_layouts: vec![],
        stack_var_offsets: BTreeMap::new(),
        body: vec![0, 1, 2],
        expressions: exprs_u1,
        statements: vec![
            HirStatement {
                address: 0x10,
                indent: 1,
                kind: StatementKind::ConditionalJump {
                    test: u1_cmp,
                    jump: Jump::Block(1),
                },
            },
            HirStatement {
                address: 0x14,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![4],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                },
            },
            HirStatement {
                address: 0x18,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![9],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                },
            },
        ],
    };
    simplify_redundant_casts(
        &mut u1_hir,
        &vars_u1,
        &fields,
        "int64_t",
        &empty_ext,
        &empty_int_ext,
        &empty_unp,
        8,
        true,
    );
    if let StatementKind::ConditionalJump { test, .. } = &u1_hir.statements[0].kind {
        assert_eq!(render_predicate(&u1_hir.expressions, test), "p1 < p2");
    } else {
        panic!("expected conditional jump");
    }
    assert_eq!(
        crate::hir::printer::render_expr(&u1_hir.expressions, 4),
        "p1 - p2"
    );
    assert!(
        crate::hir::printer::render_expr(&u1_hir.expressions, 9).contains("(uintptr_t)"),
        "multi-byte uint32_t * subtraction must keep uintptr_t casts"
    );

    // WS3-M: rodata `&g_1FE197` decays to `g_1FE197` when typed `"const uint8_t *"`,
    // while writable `&g_200000` (`"uint8_t *"`) keeps `&`.
    let mut vars_ro = vars_u1.clone();
    vars_ro.insert("g_1FE197".into(), "const uint8_t *".into());
    vars_ro.insert("g_200000".into(), "uint8_t *".into());
    assert_eq!(
        simplify_casts_in_c_text(
            "if ((uintptr_t)(&g_1FE197) == (uintptr_t)p1) break;",
            &vars_ro,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true,
        ),
        "if (g_1FE197 == p1) break;"
    );
    assert_eq!(
        simplify_casts_in_c_text(
            "if ((uintptr_t)(&g_200000) == (uintptr_t)p1) break;",
            &vars_ro,
            &fields,
            None,
            &empty_ext,
            &empty_int_ext,
            &empty_unp,
            8,
            true,
            true,
        ),
        "if ((uintptr_t)(&g_200000) == (uintptr_t)p1) break;"
    );
}

#[test]
fn switch_hoist_loop_close_and_cast_free_return_and_subrange_cluster() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "v0".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 1,
            },
            format_override: None,
        },
    ];
    let while_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: 3,
        comparison: None,
        tree: None,
    };
    let dummy_bounds = crate::switches::Bounds {
        guard: 0x10,
        table: 0x100,
        entry_bytes: 4,
        first_case: 0,
        last_case: 1,
        index_bits: 32,
        out_of_range_target: 0x90,
    };
    let assign_stmt = |indent| {
        Event::new(
            0x20,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: Some(1),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let ret_stmt = |indent| {
        Event::new(
            0x30,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };

    // 1) Switch right before `while (1)` close (`}`) hoists 2x `goto block_50` to `break;`.
    let mut ev_loop_close = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: while_pred })),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x18, 3, EventKind::Close(None)),
        Event::new(
            0x1a,
            3,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x1a,
                is_default: false,
            }),
        ),
        Event::new(
            0x1c,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x1e, 3, EventKind::Close(None)),
        Event::new(
            0x20,
            3,
            EventKind::Open(Region::Case {
                values: vec![],
                target: 0x20,
                is_default: true,
            }),
        ),
        Event::new(
            0x22,
            4,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x24, 3, EventKind::Close(None)),
        Event::new(0x26, 2, EventKind::Close(None)),
        Event::new(0x28, 1, EventKind::Close(None)),
        Event::new(
            0x2a,
            0,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        ret_stmt(1),
    ];
    assert!(hoist_switch_dominant_exit_goto(
        &mut ev_loop_close,
        &exprs,
        true
    ));
    assert_eq!(
        ev_loop_close
            .iter()
            .filter(|e| matches!(e.goto(), Some(50)))
            .count(),
        1
    );

    // 2) Switch followed by cast-free `return v0;` hoists `goto block_60` -> `break;`.
    let mut ev_sw_ret = vec![
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(60),
            }),
        ),
        Event::new(0x18, 2, EventKind::Close(None)),
        Event::new(
            0x1a,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x1a,
                is_default: false,
            }),
        ),
        Event::new(
            0x1c,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(60),
            }),
        ),
        Event::new(0x1e, 2, EventKind::Close(None)),
        Event::new(0x20, 1, EventKind::Close(None)),
        ret_stmt(1),
        Event::new(
            0x40,
            0,
            EventKind::Statement(StatementKind::Label { block: 60 }),
        ),
        ret_stmt(1),
    ];
    assert!(hoist_switch_dominant_exit_goto(
        &mut ev_sw_ret,
        &exprs,
        true
    ));
    assert_eq!(
        ev_sw_ret
            .iter()
            .filter(|e| matches!(e.goto(), Some(60)))
            .count(),
        1
    );
    assert!(ev_sw_ret.iter().any(|e| matches!(
        e.kind,
        EventKind::Open(Region::Case {
            is_default: true,
            ..
        })
    )));

    // 3) Sub-slice clustering wraps first two `goto block_70` past external-entry `block_99`.
    let mut ev_sub = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(70),
            }),
        ),
        Event::new(0x14, 1, EventKind::Close(None)),
        assign_stmt(1),
        Event::new(
            0x16,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(70),
            }),
        ),
        Event::new(0x1a, 1, EventKind::Close(None)),
        ret_stmt(1),
        // External entry barrier before third goto block_70
        Event::new(
            0x1c,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x1e,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ),
        Event::new(0x20, 1, EventKind::Close(None)),
        Event::new(
            0x22,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        Event::new(0x24, 1, EventKind::Open(Region::If { test: cond_pred })),
        Event::new(
            0x26,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(70),
            }),
        ),
        Event::new(0x28, 1, EventKind::Close(None)),
        ret_stmt(1),
        Event::new(
            0x30,
            0,
            EventKind::Statement(StatementKind::Label { block: 70 }),
        ),
        ret_stmt(1),
    ];
    assert!(wrap_same_target_subrange_do_while_zero(
        &mut ev_sub,
        &mut exprs
    ));
    assert!(
        ev_sub
            .iter()
            .any(|e| matches!(e.kind, EventKind::Open(Region::DoWhile)))
    );
}

#[test]
fn break_scopes_equiv_switch_inside_while_and_ft_one_use_inline() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "v0".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 1,
            },
            format_override: None,
        },
    ];
    let cond_pred = Predicate {
        expression: 3,
        comparison: None,
        tree: None,
    };
    let dummy_bounds = crate::switches::Bounds {
        guard: 0x10,
        table: 0x100,
        entry_bytes: 4,
        first_case: 0,
        last_case: 1,
        index_bits: 32,
        out_of_range_target: 0x90,
    };
    let assign_stmt = |addr: u64, indent: usize| {
        Event::new(
            addr,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: Some(1),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let ret_stmt = |addr: u64, indent: usize| {
        Event::new(
            addr,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };

    // 1) Inside `while`, a `switch` whose close immediately leads to `break;` (breaking `while`)
    //    is break-equivalent to `while` itself, enabling single-use inlining of a `break;` tail.
    let mut ev_sw = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            3,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x18,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x1a, 3, EventKind::Close(None)),
        Event::new(
            0x1c,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x1e, 2, EventKind::Close(None)),
        Event::new(0x20, 2, EventKind::Close(None)),
        Event::new(
            0x22,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x24,
            2,
            EventKind::Statement(StatementKind::Label { block: 88 }),
        ),
        assign_stmt(0x26, 2),
        Event::new(
            0x28,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x2a, 1, EventKind::Close(None)),
    ];
    assert!(inline_single_use_blocks(&mut ev_sw, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw), 0);

    // 2) Fallthrough-entered (`!is_noft`) 1-use clean tail is cloned cleanly at caller and its
    //    label is removed while preserving fallthrough execution in place.
    let mut ev_ft = vec![
        Event::new(0x30, 1, EventKind::Open(Region::If { test: cond_pred })),
        assign_stmt(0x32, 2),
        Event::new(
            0x34,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(89),
            }),
        ),
        Event::new(0x36, 1, EventKind::Close(None)),
        assign_stmt(0x38, 1),
        Event::new(
            0x3a,
            1,
            EventKind::Statement(StatementKind::Label { block: 89 }),
        ),
        assign_stmt(0x3c, 1),
        ret_stmt(0x3e, 1),
    ];
    assert!(inline_single_use_blocks(&mut ev_ft, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_ft), 0);
    assert!(ev_ft.iter().all(|e| e.label().is_none()));
    assert_eq!(
        ev_ft
            .iter()
            .filter(|e| matches!(
                e.kind,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction { op: Op::Return, .. }
                })
            ))
            .count(),
        2
    );
}

#[test]
fn ws4h_uninvert_backward_if_cont_equiv_and_switch_two_stmt_step() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Variable {
                name: "v0".into(),
                space: Space::Register,
                offset: 0,
                version: 1,
                bits: 64,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(64),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: Space::Register,
                offset: 8,
                version: 1,
                bits: 1,
            },
            format_override: None,
        },
    ];
    let while_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: 3,
        comparison: None,
        tree: None,
    };
    let zero_pred = Predicate {
        expression: 2,
        comparison: None,
        tree: None,
    };
    let dummy_bounds = crate::switches::Bounds {
        guard: 0x10,
        table: 0x100,
        entry_bytes: 4,
        first_case: 0,
        last_case: 1,
        index_bits: 32,
        out_of_range_target: 0x90,
    };
    let assign_stmt = |addr: u64, indent: usize| {
        Event::new(
            addr,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: Some(1),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let ret_stmt = |addr: u64, indent: usize| {
        Event::new(
            addr,
            indent,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let mut invert = |_e: &mut Vec<HirExpression>, _a: u64, p: Predicate| p;

    // 1) `uninvert_backward_if_label` Case 1 (direct `goto lbl;`) & Case 2 (conditional backward `goto lbl;` + return).
    let mut ev_c1 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            0,
            EventKind::Statement(StatementKind::Label { block: 40 }),
        ),
        ret_stmt(0x14, 2),
        Event::new(0x16, 1, EventKind::Close(None)),
        assign_stmt(0x18, 1),
        Event::new(
            0x1a,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(40),
            }),
        ),
    ];
    assert!(uninvert_backward_if_label(
        &mut ev_c1,
        &mut exprs,
        &mut invert
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_c1), 0);

    let mut ev_c2 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            0,
            EventKind::Statement(StatementKind::Label { block: 41 }),
        ),
        ret_stmt(0x14, 2),
        Event::new(0x16, 1, EventKind::Close(None)),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(41),
            }),
        ),
        ret_stmt(0x1a, 1),
    ];
    assert!(uninvert_backward_if_label(
        &mut ev_c2,
        &mut exprs,
        &mut invert
    ));
    let lbl_pos = ev_c2.iter().position(|e| e.label() == Some(41)).unwrap();
    let goto_pos = ev_c2.iter().position(|e| e.goto() == Some(41)).unwrap();
    assert!(goto_pos < lbl_pos);

    // 2) `cont_scopes_equiv`: `do..while(0)` right before `continue;` inside `while(1)`.
    let mut ev_dw_cont = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(0x12, 2, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x14,
            3,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x16,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(42),
            }),
        ),
        Event::new(0x18, 3, EventKind::Close(None)),
        Event::new(0x1a, 2, EventKind::Close(Some(zero_pred.clone()))),
        Event::new(
            0x1c,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x1e,
            2,
            EventKind::Statement(StatementKind::Label { block: 42 }),
        ),
        assign_stmt(0x20, 2),
        Event::new(
            0x22,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x24, 1, EventKind::Close(None)),
    ];
    assert!(inline_single_use_blocks(&mut ev_dw_cont, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_dw_cont), 0);

    // 3) `hoist_switch_dominant_exit_goto` with 2-stmt cast-free step + `continue;`, and `ConditionalJump { Break }`.
    let mut ev_sw2 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(43),
            }),
        ),
        Event::new(0x18, 3, EventKind::Close(None)),
        Event::new(
            0x1a,
            3,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x1a,
                is_default: false,
            }),
        ),
        Event::new(
            0x1c,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(43),
            }),
        ),
        Event::new(0x1e, 3, EventKind::Close(None)),
        Event::new(
            0x20,
            3,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x20,
                is_default: false,
            }),
        ),
        Event::new(
            0x22,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(43),
            }),
        ),
        Event::new(0x24, 3, EventKind::Close(None)),
        Event::new(
            0x26,
            3,
            EventKind::Open(Region::Case {
                values: vec![3],
                target: 0x26,
                is_default: false,
            }),
        ),
        Event::new(
            0x28,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(43),
            }),
        ),
        Event::new(0x2a, 3, EventKind::Close(None)),
        Event::new(
            0x2c,
            3,
            EventKind::Open(Region::Case {
                values: vec![],
                target: 0x2c,
                is_default: true,
            }),
        ),
        Event::new(
            0x2e,
            4,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x30, 3, EventKind::Close(None)),
        Event::new(0x32, 2, EventKind::Close(None)),
        assign_stmt(0x34, 2),
        assign_stmt(0x36, 2),
        Event::new(
            0x38,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x3a, 1, EventKind::Close(None)),
        Event::new(
            0x40,
            0,
            EventKind::Statement(StatementKind::Label { block: 43 }),
        ),
        ret_stmt(0x42, 1),
    ];
    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw2, &exprs, true));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw2), 1);

    let mut ev_sw_cond_brk = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(44),
            }),
        ),
        Event::new(0x18, 3, EventKind::Close(None)),
        Event::new(
            0x1a,
            3,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x1a,
                is_default: false,
            }),
        ),
        Event::new(
            0x1c,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(44),
            }),
        ),
        Event::new(0x1e, 3, EventKind::Close(None)),
        Event::new(
            0x20,
            3,
            EventKind::Open(Region::Case {
                values: vec![],
                target: 0x20,
                is_default: true,
            }),
        ),
        Event::new(
            0x22,
            4,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Break,
            }),
        ),
        Event::new(0x24, 3, EventKind::Close(None)),
        Event::new(0x26, 2, EventKind::Close(None)),
        Event::new(0x28, 1, EventKind::Close(None)),
        Event::new(
            0x30,
            0,
            EventKind::Statement(StatementKind::Label { block: 44 }),
        ),
        ret_stmt(0x32, 1),
    ];
    assert!(hoist_switch_dominant_exit_goto(
        &mut ev_sw_cond_brk,
        &exprs,
        true
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw_cond_brk), 1);

    // WS4-I Step 2:
    // 1) `if_fallthrough_reaches_label_or_goto` steps past Switch/Case closes;
    // 2) `rewrite_loop_header_and_exit_gotos` resolves inner break via `effective_break_dest` and
    //    `do { ... } while (0)` `continue` via `effective_cont_dest`, while refusing `for (init; cond; step)` header;
    // 3) `flatten_if_followed_by_term` and `unlift_else_entry_label`.
    let mut ev_sw_ft = vec![
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            3,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x18,
            4,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x1a, 3, EventKind::Close(None)),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(0x1e, 1, EventKind::Close(None)),
        Event::new(
            0x22,
            0,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        ret_stmt(0x24, 1),
    ];
    assert!(rewrite_loop_header_and_exit_gotos(&mut ev_sw_ft, &exprs));
    assert!(matches!(
        ev_sw_ft[3].kind,
        EventKind::Statement(StatementKind::ConditionalJump {
            jump: Jump::Break,
            ..
        })
    ));

    let nop_clause = crate::hir::ForClause {
        target: 0,
        op: crate::hir::ForAssignOp::Nop,
        value: 0,
    };
    let assign_clause = crate::hir::ForClause {
        target: 1,
        op: crate::hir::ForAssignOp::AddAssign,
        value: 0,
    };

    let mut ev_dw_cont = vec![
        Event::new(
            0x10,
            0,
            EventKind::Statement(StatementKind::Label { block: 51 }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(0x14, 2, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x16,
            3,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(51),
            }),
        ),
        Event::new(0x18, 2, EventKind::Close(Some(zero_pred.clone()))),
        Event::new(0x1a, 1, EventKind::Close(None)),
        ret_stmt(0x1c, 1),
    ];
    assert!(rewrite_loop_header_and_exit_gotos(&mut ev_dw_cont, &exprs));
    assert!(matches!(
        ev_dw_cont[3].kind,
        EventKind::Statement(StatementKind::ConditionalJump {
            jump: Jump::Continue,
            ..
        })
    ));

    // Negative: pre-header label on `for (init; cond; step)` must NOT rewrite to `continue`.
    let mut ev_for_hdr = vec![
        Event::new(
            0x10,
            0,
            EventKind::Statement(StatementKind::Label { block: 52 }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::For {
                init: assign_clause.clone(),
                test: while_pred.clone(),
                step: assign_clause,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(52),
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
    ];
    assert!(!rewrite_loop_header_and_exit_gotos(&mut ev_for_hdr, &exprs));

    // Inner loop break lands on outer `for(Nop, Nop)` header via `BreakDest::Continue`.
    let mut ev_sw_cont = vec![
        Event::new(
            0x10,
            0,
            EventKind::Statement(StatementKind::Label { block: 53 }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::For {
                init: nop_clause.clone(),
                test: while_pred.clone(),
                step: nop_clause,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x16,
            3,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(53),
            }),
        ),
        Event::new(0x18, 2, EventKind::Close(None)),
        Event::new(0x1e, 1, EventKind::Close(None)),
    ];
    assert!(rewrite_loop_header_and_exit_gotos(&mut ev_sw_cont, &exprs));
    assert!(matches!(
        ev_sw_cont[3].kind,
        EventKind::Statement(StatementKind::ConditionalJump {
            jump: Jump::Break,
            ..
        })
    ));

    let mut ev_flat = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        assign_stmt(0x12, 2),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
        ret_stmt(0x18, 1),
    ];
    assert!(flatten_if_followed_by_term(
        &mut ev_flat,
        &mut exprs,
        &mut invert
    ));
    assert!(matches!(
        ev_flat[1].kind,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction { op: Op::Return, .. }
        })
    ));
    assert_eq!(ev_flat[3].indent, 1);

    let mut ev_unlift = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(54),
            }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Open(Region::If {
                test: while_pred.clone(),
            }),
        ),
        ret_stmt(0x14, 2),
        Event::new(0x16, 1, EventKind::Else),
        Event::new(
            0x18,
            0,
            EventKind::Statement(StatementKind::Label { block: 54 }),
        ),
        assign_stmt(0x1a, 2),
        ret_stmt(0x1c, 2),
        Event::new(0x1e, 1, EventKind::Close(None)),
    ];
    assert!(unlift_else_entry_label(&mut ev_unlift, &[]));
    assert!(matches!(ev_unlift[3].kind, EventKind::Close(None)));
    assert_eq!(ev_unlift[5].indent, 1);
    assert_eq!(ev_unlift.len(), 7);

    // WS4-J unit tests:
    // 1) `structure_if_end_forward_gotos` with matching `goto L;` after B, at `close_idx + 1`, and Case 4;
    let mut ev_if_seq = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        assign_stmt(0x12, 2),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(60),
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
        assign_stmt(0x18, 1),
        Event::new(
            0x1a,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(60),
            }),
        ),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_if_seq, &exprs));
    assert!(ev_if_seq.iter().any(|e| matches!(e.kind, EventKind::Else)));
    assert_eq!(crate::sailr::count_block_gotos(&ev_if_seq), 1);

    let mut ev_if_imm = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        assign_stmt(0x12, 2),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(61),
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(61),
            }),
        ),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_if_imm, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_if_imm), 1);

    let mut ev_if_both = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        assign_stmt(0x12, 2),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(62),
            }),
        ),
        Event::new(0x16, 1, EventKind::Else),
        assign_stmt(0x18, 2),
        Event::new(
            0x1a,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(62),
            }),
        ),
        Event::new(0x1c, 1, EventKind::Close(None)),
    ];
    assert!(structure_if_end_forward_gotos(&mut ev_if_both, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_if_both), 1);

    // 2) `structure_forward_gotos` on `if (C) goto L; B; goto L;`
    let mut ev_fwd_seq = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(63),
            }),
        ),
        assign_stmt(0x12, 1),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(63),
            }),
        ),
    ];
    assert!(structure_forward_gotos(
        &mut ev_fwd_seq,
        &mut exprs,
        &mut invert
    ));
    assert!(matches!(
        ev_fwd_seq[0].kind,
        EventKind::Open(Region::If { .. })
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_fwd_seq), 1);

    // 3a) `hoist_while_one_dominant_exit_goto` Sub-case 2a: swap `break;` target with post-goto when best reaches next label.
    let mut ev_w2a = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Break,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(64),
            }),
        ),
        Event::new(0x16, 1, EventKind::Close(None)),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(65),
            }),
        ),
        Event::new(
            0x1a,
            0,
            EventKind::Statement(StatementKind::Label { block: 64 }),
        ),
        ret_stmt(0x1c, 1),
        Event::new(
            0x1e,
            0,
            EventKind::Statement(StatementKind::Label { block: 65 }),
        ),
        ret_stmt(0x20, 1),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut ev_w2a, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_w2a), 1);

    // 3b) Sub-case 2b: 0-cast `return` after `while (1)`
    let mut ev_w2b = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(66),
            }),
        ),
        Event::new(0x1a, 1, EventKind::Close(None)),
        ret_stmt(0x1c, 1),
        Event::new(
            0x1e,
            0,
            EventKind::Statement(StatementKind::Label { block: 66 }),
        ),
        ret_stmt(0x20, 1),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut ev_w2b, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_w2b), 0);

    // 3c) Sub-case 2c: 1-break `while (1)` pulls post-block before `Label(best_t)` into the break site.
    let mut ev_w2c = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(67),
            }),
        ),
        Event::new(0x1a, 1, EventKind::Close(None)),
        assign_stmt(0x1c, 1),
        Event::new(
            0x1e,
            0,
            EventKind::Statement(StatementKind::Label { block: 67 }),
        ),
        ret_stmt(0x20, 1),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut ev_w2c, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_w2c), 0);

    // 4) `hoist_switch_dominant_exit_goto` Pass 3: no-default 0-break switch absorbs post-switch statements into `default:`.
    let mut ev_sw3 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x12,
                is_default: false,
            }),
        ),
        assign_stmt(0x14, 3),
        Event::new(
            0x16,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(68),
            }),
        ),
        Event::new(0x18, 2, EventKind::Close(None)),
        Event::new(0x1a, 1, EventKind::Close(None)),
        assign_stmt(0x1c, 1),
        Event::new(
            0x1e,
            0,
            EventKind::Statement(StatementKind::Label { block: 68 }),
        ),
        ret_stmt(0x20, 1),
    ];
    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw3, &exprs, true));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw3), 0);
    assert!(ev_sw3.iter().any(|e| matches!(
        e.kind,
        EventKind::Open(Region::Case {
            is_default: true,
            ..
        })
    )));

    // WS4-K unit tests:
    // 1) `hoist_switch_dominant_exit_goto` Pass 1: no-default switch with 1 bare break + 3 `goto 69` + cast-free post-body.
    let mut ev_sw_k1 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x12,
                is_default: false,
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x18,
                is_default: false,
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(69),
            }),
        ),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(
            0x1e,
            2,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x1e,
                is_default: false,
            }),
        ),
        Event::new(
            0x20,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(69),
            }),
        ),
        Event::new(0x22, 2, EventKind::Close(None)),
        Event::new(
            0x24,
            2,
            EventKind::Open(Region::Case {
                values: vec![3],
                target: 0x24,
                is_default: false,
            }),
        ),
        Event::new(
            0x26,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(69),
            }),
        ),
        Event::new(0x28, 2, EventKind::Close(None)),
        Event::new(0x2a, 1, EventKind::Close(None)),
        assign_stmt(0x2c, 1),
        Event::new(
            0x2e,
            0,
            EventKind::Statement(StatementKind::Label { block: 69 }),
        ),
        ret_stmt(0x30, 1),
    ];
    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw_k1, &exprs, true));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw_k1), 0);

    // 2) `hoist_switch_dominant_exit_goto` Pass 2: switch followed by bare `goto 70;` + `71:` reuses post goto.
    let mut ev_sw_k2 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: 1,
                bounds: dummy_bounds,
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![0],
                target: 0x12,
                is_default: false,
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x18,
                is_default: false,
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(71),
            }),
        ),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(
            0x1e,
            2,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x1e,
                is_default: false,
            }),
        ),
        Event::new(
            0x20,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(71),
            }),
        ),
        Event::new(0x22, 2, EventKind::Close(None)),
        Event::new(0x24, 1, EventKind::Close(None)),
        Event::new(
            0x26,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(70),
            }),
        ),
        Event::new(
            0x28,
            0,
            EventKind::Statement(StatementKind::Label { block: 71 }),
        ),
        ret_stmt(0x2a, 1),
        Event::new(
            0x2c,
            0,
            EventKind::Statement(StatementKind::Label { block: 70 }),
        ),
        ret_stmt(0x2e, 1),
    ];
    assert!(hoist_switch_dominant_exit_goto(
        &mut ev_sw_k2,
        &exprs,
        false
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw_k2), 2);

    // 4) `fold_consecutive_same_target_gotos`: `Open(If) + Jump + Close` folds with `ConditionalJump`.
    let mut ev_fold_k = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(72),
            }),
        ),
        Event::new(0x14, 1, EventKind::Close(None)),
        Event::new(
            0x16,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(72),
            }),
        ),
    ];
    assert!(fold_consecutive_same_target_gotos(
        &mut ev_fold_k,
        &mut exprs
    ));
    assert_eq!(ev_fold_k.len(), 1);
    assert_eq!(crate::sailr::count_block_gotos(&ev_fold_k), 1);

    // 5) `uninvert_if_else_cross_goto`: Case 1 and Case 2.
    let mut ev_x1 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            0,
            EventKind::Statement(StatementKind::Label { block: 73 }),
        ),
        ret_stmt(0x14, 2),
        Event::new(0x16, 1, EventKind::Else),
        assign_stmt(0x18, 2),
        Event::new(
            0x1a,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(73),
            }),
        ),
        Event::new(0x1c, 1, EventKind::Close(None)),
    ];
    assert!(uninvert_if_else_cross_goto(
        &mut ev_x1,
        &mut exprs,
        &mut invert
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_x1), 0);

    let mut ev_x2 = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        assign_stmt(0x12, 2),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(74),
            }),
        ),
        Event::new(0x16, 1, EventKind::Else),
        Event::new(
            0x18,
            0,
            EventKind::Statement(StatementKind::Label { block: 74 }),
        ),
        ret_stmt(0x1a, 2),
        Event::new(0x1c, 1, EventKind::Close(None)),
    ];
    assert!(uninvert_if_else_cross_goto(
        &mut ev_x2,
        &mut exprs,
        &mut invert
    ));
    assert_eq!(crate::sailr::count_block_gotos(&ev_x2), 0);

    // WS4-L unit test: Pass 3 with 4 bare breaks + 5 `goto 75;` + 3 flat cast-free post statements falling through to `75:`.
    let sw_bounds_l = crate::switches::Bounds {
        guard: 0x10,
        table: 0x100,
        entry_bytes: 4,
        first_case: 0,
        last_case: 8,
        index_bits: 32,
        out_of_range_target: 0x90,
    };
    let mut ev_sw_l = vec![Event::new(
        0x10,
        1,
        EventKind::Open(Region::Switch {
            selector: 1,
            bounds: sw_bounds_l.clone(),
        }),
    )];
    for v in 0..4usize {
        ev_sw_l.push(Event::new(
            0x20 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: vec![v as i64],
                target: 0x20 + v as u64,
                is_default: false,
            }),
        ));
        ev_sw_l.push(Event::new(
            0x21 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ));
        ev_sw_l.push(Event::new(0x22 + v as u64, 2, EventKind::Close(None)));
    }
    for v in 4..9usize {
        ev_sw_l.push(Event::new(
            0x30 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: vec![v as i64],
                target: 0x30 + v as u64,
                is_default: false,
            }),
        ));
        ev_sw_l.push(Event::new(
            0x31 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(75),
            }),
        ));
        ev_sw_l.push(Event::new(0x32 + v as u64, 2, EventKind::Close(None)));
    }
    ev_sw_l.push(Event::new(0x40, 1, EventKind::Close(None)));
    ev_sw_l.push(assign_stmt(0x42, 1));
    ev_sw_l.push(assign_stmt(0x44, 1));
    ev_sw_l.push(assign_stmt(0x46, 1));
    ev_sw_l.push(Event::new(
        0x48,
        0,
        EventKind::Statement(StatementKind::Label { block: 75 }),
    ));
    ev_sw_l.push(ret_stmt(0x4a, 1));
    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw_l, &exprs, true));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw_l), 0);
    assert!(ev_sw_l.iter().any(|e| matches!(
        e.kind,
        EventKind::Open(Region::Case {
            is_default: true,
            ..
        })
    )));
    let brk_count = ev_sw_l
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
        })
        .count();
    // 5 rewritten gotos + 4 replicated break endings + 1 default ending = 10 breaks.
    assert_eq!(brk_count, 10);

    // Refuses when the post-switch block defines a label inside the replicated slice.
    let mut ev_sw_l_label = vec![Event::new(
        0x10,
        1,
        EventKind::Open(Region::Switch {
            selector: 1,
            bounds: sw_bounds_l,
        }),
    )];
    for v in 0..4usize {
        ev_sw_l_label.push(Event::new(
            0x20 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: vec![v as i64],
                target: 0x20 + v as u64,
                is_default: false,
            }),
        ));
        ev_sw_l_label.push(Event::new(
            0x21 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ));
        ev_sw_l_label.push(Event::new(0x22 + v as u64, 2, EventKind::Close(None)));
    }
    for v in 4..9usize {
        ev_sw_l_label.push(Event::new(
            0x30 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: vec![v as i64],
                target: 0x30 + v as u64,
                is_default: false,
            }),
        ));
        ev_sw_l_label.push(Event::new(
            0x31 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(76),
            }),
        ));
        ev_sw_l_label.push(Event::new(0x32 + v as u64, 2, EventKind::Close(None)));
    }
    ev_sw_l_label.push(Event::new(0x40, 1, EventKind::Close(None)));
    ev_sw_l_label.push(Event::new(
        0x41,
        1,
        EventKind::Open(Region::If {
            test: cond_pred.clone(),
        }),
    ));
    ev_sw_l_label.push(Event::new(
        0x42,
        0,
        EventKind::Statement(StatementKind::Label { block: 77 }),
    ));
    ev_sw_l_label.push(assign_stmt(0x43, 2));
    ev_sw_l_label.push(Event::new(0x44, 1, EventKind::Close(None)));
    ev_sw_l_label.push(Event::new(
        0x48,
        0,
        EventKind::Statement(StatementKind::Label { block: 76 }),
    ));
    ev_sw_l_label.push(ret_stmt(0x4a, 1));
    assert!(!hoist_switch_dominant_exit_goto(
        &mut ev_sw_l_label,
        &exprs,
        true
    ));

    // WS4-M unit test: Pass 3 when `has_default_case == true` + 4 bare breaks + 5 `goto 78;`
    // (including default ending in `goto 78;`) + 3 flat cast-free post statements falling through to `78:`.
    let mut ev_sw_m = vec![Event::new(
        0x10,
        1,
        EventKind::Open(Region::Switch {
            selector: 1,
            bounds: crate::switches::Bounds {
                guard: 0x10,
                table: 0x100,
                entry_bytes: 4,
                first_case: 0,
                last_case: 8,
                index_bits: 32,
                out_of_range_target: 0x90,
            },
        }),
    )];
    for v in 0..4usize {
        ev_sw_m.push(Event::new(
            0x20 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: vec![v as i64],
                target: 0x20 + v as u64,
                is_default: false,
            }),
        ));
        ev_sw_m.push(Event::new(
            0x21 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ));
        ev_sw_m.push(Event::new(0x22 + v as u64, 2, EventKind::Close(None)));
    }
    for v in 4..9usize {
        ev_sw_m.push(Event::new(
            0x30 + v as u64,
            2,
            EventKind::Open(Region::Case {
                values: if v == 8 { Vec::new() } else { vec![v as i64] },
                target: 0x30 + v as u64,
                is_default: v == 8,
            }),
        ));
        ev_sw_m.push(Event::new(
            0x31 + v as u64,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(78),
            }),
        ));
        ev_sw_m.push(Event::new(0x32 + v as u64, 2, EventKind::Close(None)));
    }
    ev_sw_m.push(Event::new(0x40, 1, EventKind::Close(None)));
    ev_sw_m.push(assign_stmt(0x42, 1));
    ev_sw_m.push(assign_stmt(0x44, 1));
    ev_sw_m.push(assign_stmt(0x46, 1));
    ev_sw_m.push(Event::new(
        0x48,
        0,
        EventKind::Statement(StatementKind::Label { block: 78 }),
    ));
    ev_sw_m.push(ret_stmt(0x4a, 1));
    assert!(hoist_switch_dominant_exit_goto(&mut ev_sw_m, &exprs, true));
    assert_eq!(crate::sailr::count_block_gotos(&ev_sw_m), 0);
    let default_count = ev_sw_m
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Open(Region::Case {
                    is_default: true,
                    ..
                })
            )
        })
        .count();
    assert_eq!(default_count, 1);

    // WS4-N unit tests: `duplicate_trivial_loop_tails`:
    // 1) Explicit `continue;` tail with 2 goto sites in the same loop.
    let while_pred = cond_pred.clone();
    let mut ev_loop_cont = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: while_pred.clone(),
                jump: Jump::Block(80),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: while_pred.clone(),
                jump: Jump::Block(80),
            }),
        ),
        ret_stmt(0x16, 2),
        Event::new(
            0x18,
            0,
            EventKind::Statement(StatementKind::Label { block: 80 }),
        ),
        assign_stmt(0x1a, 2),
        assign_stmt(0x1c, 2),
        Event::new(
            0x1e,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x20, 1, EventKind::Close(None)),
    ];
    assert!(duplicate_trivial_loop_tails(&mut ev_loop_cont, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_loop_cont), 0);
    assert!(
        !ev_loop_cont.iter().any(|e| e.label() == Some(80)),
        "label 80 should be dropped once all gotos are inlined"
    );

    // 2) Implicit loop-close `continue;` tail (`block_81: assign; }`) with fallthrough + 2 goto sites.
    let mut ev_loop_imp = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: while_pred.clone(),
                jump: Jump::Block(81),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: while_pred.clone(),
                jump: Jump::Block(81),
            }),
        ),
        assign_stmt(0x16, 2),
        Event::new(
            0x18,
            0,
            EventKind::Statement(StatementKind::Label { block: 81 }),
        ),
        assign_stmt(0x1a, 2),
        Event::new(0x20, 1, EventKind::Close(None)),
    ];
    assert!(duplicate_trivial_loop_tails(&mut ev_loop_imp, &exprs));
    assert_eq!(crate::sailr::count_block_gotos(&ev_loop_imp), 0);
    assert!(!ev_loop_imp.iter().any(|e| e.label() == Some(81)));
    assert!(matches!(
        ev_loop_imp.last().map(|e| &e.kind),
        Some(EventKind::Close(None))
    ));
    assert_eq!(
        ev_loop_imp
            .iter()
            .filter(|e| matches!(
                e.kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue
                })
            ))
            .count(),
        2
    );

    // 3) Refuses sites in a different non-equivalent loop scope (nested inner loop).
    let mut ev_loop_mismatch = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x11,
            2,
            EventKind::Open(Region::While {
                test: while_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(82),
            }),
        ),
        Event::new(0x13, 2, EventKind::Close(None)),
        ret_stmt(0x14, 2),
        Event::new(
            0x16,
            0,
            EventKind::Statement(StatementKind::Label { block: 82 }),
        ),
        assign_stmt(0x18, 2),
        Event::new(
            0x1a,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x20, 1, EventKind::Close(None)),
    ];
    assert!(!duplicate_trivial_loop_tails(&mut ev_loop_mismatch, &exprs));

    // 4) Refuses tails containing a Cast.
    let mut exprs_cast = exprs.clone();
    let cast_expr_id = exprs_cast.len();
    exprs_cast.push(HirExpression {
        address: 0x30,
        ty: TypeFact::Bits(32),
        kind: ExpressionKind::Cast {
            target_type: "uint32_t".to_owned(),
            operand: 1,
        },
        format_override: None,
    });
    let cast_stmt = Event::new(
        0x30,
        2,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Copy,
                note: None,
                result: Some(1),
                operands: vec![cast_expr_id],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    let mut ev_loop_cast = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: while_pred })),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(83),
            }),
        ),
        ret_stmt(0x14, 2),
        Event::new(
            0x16,
            0,
            EventKind::Statement(StatementKind::Label { block: 83 }),
        ),
        cast_stmt,
        Event::new(
            0x1a,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(0x20, 1, EventKind::Close(None)),
    ];
    assert!(!duplicate_trivial_loop_tails(
        &mut ev_loop_cast,
        &exprs_cast
    ));

    // WS4-O unit test: `count_format_override_casts` accuracy.
    assert_eq!(count_format_override_casts("sub_3F320(v32, ptr)"), 0);
    assert_eq!(count_format_override_casts("sizeof(uint64_t)"), 0);
    assert_eq!(count_format_override_casts("(p3 + 0x18)"), 0);
    assert_eq!(
        count_format_override_casts("*(uint32_t *)((uint8_t *)p + 8)"),
        2
    );
    assert_eq!(count_format_override_casts("((void (*)())(p))()"), 1);
    assert_eq!(
        count_format_override_casts("sub_10((uint32_t)a, (int64_t)b)"),
        2
    );
}

#[test]
fn pass4_folds_write_once_deref_only_pointer_aliases() {
    let exprs = Vec::new();
    let make_ov = |addr: u64, text: &str| {
        Event::new(
            addr,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(text.to_owned()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let events = vec![
        make_ov(0x10, "v0 = (uint64_t *)((uint8_t *)arg2 + 0x20);"),
        make_ov(0x14, "v3 = (uint8_t *)arg2 + 0x34;"),
        make_ov(0x18, "v3[0] = 1;"),
        make_ov(0x1c, "v1 = *v0;"),
        make_ov(0x20, "return v1;"),
    ];
    let mut hir =
        crate::hir::HirFunction::from_events("alias_test".into(), 0x10, events, exprs).unwrap();
    let mut var_c_types = BTreeMap::new();
    var_c_types.insert("v0".into(), "uint64_t *".into());
    var_c_types.insert("v3".into(), "uint8_t *".into());
    var_c_types.insert("v1".into(), "uint64_t".into());
    var_c_types.insert("arg2".into(), "uint8_t *".into());

    let elided = compact_hir_stores_and_copies(&mut hir, &var_c_types);
    assert!(!elided.is_empty());
    let rendered = crate::hir::c_backend::render_hir_with_tokens(
        &hir,
        crate::hir::c_backend::CEmitMode::Interactive,
        &Default::default(),
        &Default::default(),
    )
    .into_iter()
    .map(|l| l.text)
    .collect::<Vec<_>>()
    .join("\n");
    assert!(!rendered.contains("v0"), "expected v0 folded: {rendered}");
    assert!(!rendered.contains("v3"), "expected v3 folded: {rendered}");
    assert!(
        rendered.contains("*((uint64_t *)((uint8_t *)arg2 + 0x20))"),
        "missing folded *v0 in: {rendered}"
    );
    assert!(
        rendered.contains("*((uint8_t *)arg2 + 0x34) = 1;"),
        "missing folded v3[0] in: {rendered}"
    );
}

#[test]
fn cleanup_control_flow_bounded_runs_linear_only_above_threshold() {
    let build_events = || {
        let mut exprs = Vec::new();
        let pred = make_cmp_pred(&mut exprs, "arg0", "==", 0);
        let r1 = ret_const(&mut exprs, 1, 1);
        let r0 = ret_const(&mut exprs, 1, 0);
        let events = vec![
            Event::new(
                0x10,
                1,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(1),
                }),
            ),
            Event::new(
                0x14,
                1,
                EventKind::Statement(StatementKind::Label { block: 1 }),
            ),
            Event::new(
                0x18,
                1,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(2),
                }),
            ),
            Event::new(
                0x1c,
                1,
                EventKind::Statement(StatementKind::Label { block: 2 }),
            ),
            Event::new(
                0x20,
                1,
                EventKind::Statement(StatementKind::ConditionalJump {
                    test: pred,
                    jump: Jump::Block(3),
                }),
            ),
            r1,
            Event::new(
                0x24,
                1,
                EventKind::Statement(StatementKind::Label { block: 3 }),
            ),
            r0,
        ];
        (events, exprs)
    };

    let (mut small_events, mut small_exprs) = build_events();
    let len = small_events.len();
    cleanup_control_flow_bounded(
        &mut small_events,
        &mut small_exprs,
        true,
        None,
        None,
        len,
        invert_test,
    );
    assert!(
        !small_events.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(
                StatementKind::Jump { .. } | StatementKind::ConditionalJump { .. }
            )
        )),
        "within threshold should run full structuring"
    );

    let (mut capped_events, mut capped_exprs) = build_events();
    let (eager, merged, partial) = cleanup_control_flow_bounded(
        &mut capped_events,
        &mut capped_exprs,
        true,
        None,
        None,
        2,
        invert_test,
    );
    assert_eq!((eager, merged, partial), (0, 0, false));
    assert!(
        !capped_events
            .iter()
            .any(|e| matches!(e.kind, EventKind::Statement(StatementKind::Jump { .. }))),
        "linear cleanup should still fold fallthrough jumps"
    );
    assert!(
        !capped_events
            .iter()
            .any(|e| matches!(e.label(), Some(1 | 2))),
        "linear cleanup should still prune unused labels"
    );
    assert!(
        capped_events.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::ConditionalJump { .. })
        )),
        "heavy structuring should be skipped above threshold"
    );
}

#[test]
fn branchless_ternary_byte_lane_mask_and_manual_bswap() {
    let mut vars = BTreeMap::new();
    vars.insert("sum".to_owned(), "uint64_t".to_owned());
    vars.insert("v10".to_owned(), "uint32_t".to_owned());
    vars.insert("flag".to_owned(), "bool".to_owned());
    vars.insert("n".to_owned(), "uint32_t".to_owned());

    // Branchless add with negated ~0x27u mask (`gpg 0x2f7a0` exact pattern).
    assert_eq!(
        fold_bf2_idioms_in_c_text(
            "v7 = (uint32_t)(((0 - ((v4->u_4.as_u8) < 1)) & ~0x27u) + 0xC8);",
            &vars
        ),
        "v7 = (uint32_t)(((v4->u_4.as_u8) < 1) ? 0xA0 : 0xC8);"
    );
    assert_eq!(
        fold_bf2_idioms_in_c_text(
            "sum = (uintptr_t)(((0 - ((v4->field_a8) < 1)) & 4) + 0x94);",
            &vars
        ),
        "sum = (uintptr_t)(((v4->field_a8) < 1) ? 0x98 : 0x94);"
    );
    // Branchless xor form.
    assert_eq!(
        fold_bf2_idioms_in_c_text("v1 = (((0 - (flag)) & 0x20) ^ 0x41);", &vars),
        "v1 = ((flag) ? 0x61 : 0x41);"
    );
    // Safety: must NOT fold non-boolean `(0 - n)`.
    let non_bool = "v1 = (((0 - (n)) & 0xFF) + 10);";
    assert_eq!(fold_bf2_idioms_in_c_text(non_bool, &vars), non_bool);

    // Redundant byte-lane mask: `(uint8_t)sum & ~0xFFULL` is identically 0.
    assert_eq!(
        fold_bf2_idioms_in_c_text(
            "v7 = (((uint8_t)sum & ~0xFFULL) | ((sum | 0xC0) & 0xFFULL));",
            &vars
        ),
        "v7 = (uint8_t)(sum | 0xC0);"
    );
    // Safety: must NOT fold when LHS is 32-bit (upper bytes 8..31 may be live!).
    let live_upper = "v7 = (((uint32_t)v10 & ~0xFFULL) | ((v10 | 0x80) & 0xFFULL));";
    assert_eq!(fold_bf2_idioms_in_c_text(live_upper, &vars), live_upper);

    // Manual bswap32 & bswap16 shift-mask folding.
    assert_eq!(
        fold_bf2_idioms_in_c_text(
            "v5 = (((v4 & 0xFF) << 0x18) | (((v4 >> 8) & 0xFF) << 0x10)) | ((((v4 >> 0x10) & 0xFF) << 8) | ((v4 >> 0x18) & 0xFF));",
            &vars
        ),
        "v5 = __builtin_bswap32((uint32_t)(v4));"
    );
    assert_eq!(
        fold_bf2_idioms_in_c_text("v5 = ((v4 & 0xFF) << 8) | ((v4 >> 8) & 0xFF);", &vars),
        "v5 = __builtin_bswap16((uint16_t)(v4));"
    );
}

#[test]
fn enforce_c11_uintptr_cast_hygiene_cases() {
    let mut vars = BTreeMap::new();
    vars.insert("p".into(), "uint8_t *".into());
    vars.insert("v3".into(), "uint32_t".into());
    vars.insert("u128v".into(), "unsigned __int128".into());
    let mut fields = BTreeMap::new();
    fields.insert(("struct S".into(), "f32".into()), "uint32_t".into());
    vars.insert("s".into(), "struct S".into());

    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("if ((int32_t)p > 0)", &vars, &fields),
        "if ((int32_t)(uintptr_t)p > 0)"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("if (*(uint32_t *)v3 != 0)", &vars, &fields),
        "if (*(uint32_t *)(uintptr_t)v3 != 0)"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("x = *(uint32_t *)((uint32_t)p + 4);", &vars, &fields),
        "x = *(uint32_t *)(uintptr_t)((uint32_t)(uintptr_t)p + 4);"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("q = (const char *)u128v;", &vars, &fields),
        "q = (const char *)(uintptr_t)u128v;"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("free((uint8_t *)s.f32);", &vars, &fields),
        "free((uint8_t *)(uintptr_t)s.f32);"
    );
    // Do NOT add (uintptr_t) to small constant literals.
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("p = (uint8_t *)2;", &vars, &fields),
        "p = (uint8_t *)2;"
    );
    vars.insert("g_52140".into(), "uint8_t *".into());
    vars.insert("v0".into(), "uint64_t".into());
    vars.insert("v18".into(), "uint8_t *".into());
    vars.insert("ps".into(), "struct S *".into());
    fields.insert(
        ("struct S".into(), "u_8.at_8_u64".into()),
        "uint8_t *".into(),
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("v29 = (uint8_t *)(*g_52140 != 0);", &vars, &fields),
        "v29 = (uint8_t *)(uintptr_t)(*g_52140 != 0);"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene("v1 = (int8_t *)((uintptr_t)p != v0);", &vars, &fields),
        "v1 = (int8_t *)(uintptr_t)((uintptr_t)p != v0);"
    );
    assert_eq!(
        enforce_c11_uintptr_cast_hygiene(
            "if (ps->u_8.at_8_u64 == (uint32_t)(uintptr_t)v18) {",
            &vars,
            &fields
        ),
        "if ((uintptr_t)(ps->u_8.at_8_u64) == (uint32_t)(uintptr_t)v18) {"
    );
}

#[test]
fn forward_break_do_while_zero_and_unwrap_redundant() {
    let mut exprs = Vec::new();
    let zero = exprs.len();
    exprs.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 0 },
        format_override: None,
    });
    let cond = exprs.len();
    exprs.push(HirExpression {
        address: 0x12,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Variable {
            name: "c".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 1,
        },
        format_override: None,
    });
    let zero_pred = Predicate {
        expression: zero,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: cond,
        comparison: None,
        tree: None,
    };

    // goto to label immediately after `} while (0);` becomes `break;`.
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(99),
            }),
        ),
        nop_assign(&mut exprs, 0x14, "a = 1;", 2),
        Event::new(0x16, 1, EventKind::Close(Some(zero_pred.clone()))),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
    ];
    assert!(forward_break_continue_labels(&mut events, &exprs));
    assert!(matches!(
        events[1].kind,
        EventKind::Statement(StatementKind::ConditionalJump {
            jump: Jump::Break,
            ..
        })
    ));

    // Redundant `do { a = 1; } while (0);` without break/continue is unwrapped.
    let mut redundant = vec![
        Event::new(0x20, 1, EventKind::Open(Region::DoWhile)),
        nop_assign(&mut exprs, 0x22, "a = 1;", 2),
        Event::new(0x24, 1, EventKind::Close(Some(zero_pred.clone()))),
    ];
    assert!(unwrap_redundant_do_while_zero(&mut redundant, &exprs));
    assert_eq!(redundant.len(), 1);
    assert_eq!(redundant[0].indent, 1);

    // `do { if (c) break; } while (0);` MUST NOT be unwrapped.
    let mut needed = vec![
        Event::new(0x30, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x32,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred,
                jump: Jump::Break,
            }),
        ),
        nop_assign(&mut exprs, 0x34, "a = 2;", 2),
        Event::new(0x36, 1, EventKind::Close(Some(zero_pred))),
    ];
    assert!(!unwrap_redundant_do_while_zero(&mut needed, &exprs));
    assert_eq!(needed.len(), 4);
}

#[test]
fn duplicate_trivial_noreturn_tail() {
    let mut exprs = Vec::new();
    let cond = exprs.len();
    exprs.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Variable {
            name: "c".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 1,
        },
        format_override: None,
    });
    let call_expr = exprs.len();
    exprs.push(HirExpression {
        address: 0x30,
        ty: TypeFact::Concrete(TypeKind::Void),
        kind: ExpressionKind::Call {
            target: "_gpgrt_log_assert".into(),
            args: Vec::new(),
        },
        format_override: None,
    });
    let cond_pred = Predicate {
        expression: cond,
        comparison: None,
        tree: None,
    };
    let nr_ev = Event::new(
        0x30,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Call,
                note: None,
                result: None,
                operands: vec![call_expr],
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    assert!(is_noreturn_hir_call(&exprs, &nr_ev));

    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(77),
            }),
        ),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred,
                jump: Jump::Block(77),
            }),
        ),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x28,
            1,
            EventKind::Statement(StatementKind::Label { block: 77 }),
        ),
        nr_ev,
    ];
    assert!(duplicate_trivial_tails(&mut events, &exprs));
    assert!(!events.iter().any(|e| e.goto().is_some()));
}

#[test]
fn wrap_subrange_allows_external_entry_label_and_stops_at_target() {
    let mut exprs = Vec::new();
    let c1 = exprs.len();
    exprs.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Variable {
            name: "a".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 1,
        },
        format_override: None,
    });
    let pred = Predicate {
        expression: c1,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Statement(StatementKind::Label { block: 10 }),
        ),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred.clone(),
                jump: Jump::Block(50),
            }),
        ),
        nop_assign(&mut exprs, 0x16, "x = 1;", 1),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
        nop_assign(&mut exprs, 0x1a, "y = 2;", 1),
        // External jump to label 10 (inside wrapped span)
        Event::new(
            0x1c,
            1,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: pred,
                jump: Jump::Block(10),
            }),
        ),
    ];
    assert!(wrap_same_target_subrange_do_while_zero(
        &mut events,
        &mut exprs
    ));
    let gotos_to_50 = events.iter().filter(|e| e.goto() == Some(50)).count();
    assert_eq!(gotos_to_50, 0);
}

#[test]
fn hoist_switch_closed_edge_with_default() {
    let mut exprs = Vec::new();
    let sw_expr = exprs.len();
    exprs.push(HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Int {
            signed: false,
            bits: 32,
        }),
        kind: ExpressionKind::Variable {
            name: "x".into(),
            space: Space::Register,
            offset: 0,
            version: 1,
            bits: 32,
        },
        format_override: None,
    });
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: sw_expr,
                bounds: crate::switches::Bounds {
                    guard: 0x10,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 1,
                    last_case: 2,
                    index_bits: 32,
                    out_of_range_target: 0x1e,
                },
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x12,
                is_default: false,
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x18,
                is_default: false,
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(
            0x1e,
            2,
            EventKind::Open(Region::Case {
                values: Vec::new(),
                target: 0x1e,
                is_default: true,
            }),
        ),
        Event::new(
            0x20,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ),
        Event::new(0x22, 2, EventKind::Close(None)),
        Event::new(0x24, 1, EventKind::Close(None)),
        Event::new(
            0x26,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
    ];
    assert!(hoist_switch_dominant_exit_goto(&mut events, &exprs, true));
    let gotos_to_88 = events.iter().filter(|e| e.goto() == Some(88)).count();
    assert_eq!(gotos_to_88, 1);
}

#[test]
fn noreturn_format_override_and_terminates_unchanged() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Unknown,
        kind: ExpressionKind::Variable {
            space: Space::Register,
            name: "sym_0".into(),
            offset: 0,
            version: 1,
            bits: 64,
        },
        format_override: Some("_gpgrt_log_assert@plt".into()),
    }];
    let ev = Event::new(
        0x10,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Call,
                result: None,
                operands: vec![0],
                note: None,
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    assert!(is_noreturn_hir_call(&exprs, &ev));
    assert!(!ev.terminates());

    let ev_ind = Event::new(
        0x14,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::CallInd,
                result: None,
                operands: Vec::new(),
                note: None,
                format_override: Some("exit(0);".into()),
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    assert!(is_noreturn_hir_call(&exprs, &ev_ind));
    assert!(!ev_ind.terminates());
}

#[test]
fn absorb_terminating_else_post_suffix_flattens_else() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    }];
    let pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::If { test: pred })),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    result: None,
                    operands: vec![0],
                    note: None,
                    format_override: Some("x = 1;".into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        Event::new(0x14, 1, EventKind::Else),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x18, 1, EventKind::Close(None)),
        Event::new(
            0x1a,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    result: None,
                    operands: vec![0],
                    note: None,
                    format_override: Some("return 1;".into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
    ];
    assert!(absorb_terminating_else_post_suffix(&mut events, &exprs));
    assert!(!events.iter().any(|e| matches!(e.kind, EventKind::Else)));
    assert_eq!(events.len(), 5);
}

#[test]
fn forward_break_continue_multi_scope_no_shadowing() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    }];
    let pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    // while (1) { if (1) { goto L; } switch (1) { case 1: goto L; } } L:
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While { test: pred.clone() }),
        ),
        Event::new(0x12, 2, EventKind::Open(Region::If { test: pred })),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(77),
            }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Switch {
                selector: 0,
                bounds: crate::switches::Bounds {
                    guard: 0x18,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 1,
                    last_case: 1,
                    index_bits: 32,
                    out_of_range_target: 0x22,
                },
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x1a,
                is_default: false,
            }),
        ),
        Event::new(
            0x1c,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(77),
            }),
        ),
        Event::new(0x1e, 3, EventKind::Close(None)),
        Event::new(0x20, 2, EventKind::Close(None)),
        Event::new(0x22, 1, EventKind::Close(None)),
        Event::new(
            0x24,
            1,
            EventKind::Statement(StatementKind::Label { block: 77 }),
        ),
    ];
    assert!(forward_break_continue_labels(&mut events, &exprs));
    assert!(matches!(
        events[2].kind,
        EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
    ));
    assert!(matches!(
        events[6].kind,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Block(77)
        })
    ));
}

#[test]
fn hoist_switch_cast_free_noreturn_exit_call() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Int {
                signed: false,
                bits: 32,
            }),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x26,
            ty: TypeFact::Unknown,
            kind: ExpressionKind::Symbol {
                name: "exit".into(),
                address: 0x4000,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x26,
            ty: TypeFact::Concrete(TypeKind::Int {
                signed: true,
                bits: 32,
            }),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
    ];
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: 0,
                bounds: crate::switches::Bounds {
                    guard: 0x10,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 1,
                    last_case: 3,
                    index_bits: 32,
                    out_of_range_target: 0x26,
                },
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x12,
                is_default: false,
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x18,
                is_default: false,
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(
            0x1e,
            2,
            EventKind::Open(Region::Case {
                values: vec![3],
                target: 0x1e,
                is_default: false,
            }),
        ),
        Event::new(
            0x20,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x22, 2, EventKind::Close(None)),
        Event::new(0x24, 1, EventKind::Close(None)),
        Event::new(
            0x26,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Call,
                    result: None,
                    operands: vec![1, 2],
                    note: None,
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
    ];
    assert!(hoist_switch_dominant_exit_goto(&mut events, &exprs, true));
    assert_eq!(events.iter().filter(|e| e.goto() == Some(88)).count(), 1);
    assert_eq!(
        events
            .iter()
            .filter(|e| is_noreturn_hir_call(&exprs, e))
            .count(),
        2
    );
}

#[test]
fn invert_if_with_terminating_else_flips_long_then_guard() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: zeus_types::TypeFact::Unknown,
        kind: ExpressionKind::Constant { value: 1 },
        format_override: Some("a".to_owned()),
    }];
    let mk_pred = || Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mk_stmt = |addr: u64, ind: usize, text: &str| {
        Event::new(
            addr,
            ind,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    result: None,
                    operands: vec![],
                    note: None,
                    format_override: Some(text.to_owned()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::If { test: mk_pred() })),
        mk_stmt(0x12, 2, "x1 = 1;"),
        mk_stmt(0x14, 2, "x2 = 2;"),
        mk_stmt(0x16, 2, "x3 = 3;"),
        mk_stmt(0x18, 2, "x4 = 4;"),
        mk_stmt(0x1a, 2, "x5 = 5;"),
        mk_stmt(0x1c, 2, "x6 = 6;"),
        mk_stmt(0x1e, 2, "x7 = 7;"),
        mk_stmt(0x20, 2, "x8 = 8;"),
        mk_stmt(0x22, 2, "x9 = 9;"),
        mk_stmt(0x24, 2, "x10 = 10;"),
        Event::new(0x26, 1, EventKind::Else),
        Event::new(
            0x28,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    result: None,
                    operands: vec![],
                    note: None,
                    format_override: Some("return -1;".to_owned()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        Event::new(0x2a, 1, EventKind::Close(None)),
    ];
    let changed = invert_if_with_terminating_else(&mut events, &mut exprs, &mut |es, _a, p| {
        let id = es.len();
        es.push(HirExpression {
            address: 0x10,
            ty: zeus_types::TypeFact::Unknown,
            kind: ExpressionKind::Constant { value: 0 },
            format_override: Some("!a".to_owned()),
        });
        Predicate {
            expression: id,
            comparison: None,
            tree: p.tree,
        }
    });
    assert!(changed);
    assert!(!events.iter().any(|e| matches!(e.kind, EventKind::Else)));
}

#[test]
fn flatten_deep_else_chain_skips_unnested_break() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: zeus_types::TypeFact::Unknown,
        kind: ExpressionKind::Constant { value: 1 },
        format_override: Some("c".to_owned()),
    }];
    let mk_pred = || Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mut events = vec![Event::new(0x00, 1, EventKind::Open(Region::DoWhile))];
    for d in 0..8usize {
        events.push(Event::new(
            0x10 + d as u64 * 4,
            2 + d,
            EventKind::Open(Region::If { test: mk_pred() }),
        ));
        events.push(Event::new(
            0x11 + d as u64 * 4,
            3 + d,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    result: None,
                    operands: vec![],
                    note: None,
                    format_override: Some("step();".to_owned()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ));
        events.push(Event::new(0x12 + d as u64 * 4, 2 + d, EventKind::Else));
    }
    events.push(Event::new(
        0x50,
        10,
        EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
    ));
    for d in (0..8usize).rev() {
        events.push(Event::new(0x60 + d as u64, 2 + d, EventKind::Close(None)));
    }
    let zero_id = exprs.len();
    exprs.push(HirExpression {
        address: 0x70,
        ty: zeus_types::TypeFact::Unknown,
        kind: ExpressionKind::Constant { value: 0 },
        format_override: Some("0".to_owned()),
    });
    events.push(Event::new(
        0x70,
        1,
        EventKind::Close(Some(Predicate {
            expression: zero_id,
            comparison: None,
            tree: None,
        })),
    ));
    assert!(!flatten_deep_else_chain_to_dowhile0(
        &mut events,
        &mut exprs
    ));
}

#[test]
fn cast_simplifications_preserve_const_and_elide_redundant_promotions() {
    let mut vars = BTreeMap::new();
    vars.insert("vp".to_owned(), "void *".to_owned());
    vars.insert("cp".to_owned(), "const int32_t *".to_owned());
    vars.insert("p".to_owned(), "uint8_t *".to_owned());
    vars.insert("x".to_owned(), "uint64_t".to_owned());
    vars.insert("u".to_owned(), "uint32_t".to_owned());
    vars.insert("i64".to_owned(), "int64_t".to_owned());
    vars.insert("a".to_owned(), "int32_t".to_owned());
    vars.insert("b".to_owned(), "int32_t".to_owned());
    let fields = BTreeMap::new();
    let vfns = BTreeSet::new();
    let ifns = BTreeSet::new();
    let ufns = BTreeSet::new();

    let run = |s: &str| {
        simplify_casts_in_c_text(s, &vars, &fields, None, &vfns, &ifns, &ufns, 8, true, true)
    };

    // Const pointer assigned to non-const `void *` must keep explicit cast.
    let const_assign = run("vp = (uint8_t *)cp;");
    assert!(
        const_assign.contains("uint8_t *"),
        "const pointer cast should not be stripped for non-const void *: {const_assign}"
    );

    // Generalized C11 integer promotion Rule H-32 strips `(int32_t)` on `*(uint8_t *)p`.
    let promo = run("a = (int32_t)(*(uint8_t *)p) + 1;");
    assert_eq!(promo, "a = (*p) + 1;");

    // Inverted ULL mask Rule M strips `(uint64_t)` before `& ~0xFFULL`.
    let mask = run("x = ((uint64_t)x & ~0xFFULL);");
    assert!(!mask.contains("(uint64_t)"), "unexpected cast in: {mask}");

    // Compound int assignment strips matching width cast on 32-bit LHS, preserves on 64-bit LHS.
    let u32_assign = run("u = (uint32_t)(a + b);");
    assert_eq!(u32_assign, "u = a + b;");
    let i64_assign = run("i64 = (uint32_t)(a + b);");
    assert!(
        i64_assign.contains("(uint32_t)"),
        "widening assign must preserve zero-extending cast: {i64_assign}"
    );
}

#[test]
fn prev_event_terminates_ex_recognizes_compound_non_returning_regions() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x14,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
    ];
    let zero_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let one_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let ret_ev = |addr: u64, ind: usize| {
        Event::new(
            addr,
            ind,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Control,
                },
            }),
        )
    };
    // Terminating `do { return; } while (0);` (0 breaks)
    let dw_term = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        ret_ev(0x12, 2),
        Event::new(0x14, 1, EventKind::Close(Some(zero_pred.clone()))),
    ];
    assert!(prev_event_terminates_ex(
        &dw_term,
        Some(&exprs),
        dw_term.len()
    ));

    // Non-terminating `do { if (1) break; return; } while (0);` (has unnested break)
    let dw_break = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x11,
            2,
            EventKind::Open(Region::If {
                test: one_pred.clone(),
            }),
        ),
        Event::new(
            0x12,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x13, 2, EventKind::Close(None)),
        ret_ev(0x14, 2),
        Event::new(0x15, 1, EventKind::Close(Some(zero_pred.clone()))),
    ];
    assert!(!prev_event_terminates_ex(
        &dw_break,
        Some(&exprs),
        dw_break.len()
    ));

    // Terminating `while (1) { return; }` vs breakable `while (1) { if (1) break; }`
    let w1_term = vec![
        Event::new(
            0x20,
            1,
            EventKind::Open(Region::While {
                test: one_pred.clone(),
            }),
        ),
        ret_ev(0x22, 2),
        Event::new(0x24, 1, EventKind::Close(None)),
    ];
    assert!(prev_event_terminates_ex(
        &w1_term,
        Some(&exprs),
        w1_term.len()
    ));

    let w1_break = vec![
        Event::new(0x20, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x22,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x24, 1, EventKind::Close(None)),
    ];
    assert!(!prev_event_terminates_ex(
        &w1_break,
        Some(&exprs),
        w1_break.len()
    ));
}

#[test]
fn collapse_single_jump_if_unlocks_if_else_absorb() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "cond_a".into(),
                space: zeus_ir::Space::Temp,
                offset: 1,
                version: 1,
                bits: 1,
            },
            format_override: None,
        },
        HirExpression {
            address: 0x12,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "cond_b".into(),
                space: zeus_ir::Space::Temp,
                offset: 2,
                version: 1,
                bits: 1,
            },
            format_override: None,
        },
    ];
    let pred_a = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let pred_b = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::If { test: pred_a })),
        Event::new(0x12, 2, EventKind::Open(Region::If { test: pred_b })),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(7),
            }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x1a, 1, EventKind::Close(None)),
        Event::new(
            0x1c,
            1,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: Some(0),
                    operands: vec![1],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        ),
        Event::new(
            0x1e,
            1,
            EventKind::Statement(StatementKind::Label { block: 7 }),
        ),
    ];
    assert!(collapse_single_jump_if_to_cond_jump(&mut events));
    let mut invert = |ex: &mut Vec<HirExpression>, addr: u64, p: Predicate| {
        let id = ex.len();
        ex.push(HirExpression {
            address: addr,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::LogicalNot {
                operand: p.expression,
            },
            format_override: None,
        });
        Predicate {
            expression: id,
            comparison: None,
            tree: None,
        }
    };
    assert!(structure_if_else_absorb(
        &mut events,
        &mut exprs,
        &mut invert
    ));
    assert!(events.iter().any(|ev| matches!(ev.kind, EventKind::Else)));
    assert!(!events.iter().any(|ev| matches!(
        ev.kind,
        EventKind::Statement(
            StatementKind::Jump {
                jump: Jump::Block(7)
            } | StatementKind::ConditionalJump {
                jump: Jump::Block(7),
                ..
            }
        )
    )));
}

#[test]
fn if_fallthrough_skips_transparent_dowhile_zero_break_block() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 0 },
        format_override: None,
    }];
    let zero_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Return,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Control,
                },
            }),
        ),
        Event::new(0x18, 1, EventKind::Close(Some(zero_pred))),
        Event::new(
            0x1a,
            1,
            EventKind::Statement(StatementKind::Label { block: 42 }),
        ),
    ];
    assert!(transparent_dowhile_zero_skip_end(&events, &exprs, None, 0) == Some(5));
    assert!(if_fallthrough_reaches_label_or_goto(
        &events,
        Some(&exprs),
        0,
        42,
        true
    ));
}

#[test]
fn hoist_switch_dominant_exit_skips_label_and_handles_cond_break() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 0,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let step_ev = Event::new(
        0x30,
        2,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Copy,
                note: None,
                result: None,
                operands: Vec::new(),
                format_override: Some("p = p + 1;".into()),
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: cond_pred.expression,
                bounds: crate::switches::Bounds {
                    guard: 0x10,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 0,
                    last_case: 7,
                    index_bits: 32,
                    out_of_range_target: 0x180,
                },
            }),
        ),
    ];
    // 4 cases jumping to block_99, 1 conditional break.
    for v in 0..4i64 {
        events.push(Event::new(
            0x14 + v as u64 * 4,
            3,
            EventKind::Open(Region::Case {
                values: vec![v],
                target: 0x14 + v as u64 * 4,
                is_default: false,
            }),
        ));
        events.push(Event::new(
            0x16 + v as u64 * 4,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(99),
            }),
        ));
        events.push(Event::new(0x17 + v as u64 * 4, 3, EventKind::Close(None)));
    }
    events.push(Event::new(
        0x28,
        3,
        EventKind::Open(Region::Case {
            values: vec![4],
            target: 0x28,
            is_default: false,
        }),
    ));
    events.push(Event::new(
        0x2a,
        4,
        EventKind::Statement(StatementKind::ConditionalJump {
            test: cond_pred,
            jump: Jump::Break,
        }),
    ));
    events.push(Event::new(
        0x2b,
        4,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Block(99),
        }),
    ));
    events.push(Event::new(0x2c, 3, EventKind::Close(None)));
    events.push(Event::new(0x2e, 2, EventKind::Close(None))); // end switch
    events.push(step_ev);
    events.push(Event::new(
        0x32,
        2,
        EventKind::Statement(StatementKind::Label { block: 77 }),
    ));
    events.push(Event::new(0x34, 1, EventKind::Close(None))); // end while
    events.push(Event::new(
        0x40,
        1,
        EventKind::Statement(StatementKind::Label { block: 99 }),
    ));
    events.push(Event::new(
        0x42,
        1,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Return,
                note: None,
                result: None,
                operands: Vec::new(),
                format_override: None,
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    ));

    let changed = hoist_switch_dominant_exit_goto(&mut events, &exprs, true);
    assert!(changed);
    let goto_99 = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(99)
                })
            )
        })
        .count();
    assert_eq!(goto_99, 1);
    assert!(events.iter().any(|e| matches!(
        e.kind,
        EventKind::Statement(StatementKind::Label { block: 77 })
    )));
}

#[test]
fn rewrite_dowhile_zero_switch_exit_goto_to_continue() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "x".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 0,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let zero_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let x_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Switch {
                selector: x_pred.expression,
                bounds: crate::switches::Bounds {
                    guard: 0x10,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 0,
                    last_case: 7,
                    index_bits: 32,
                    out_of_range_target: 0x180,
                },
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x14,
                is_default: false,
            }),
        ),
        Event::new(
            0x16,
            4,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(50),
            }),
        ),
        Event::new(0x18, 3, EventKind::Close(None)),
        Event::new(0x1a, 2, EventKind::Close(None)),
        Event::new(0x1c, 1, EventKind::Close(Some(zero_pred))),
        Event::new(
            0x1e,
            1,
            EventKind::Statement(StatementKind::Label { block: 50 }),
        ),
    ];
    assert!(rewrite_loop_header_and_exit_gotos(&mut events, &exprs));
    assert!(matches!(
        events[3].kind,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Continue
        })
    ));
}

#[test]
fn wrap_switch_second_exit_eliminates_duplicate_gotos() {
    let mut exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Variable {
            name: "s".into(),
            space: zeus_ir::Space::Temp,
            offset: 0,
            version: 0,
            bits: 32,
        },
        format_override: None,
    }];
    let s_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let ret = Instruction {
        op: Op::Return,
        note: None,
        result: None,
        operands: Vec::new(),
        format_override: None,
        needs_review: false,
        line_kind: crate::LineKind::Statement,
    };
    let mut events = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::Switch {
                selector: s_pred.expression,
                bounds: crate::switches::Bounds {
                    guard: 0x10,
                    table: 0x200,
                    entry_bytes: 4,
                    first_case: 0,
                    last_case: 7,
                    index_bits: 32,
                    out_of_range_target: 0x180,
                },
            }),
        ),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::Case {
                values: vec![1],
                target: 0x12,
                is_default: false,
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Open(Region::Case {
                values: vec![2],
                target: 0x18,
                is_default: false,
            }),
        ),
        Event::new(
            0x1a,
            3,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(88),
            }),
        ),
        Event::new(0x1c, 2, EventKind::Close(None)),
        Event::new(0x1e, 1, EventKind::Close(None)),
        Event::new(
            0x20,
            1,
            EventKind::Statement(StatementKind::Instruction { instruction: ret }),
        ),
        Event::new(
            0x30,
            1,
            EventKind::Statement(StatementKind::Label { block: 88 }),
        ),
    ];
    assert!(wrap_switch_second_exit_in_do_while_zero(
        &mut events,
        &mut exprs
    ));
    let goto_88 = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(88)
                })
            )
        })
        .count();
    let conts = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue
                })
            )
        })
        .count();
    assert_eq!(goto_88, 0);
    assert_eq!(conts, 2);
}

#[test]
fn inline_single_use_block_handles_nonzero_dowhile_and_goto_fallthrough() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Variable {
            name: "cond".into(),
            space: zeus_ir::Space::Temp,
            offset: 0,
            version: 0,
            bits: 32,
        },
        format_override: None,
    }];
    let cond_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mk_stmt = |addr: u64, ind: usize, txt: &str| {
        Event::new(
            addr,
            ind,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(txt.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    // Case A: non-zero `do { if (cond) goto block_10; ... break; block_10: a = 1; } while (cond);`
    let mut ev_dw = vec![
        Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(10),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Label { block: 10 }),
        ),
        mk_stmt(0x18, 2, "a = 1;"),
        Event::new(0x1a, 1, EventKind::Close(Some(cond_pred))),
    ];
    assert!(inline_single_use_blocks(&mut ev_dw, &exprs));
    assert!(ev_dw.iter().any(|e| matches!(
        e.kind,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Continue
        })
    )));

    // Case B: `goto block_20; block_10: a = 1; block_20:` with caller `goto block_10;`
    let mut ev_ft = vec![
        Event::new(
            0x10,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(10),
            }),
        ),
        Event::new(
            0x12,
            1,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(20),
            }),
        ),
        Event::new(
            0x14,
            1,
            EventKind::Statement(StatementKind::Label { block: 10 }),
        ),
        mk_stmt(0x16, 1, "a = 1;"),
        Event::new(
            0x18,
            1,
            EventKind::Statement(StatementKind::Label { block: 20 }),
        ),
    ];
    assert!(inline_single_use_blocks(&mut ev_ft, &exprs));
    assert!(!ev_ft.iter().any(|e| matches!(
        e.kind,
        EventKind::Statement(StatementKind::Jump {
            jump: Jump::Block(10)
        })
    )));
    assert!(matches!(
        ev_ft[0].kind,
        EventKind::Statement(StatementKind::Instruction { .. })
    ));
}

#[test]
fn hoist_while_one_subcase_2c_skips_transparent_dowhile_zero_and_handles_multi_break() {
    let exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 0,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let zero_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: 2,
        comparison: None,
        tree: None,
    };
    let mk_stmt = |addr: u64, ind: usize, txt: &str| {
        Event::new(
            addr,
            ind,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: None,
                    operands: Vec::new(),
                    format_override: Some(txt.into()),
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        )
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: one_pred })),
        Event::new(
            0x12,
            2,
            EventKind::Open(Region::If {
                test: cond_pred.clone(),
            }),
        ),
        Event::new(
            0x14,
            3,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x16, 2, EventKind::Close(None)),
        Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x1a,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred,
                jump: Jump::Block(99),
            }),
        ),
        Event::new(
            0x1c,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x1e, 1, EventKind::Close(None)), // end while
        mk_stmt(0x20, 1, "x = 1;"),
        Event::new(0x22, 1, EventKind::Open(Region::DoWhile)),
        Event::new(
            0x24,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(
            0x26,
            1,
            EventKind::Statement(StatementKind::Label { block: 55 }),
        ),
        mk_stmt(0x28, 2, "y = 2;"),
        Event::new(0x2a, 1, EventKind::Close(Some(zero_pred))),
        Event::new(
            0x2c,
            1,
            EventKind::Statement(StatementKind::Label { block: 99 }),
        ),
    ];
    assert!(hoist_while_one_dominant_exit_goto(&mut events, &exprs));
    let goto_99 = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(99)
                    } | StatementKind::ConditionalJump {
                        jump: Jump::Block(99),
                        ..
                    }
                )
            )
        })
        .count();
    assert_eq!(goto_99, 0);
}

#[test]
fn normalize_bottom_tested_while_handles_cond_continue_break_without_inner_continue() {
    let mut exprs = vec![
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        },
        HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::Variable {
                name: "cond".into(),
                space: zeus_ir::Space::Temp,
                offset: 0,
                version: 0,
                bits: 32,
            },
            format_override: None,
        },
    ];
    let one_pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let cond_pred = Predicate {
        expression: 1,
        comparison: None,
        tree: None,
    };
    let body_stmt = Event::new(
        0x12,
        2,
        EventKind::Statement(StatementKind::Instruction {
            instruction: Instruction {
                op: Op::Copy,
                note: None,
                result: None,
                operands: Vec::new(),
                format_override: Some("x = x + 1;".into()),
                needs_review: false,
                line_kind: crate::LineKind::Statement,
            },
        }),
    );
    let mut invert = |_: &mut Vec<HirExpression>, _: u64, p: Predicate| p;

    // Clean body (no unnested continue): converts to `do { body; } while (cond);`.
    let mut ev_ok = vec![
        Event::new(
            0x10,
            1,
            EventKind::Open(Region::While {
                test: one_pred.clone(),
            }),
        ),
        body_stmt.clone(),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred.clone(),
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x18, 1, EventKind::Close(None)),
    ];
    assert!(normalize_bottom_tested_while(
        &mut ev_ok,
        &mut exprs,
        &mut invert
    ));
    assert!(matches!(ev_ok[0].kind, EventKind::Open(Region::DoWhile)));
    assert!(matches!(
        &ev_ok[ev_ok.len() - 1].kind,
        EventKind::Close(Some(p)) if p.expression == 1
    ));

    // Body WITH an unnested continue: MUST NOT convert!
    let mut ev_bad = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: one_pred })),
        body_stmt,
        Event::new(
            0x13,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::ConditionalJump {
                test: cond_pred,
                jump: Jump::Continue,
            }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x18, 1, EventKind::Close(None)),
    ];
    assert!(!normalize_bottom_tested_while(
        &mut ev_bad,
        &mut exprs,
        &mut invert
    ));
}

#[test]
fn duplicate_trivial_tail_inlines_same_scope_break() {
    let exprs = vec![HirExpression {
        address: 0x10,
        ty: TypeFact::Concrete(TypeKind::Bool),
        kind: ExpressionKind::Constant { value: 1 },
        format_override: None,
    }];
    let pred = Predicate {
        expression: 0,
        comparison: None,
        tree: None,
    };
    let mut events = vec![
        Event::new(0x10, 1, EventKind::Open(Region::While { test: pred })),
        Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(9),
            }),
        ),
        Event::new(
            0x14,
            2,
            EventKind::Statement(StatementKind::Label { block: 9 }),
        ),
        Event::new(
            0x16,
            2,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
        ),
        Event::new(0x18, 1, EventKind::Close(None)),
    ];
    assert!(duplicate_trivial_tails(&mut events, &exprs));
    assert!(
        events
            .iter()
            .all(|e| e.goto().is_none() && e.label().is_none())
    );
}
