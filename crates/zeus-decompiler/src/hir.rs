#![forbid(unsafe_code)]
//! Source-mapped high-level control flow with a typed expression arena.

pub mod c_backend;
pub(crate) mod cleanup;
pub mod printer;

use crate::{Line, LineKind};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use zeus_ir::{Op, Space};
use zeus_types::TypeFact;

pub(crate) use cleanup::{cleanup_control_flow, cleanup_control_flow_bounded};

pub type ExprId = usize;
pub type StatementId = usize;

#[derive(Clone, Debug, Serialize)]
pub struct HirFunction {
    pub name: String,
    pub address: u64,
    pub parameters: Vec<HirParameter>,
    pub return_type: TypeFact,
    pub declared_signature: bool,
    pub parameter_order: ParameterOrder,
    pub return_evidence: ReturnEvidence,
    pub aggregate_layouts: Vec<crate::aggregates::AggregateLayout>,
    #[serde(skip)]
    pub(crate) stack_var_offsets: BTreeMap<String, i64>,
    pub body: Vec<StatementId>,
    pub statements: Vec<HirStatement>,
    pub expressions: Vec<HirExpression>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterOrder {
    Declared,
    RegisterOrder,
    UnresolvedBetweenBanks,
    UnresolvedVfpOrder,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReturnEvidence {
    Declared,
    DebugPrototype,
    DebugVoid,
    VoidTailCall,
    CallerUse {
        register: String,
        call_sites: Vec<u64>,
    },
    VfpResult {
        registers: Vec<String>,
        call_sites: Vec<u64>,
    },
    RegisterPair {
        registers: [String; 2],
        call_sites: Vec<u64>,
        tail_callees: Vec<u64>,
    },
    CallerStorage {
        register: String,
        minimum_bytes: u64,
        call_sites: Vec<u64>,
    },
    CallerDiscard {
        register: String,
        call_sites: Vec<u64>,
    },
    RegisterDefinition {
        register: String,
    },
    Unresolved {
        register: Option<String>,
    },
    NoReachableReturn,
}

#[derive(Clone, Debug, Serialize)]
pub struct HirParameter {
    pub name: String,
    pub register: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_offset: Option<i64>,
    pub ty: TypeFact,
}

#[derive(Clone, Debug, Serialize)]
pub struct HirExpression {
    pub address: u64,
    pub ty: TypeFact,
    #[serde(flatten)]
    pub kind: ExpressionKind,
    #[serde(skip)]
    pub format_override: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExpressionKind {
    Constant {
        value: u64,
    },
    Variable {
        name: String,
        space: Space,
        offset: u64,
        version: u32,
        bits: u16,
    },
    Operation {
        op: Op,
        operands: Vec<ExprId>,
        note: Option<String>,
    },
    LogicalNot {
        operand: ExprId,
    },
    LogicalAnd {
        left: ExprId,
        right: ExprId,
    },
    LogicalOr {
        left: ExprId,
        right: ExprId,
    },
    Cast {
        target_type: String,
        operand: ExprId,
    },
    FieldAccess {
        base: ExprId,
        field: String,
        deref: bool,
    },
    ArrayIndex {
        base: ExprId,
        index: ExprId,
    },
    AddrOf {
        operand: ExprId,
    },
    Ternary {
        cond: ExprId,
        then_val: ExprId,
        else_val: ExprId,
    },
    Call {
        target: String,
        args: Vec<ExprId>,
    },
    Symbol {
        name: String,
        address: u64,
    },
    StringLiteral {
        value: String,
    },
    WindowsAbnormalTermination,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Predicate {
    pub expression: ExprId,
    #[serde(skip)]
    pub(crate) comparison: Option<Comparison>,
    #[serde(skip)]
    pub(crate) tree: Option<PredicateTree>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PredicateTree {
    And(Vec<Predicate>),
    Or(Vec<Predicate>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Comparison {
    pub left: ExprId,
    pub right: ExprId,
    pub symbol: &'static str,
    pub signed: bool,
    pub width: u16,
    pub left_unsigned: bool,
    pub right_unsigned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForAssignOp {
    Assign,
    AddAssign,
    SubAssign,
    Nop,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ForClause {
    pub target: ExprId,
    pub op: ForAssignOp,
    pub value: ExprId,
}

impl ForClause {
    fn visit_expressions(&mut self, visit: &mut impl FnMut(&mut ExprId)) {
        if self.op != ForAssignOp::Nop {
            visit(&mut self.target);
            visit(&mut self.value);
        }
    }
}

impl Predicate {
    fn visit_expressions(&mut self, visit: &mut impl FnMut(&mut ExprId)) {
        visit(&mut self.expression);
        if let Some(cmp) = &mut self.comparison {
            visit(&mut cmp.left);
            visit(&mut cmp.right);
        }
        if let Some(tree) = &mut self.tree {
            match tree {
                PredicateTree::And(items) | PredicateTree::Or(items) => {
                    for item in items {
                        item.visit_expressions(visit);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum Jump {
    Block(usize),
    Address(u64),
    Break,
    Continue,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Region {
    If {
        test: Predicate,
    },
    While {
        test: Predicate,
    },
    For {
        init: ForClause,
        test: Predicate,
        step: ForClause,
    },
    DoWhile,
    Switch {
        selector: ExprId,
        bounds: crate::switches::Bounds,
    },
    Case {
        values: Vec<i64>,
        target: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        is_default: bool,
    },
    Try {
        exclusive_end: u64,
    },
    Catch {
        type_name: Option<String>,
        landing_pad: u64,
    },
    ItaniumCleanup {
        landing_pad: u64,
    },
    WindowsTry {
        exclusive_end: u64,
    },
    WindowsExcept {
        filter: Option<u64>,
        landing_pad: u64,
    },
    WindowsFinally {
        landing_pad: u64,
        normal_start: u64,
    },
    WindowsCppTry {
        table: u64,
        version: u8,
        try_low: u32,
        try_high: u32,
        catch_high: u32,
        protected_ranges: Vec<Range<u64>>,
    },
    WindowsCppCatch {
        type_name: Option<String>,
        type_descriptor: Option<u64>,
        adjectives: u32,
        object_offset: Option<i32>,
        landing_pad: u64,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct Instruction {
    pub op: Op,
    pub note: Option<String>,
    pub result: Option<ExprId>,
    pub operands: Vec<ExprId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_override: Option<String>,
    pub needs_review: bool,
    #[serde(skip)]
    pub(crate) line_kind: LineKind,
}

#[derive(Clone, Debug, Serialize)]
pub struct HirStatement {
    pub address: u64,
    /// Presentation indentation, including labels printed at the left margin.
    pub indent: usize,
    #[serde(flatten)]
    pub kind: StatementKind,
}

#[derive(Clone, Debug, Serialize)]
#[allow(clippy::large_enum_variant)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StatementKind {
    Declaration {
        name: String,
        c_type: String,
    },
    Instruction {
        instruction: Instruction,
    },
    Label {
        block: usize,
    },
    Jump {
        jump: Jump,
    },
    ConditionalJump {
        test: Predicate,
        jump: Jump,
    },
    WindowsSehTransfer {
        protected_range: Range<u64>,
        filter: Option<u64>,
        target: u64,
    },
    WindowsCppFunclet {
        target: u64,
        continuation: WindowsCppContinuation,
    },
    WindowsCppCleanup {
        target: u64,
        protected_range: Range<u64>,
        state: u32,
        next_state: i32,
        object_offset: Option<u32>,
        indirect_object: bool,
    },
    Region {
        header: Region,
        body: Vec<StatementId>,
        alternative: Option<Alternative>,
        end_address: u64,
        post_test: Option<Predicate>,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", content = "targets", rename_all = "snake_case")]
pub enum WindowsCppContinuation {
    FromMetadata([Option<u64>; 2]),
    FromFunclet(Vec<u64>),
    Unresolved,
}

#[derive(Clone, Debug, Serialize)]
pub struct Alternative {
    pub address: u64,
    pub body: Vec<StatementId>,
}

#[derive(Clone)]
pub(crate) struct Event {
    pub address: u64,
    pub indent: usize,
    pub kind: EventKind,
}

#[derive(Clone)]
pub(crate) enum EventKind {
    Statement(StatementKind),
    Open(Region),
    Else,
    Close(Option<Predicate>),
}

impl Event {
    pub fn new(address: u64, indent: usize, kind: EventKind) -> Self {
        Self {
            address,
            indent,
            kind,
        }
    }
}

impl HirFunction {
    pub(crate) fn from_events(
        name: String,
        address: u64,
        events: Vec<Event>,
        expressions: Vec<HirExpression>,
    ) -> Result<Self, String> {
        struct OpenRegion {
            address: u64,
            indent: usize,
            header: Region,
            parent: Vec<StatementId>,
            then_body: Option<(Vec<StatementId>, u64)>,
        }

        let mut statements = Vec::new();
        let mut body = Vec::new();
        let mut open: Vec<OpenRegion> = Vec::new();
        for event in events {
            let (address, indent, kind) = match event.kind {
                EventKind::Statement(kind) => (event.address, event.indent, kind),
                EventKind::Open(header) => {
                    open.push(OpenRegion {
                        address: event.address,
                        indent: event.indent,
                        header,
                        parent: std::mem::take(&mut body),
                        then_body: None,
                    });
                    continue;
                }
                EventKind::Else => {
                    let region = open
                        .last_mut()
                        .filter(|scope| {
                            matches!(scope.header, Region::If { .. }) && scope.then_body.is_none()
                        })
                        .ok_or("Unmatched alternative in structured decompilation.")?;
                    region.then_body = Some((std::mem::take(&mut body), event.address));
                    continue;
                }
                EventKind::Close(post_test) => {
                    let region = open
                        .pop()
                        .ok_or("Unmatched scope in structured decompilation.")?;
                    if matches!(region.header, Region::DoWhile) != post_test.is_some() {
                        return Err("A post-test belongs to a do-while region.".into());
                    }
                    let part = std::mem::replace(&mut body, region.parent);
                    let (scope_body, alternative) = match region.then_body {
                        Some((then_body, address)) => (
                            then_body,
                            Some(Alternative {
                                address,
                                body: part,
                            }),
                        ),
                        None => (part, None),
                    };
                    (
                        region.address,
                        region.indent,
                        StatementKind::Region {
                            header: region.header,
                            body: scope_body,
                            alternative,
                            end_address: event.address,
                            post_test,
                        },
                    )
                }
            };
            body.push(statements.len());
            statements.push(HirStatement {
                address,
                indent,
                kind,
            });
        }
        if !open.is_empty() {
            return Err("An open scope remained in structured decompilation.".into());
        }
        let mut function = Self {
            name,
            address,
            body,
            statements,
            expressions,
            parameters: Vec::new(),
            return_type: TypeFact::Unknown,
            declared_signature: false,
            parameter_order: ParameterOrder::RegisterOrder,
            return_evidence: ReturnEvidence::Unresolved { register: None },
            aggregate_layouts: Vec::new(),
            stack_var_offsets: BTreeMap::new(),
        };
        function.compact_expressions();
        Ok(function)
    }

    /// C-like display lines retain the address of each emitted statement and scope boundary.
    pub fn render(&self) -> Vec<Line> {
        let default_ctx = crate::tokens::TokenizeContext::with_builtins();
        let default_display = crate::tokens::DisplayOverrides::default();
        self.render_with_provenance(&default_ctx, &default_display)
    }

    /// Render HIR statements with direct AST provenance (`statement_id`, `expr_id`,
    /// `inferred_type`, `location`, `const_value`) and display overrides (`hide_casts`, const formats).
    pub fn render_with_provenance(
        &self,
        tok_ctx: &crate::tokens::TokenizeContext,
        display: &crate::tokens::DisplayOverrides,
    ) -> Vec<Line> {
        c_backend::render_hir_with_tokens(self, c_backend::CEmitMode::Interactive, tok_ctx, display)
    }

    /// Render HIR statements directly without lexical tokenization or AST token provenance.
    pub fn render_plain(&self) -> Vec<Line> {
        c_backend::render_hir_plain(self, c_backend::CEmitMode::Interactive)
    }

    /// Collect all identifiers referenced in reachable HIR statements/expressions and whether
    /// any reachable statement returns a value (`return <expr>;`), in a single AST pass without rendering.
    pub fn collect_used_idents_and_value_return(&self) -> (HashSet<String>, bool) {
        let (idents, has_val, _) = self.collect_used_idents_value_return_and_exprs();
        (idents, has_val)
    }

    /// Same as [`Self::collect_used_idents_and_value_return`], also returning the reachability
    /// bitmap for `self.expressions`.
    pub fn collect_used_idents_value_return_and_exprs(&self) -> (HashSet<String>, bool, Vec<bool>) {
        fn scan_idents(text: &str, out: &mut HashSet<String>) {
            let bytes = text.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let quote = bytes[i];
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == quote {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let word = &text[start..i];
                    if !out.contains(word) {
                        out.insert(word.to_owned());
                    }
                } else {
                    i += 1;
                }
            }
        }

        fn push_predicate(pred: &Predicate, expr_stack: &mut Vec<ExprId>) {
            if let Some(tree) = &pred.tree {
                let items = match tree {
                    PredicateTree::And(items) | PredicateTree::Or(items) => items,
                };
                if !items.is_empty() {
                    for item in items {
                        push_predicate(item, expr_stack);
                    }
                    return;
                }
            }
            if let Some(cmp) = &pred.comparison {
                expr_stack.push(cmp.left);
                expr_stack.push(cmp.right);
                return;
            }
            expr_stack.push(pred.expression);
        }

        let mut idents = HashSet::new();
        let mut has_value_return = false;
        let mut visited_expr = vec![false; self.expressions.len()];
        let mut expr_stack = Vec::new();

        for (stmt_id, _, _) in self.walk() {
            match &self.statements[stmt_id].kind {
                StatementKind::Declaration { name, c_type } => {
                    scan_idents(name, &mut idents);
                    scan_idents(c_type, &mut idents);
                }
                StatementKind::Instruction { instruction } => {
                    if let Some(ov) = &instruction.format_override {
                        scan_idents(ov, &mut idents);
                        if ov.trim_start().starts_with("return ") && ov.trim() != "return;" {
                            has_value_return = true;
                        }
                    } else if instruction.op == Op::Return {
                        if let Some(&ret_expr) = instruction.operands.first() {
                            has_value_return = true;
                            expr_stack.push(ret_expr);
                        }
                    } else {
                        if instruction.op != Op::Store
                            && let Some(r) = instruction.result
                        {
                            expr_stack.push(r);
                        }
                        expr_stack.extend(instruction.operands.iter().copied());
                    }
                }
                StatementKind::ConditionalJump { test, .. } => {
                    push_predicate(test, &mut expr_stack);
                }
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    match header {
                        Region::If { test } | Region::While { test } => {
                            push_predicate(test, &mut expr_stack);
                        }
                        Region::For { init, test, step } => {
                            if init.op != ForAssignOp::Nop {
                                expr_stack.push(init.target);
                                expr_stack.push(init.value);
                            }
                            push_predicate(test, &mut expr_stack);
                            if step.op != ForAssignOp::Nop {
                                expr_stack.push(step.target);
                                expr_stack.push(step.value);
                            }
                        }
                        Region::Switch { selector, .. } => {
                            expr_stack.push(*selector);
                        }
                        Region::Catch { type_name, .. }
                        | Region::WindowsCppCatch { type_name, .. } => {
                            if let Some(name) = type_name {
                                scan_idents(name, &mut idents);
                            }
                        }
                        _ => {}
                    }
                    if let Some(pt) = post_test {
                        push_predicate(pt, &mut expr_stack);
                    }
                }
                _ => {}
            }
        }

        while let Some(id) = expr_stack.pop() {
            let Some(visited) = visited_expr.get_mut(id) else {
                continue;
            };
            if *visited {
                continue;
            }
            *visited = true;
            let expr = &self.expressions[id];
            if let Some(ov) = &expr.format_override {
                scan_idents(ov, &mut idents);
                continue;
            }
            match &expr.kind {
                ExpressionKind::Variable { name, .. } => {
                    scan_idents(name, &mut idents);
                }
                ExpressionKind::Symbol { name, .. } => {
                    let clean = crate::identifier(name);
                    scan_idents(&clean, &mut idents);
                }
                ExpressionKind::Cast {
                    target_type,
                    operand,
                } => {
                    scan_idents(target_type, &mut idents);
                    expr_stack.push(*operand);
                }
                ExpressionKind::FieldAccess { base, field, .. } => {
                    scan_idents(field, &mut idents);
                    expr_stack.push(*base);
                }
                ExpressionKind::ArrayIndex { base, index } => {
                    expr_stack.push(*base);
                    expr_stack.push(*index);
                }
                ExpressionKind::AddrOf { operand } | ExpressionKind::LogicalNot { operand } => {
                    expr_stack.push(*operand);
                }
                ExpressionKind::LogicalAnd { left, right }
                | ExpressionKind::LogicalOr { left, right } => {
                    expr_stack.push(*left);
                    expr_stack.push(*right);
                }
                ExpressionKind::Ternary {
                    cond,
                    then_val,
                    else_val,
                } => {
                    expr_stack.push(*cond);
                    expr_stack.push(*then_val);
                    expr_stack.push(*else_val);
                }
                ExpressionKind::Call { target, args } => {
                    if target.contains("@plt") || target.starts_with('"') {
                        scan_idents(&crate::identifier(target.trim_matches('"')), &mut idents);
                    } else if target.contains("->") || target.contains('.') {
                        scan_idents(target, &mut idents);
                    } else {
                        scan_idents(&crate::identifier(target), &mut idents);
                    }
                    expr_stack.extend(args.iter().copied());
                }
                ExpressionKind::Operation { operands, .. } => {
                    expr_stack.extend(operands.iter().copied());
                }
                ExpressionKind::Constant { .. }
                | ExpressionKind::StringLiteral { .. }
                | ExpressionKind::WindowsAbnormalTermination
                | ExpressionKind::Unknown => {}
            }
        }

        (idents, has_value_return, visited_expr)
    }

    /// Visit the tree in presentation order with each node's parent and alternative-arm flag.
    pub fn walk(&self) -> impl Iterator<Item = (StatementId, Option<StatementId>, bool)> + '_ {
        let mut pending: Vec<_> = self
            .body
            .iter()
            .rev()
            .map(|&id| (id, None, false))
            .collect();
        std::iter::from_fn(move || {
            let (id, parent, alternative_arm) = pending.pop()?;
            if let StatementKind::Region {
                body, alternative, ..
            } = &self.statements[id].kind
            {
                if let Some(alternative) = alternative {
                    pending.extend(
                        alternative
                            .body
                            .iter()
                            .rev()
                            .map(|&child| (child, Some(id), true)),
                    );
                }
                pending.extend(body.iter().rev().map(|&child| (child, Some(id), false)));
            }
            Some((id, parent, alternative_arm))
        })
    }

    /// Drop expressions built for dead or suppressed instructions and rebase every reference.
    pub(crate) fn compact_expressions(&mut self) {
        let mut live = vec![false; self.expressions.len()];
        let mut worklist: Vec<ExprId> = Vec::new();
        for statement in &mut self.statements {
            statement.kind.visit_expressions(|id| {
                if *id < live.len() && !live[*id] {
                    live[*id] = true;
                    worklist.push(*id);
                }
            });
        }
        while let Some(index) = worklist.pop() {
            self.expressions[index].kind.visit_inputs(|id| {
                if *id < live.len() && !live[*id] {
                    live[*id] = true;
                    worklist.push(*id);
                }
            });
        }
        let mut remap = vec![0; live.len()];
        let mut next = 0;
        for (i, used) in live.iter().copied().enumerate() {
            if used {
                remap[i] = next;
                next += 1;
            }
        }
        let mut position = 0;
        self.expressions.retain(|_| {
            let used = live[position];
            position += 1;
            used
        });
        for expression in &mut self.expressions {
            expression.kind.visit_inputs(|id| {
                if *id < remap.len() {
                    *id = remap[*id];
                }
            });
        }
        for statement in &mut self.statements {
            statement.kind.visit_expressions(|id| {
                if *id < remap.len() {
                    *id = remap[*id];
                }
            });
        }
    }
}

impl StatementKind {
    fn visit_expressions(&mut self, mut visit: impl FnMut(&mut ExprId)) {
        match self {
            Self::Instruction { instruction } => {
                instruction.result.iter_mut().for_each(&mut visit);
                instruction.operands.iter_mut().for_each(visit);
            }
            Self::ConditionalJump { test, .. } => test.visit_expressions(&mut visit),
            Self::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } => {
                        test.visit_expressions(&mut visit);
                    }
                    Region::For { init, test, step } => {
                        init.visit_expressions(&mut visit);
                        test.visit_expressions(&mut visit);
                        step.visit_expressions(&mut visit);
                    }
                    Region::Switch { selector, .. } => visit(selector),
                    Region::DoWhile
                    | Region::Case { .. }
                    | Region::Try { .. }
                    | Region::Catch { .. }
                    | Region::ItaniumCleanup { .. }
                    | Region::WindowsTry { .. }
                    | Region::WindowsExcept { .. }
                    | Region::WindowsFinally { .. }
                    | Region::WindowsCppTry { .. }
                    | Region::WindowsCppCatch { .. } => {}
                }
                if let Some(test) = post_test {
                    test.visit_expressions(&mut visit);
                }
            }
            _ => {}
        }
    }
}

impl ExpressionKind {
    fn visit_inputs(&mut self, mut visit: impl FnMut(&mut ExprId)) {
        match self {
            Self::Operation { operands, .. } | Self::Call { args: operands, .. } => {
                operands.iter_mut().for_each(visit)
            }
            Self::LogicalNot { operand }
            | Self::Cast { operand, .. }
            | Self::FieldAccess { base: operand, .. }
            | Self::AddrOf { operand } => visit(operand),
            Self::LogicalAnd { left, right }
            | Self::LogicalOr { left, right }
            | Self::ArrayIndex {
                base: left,
                index: right,
            } => {
                visit(left);
                visit(right);
            }
            Self::Ternary {
                cond,
                then_val,
                else_val,
            } => {
                visit(cond);
                visit(then_val);
                visit(else_val);
            }
            _ => {}
        }
    }
}
