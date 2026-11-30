//! Source-mapped high-level control flow with a typed expression arena.

mod cleanup;

use crate::{Line, LineKind};
use serde::Serialize;
use std::ops::Range;
use zeus_ir::{Op, Space};
use zeus_types::TypeFact;

pub(crate) use cleanup::cleanup_control_flow;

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
    WindowsAbnormalTermination,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct Predicate {
    pub expression: ExprId,
    pub text: String,
    #[serde(skip)]
    pub(crate) comparison: Option<Comparison>,
}

#[derive(Clone, Debug)]
pub(crate) struct Comparison {
    pub left: String,
    pub right: String,
    pub symbol: &'static str,
    pub signed: bool,
    pub width: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum Jump {
    Block(usize),
    Address(u64),
    Break,
    Continue,
}

impl Jump {
    fn text(self) -> String {
        match self {
            Self::Block(id) => format!("goto block_{};", id + 1),
            Self::Address(address) => format!("goto 0x{address:X};"),
            Self::Break => "break;".into(),
            Self::Continue => "continue;".into(),
        }
    }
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
        init: String,
        test: Predicate,
        step: String,
    },
    DoWhile,
    Switch {
        selector: ExprId,
        text: String,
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

impl Region {
    fn text(&self) -> String {
        match self {
            Self::If { test } => format!("if ({}) {{", test.text),
            Self::While { test } => format!("while ({}) {{", test.text),
            Self::For { init, test, step } => format!("for ({init}; {}; {step}) {{", test.text),
            Self::DoWhile => "do {".into(),
            Self::Switch { text, .. } => format!("switch ({text}) {{"),
            Self::Case {
                values, is_default, ..
            } => {
                let mut labels: Vec<_> = values
                    .iter()
                    .map(|value| format!("case {value}:"))
                    .collect();
                if *is_default {
                    labels.push("default:".into());
                }
                format!("{} {{", labels.join(" "))
            }
            Self::Try { .. } => "try {".into(),
            Self::Catch { type_name, .. } => {
                format!("catch ({}) {{", type_name.as_deref().unwrap_or("..."))
            }
            Self::ItaniumCleanup { .. } => "cleanup {".into(),
            Self::WindowsTry { .. } => "__try {".into(),
            Self::WindowsExcept { filter, .. } => match filter {
                Some(address) => format!("__except (filter_at(0x{address:X})) {{"),
                None => "__except (1) {".into(),
            },
            Self::WindowsFinally { .. } => "__finally {".into(),
            Self::WindowsCppTry { .. } => "try {".into(),
            Self::WindowsCppCatch {
                type_name,
                type_descriptor,
                adjectives,
                ..
            } => {
                let mut binding = match (type_name, type_descriptor) {
                    (Some(name), _) => name.clone(),
                    (None, Some(address)) => format!("type_at(0x{address:X})"),
                    (None, None) => return "catch (...) {".into(),
                };
                if adjectives & 8 != 0 {
                    binding.push_str(" &");
                }
                format!("catch ({binding}) {{")
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Instruction {
    pub op: Op,
    pub note: Option<String>,
    pub result: Option<ExprId>,
    pub operands: Vec<ExprId>,
    pub text: String,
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
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StatementKind {
    Declaration {
        name: String,
        c_type: String,
        text: String,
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

impl WindowsCppContinuation {
    fn text(&self) -> String {
        let addresses: Vec<_> = match self {
            Self::FromMetadata(addresses) => addresses.iter().copied().flatten().collect(),
            Self::FromFunclet(addresses) => addresses.clone(),
            Self::Unresolved => return String::new(),
        };
        let targets = addresses
            .iter()
            .map(|address| format!("0x{address:X}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" /* resumes at {targets} */")
    }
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
        enum Task {
            Visit(StatementId),
            Line(Line),
        }
        let mut pending: Vec<_> = self.body.iter().rev().copied().map(Task::Visit).collect();
        let mut lines = Vec::new();
        while let Some(task) = pending.pop() {
            let id = match task {
                Task::Line(line) => {
                    lines.push(line);
                    continue;
                }
                Task::Visit(id) => id,
            };
            let statement = &self.statements[id];
            let line = |address, text: String, kind, stmt_id: Option<usize>| {
                let (rendered_text, mut tokens) = crate::tokens::apply_display_overrides_to_line(
                    &text, address, kind, tok_ctx, display,
                );
                crate::tokens::enrich_tokens_from_hir(&mut tokens, stmt_id, address, self, tok_ctx);
                Line {
                    address,
                    indent: statement.indent,
                    text: rendered_text,
                    kind,
                    tokens,
                }
            };
            let (text, kind) = match &statement.kind {
                StatementKind::Declaration { text, .. } => (text.clone(), LineKind::Statement),
                StatementKind::Instruction { instruction } => {
                    (instruction.text.clone(), instruction.line_kind)
                }
                StatementKind::Label { block } => {
                    (format!("block_{}:", block + 1), LineKind::Block)
                }
                StatementKind::Jump { jump } => (jump.text(), LineKind::Control),
                StatementKind::ConditionalJump { test, jump } => (
                    format!("if ({}) {}", test.text, jump.text()),
                    LineKind::Control,
                ),
                StatementKind::WindowsSehTransfer { filter, target, .. } => (
                    filter.map_or_else(
                        || format!("/* Win64 SEH dispatch can enter 0x{target:X} */"),
                        |filter| {
                            format!("/* Win64 SEH filter at 0x{filter:X} can enter 0x{target:X} */")
                        },
                    ),
                    LineKind::Control,
                ),
                StatementKind::WindowsCppFunclet {
                    target,
                    continuation,
                } => (
                    format!(
                        "resume_via_catch_funclet(0x{target:X});{}",
                        continuation.text()
                    ),
                    LineKind::Control,
                ),
                StatementKind::WindowsCppCleanup {
                    target,
                    state,
                    next_state,
                    ..
                } => (
                    format!("/* unwind state {state} to {next_state} through 0x{target:X} */"),
                    LineKind::Control,
                ),
                StatementKind::Region {
                    header,
                    body,
                    alternative,
                    end_address,
                    post_test,
                } => {
                    let end = post_test
                        .as_ref()
                        .map_or_else(|| "}".into(), |test| format!("}} while ({});", test.text));
                    pending.push(Task::Line(line(
                        *end_address,
                        end,
                        LineKind::Control,
                        Some(id),
                    )));
                    if let Some(alternative) = alternative {
                        pending.extend(alternative.body.iter().rev().copied().map(Task::Visit));
                        pending.push(Task::Line(line(
                            alternative.address,
                            "} else {".into(),
                            LineKind::Control,
                            Some(id),
                        )));
                    }
                    pending.extend(body.iter().rev().copied().map(Task::Visit));
                    (header.text(), LineKind::Control)
                }
            };
            lines.push(line(statement.address, text, kind, Some(id)));
        }
        lines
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
    fn compact_expressions(&mut self) {
        let mut live = vec![false; self.expressions.len()];
        for statement in &mut self.statements {
            statement.kind.visit_expressions(|id| live[*id] = true);
        }
        for index in (0..live.len()).rev() {
            if live[index] {
                self.expressions[index]
                    .kind
                    .visit_inputs(|id| live[*id] = true);
            }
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
            expression.kind.visit_inputs(|id| *id = remap[*id]);
        }
        for statement in &mut self.statements {
            statement.kind.visit_expressions(|id| *id = remap[*id]);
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
            Self::ConditionalJump { test, .. } => visit(&mut test.expression),
            Self::Region {
                header, post_test, ..
            } => {
                match header {
                    Region::If { test } | Region::While { test } | Region::For { test, .. } => {
                        visit(&mut test.expression)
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
                    visit(&mut test.expression);
                }
            }
            _ => {}
        }
    }
}

impl ExpressionKind {
    fn visit_inputs(&mut self, mut visit: impl FnMut(&mut ExprId)) {
        match self {
            Self::Operation { operands, .. } => operands.iter_mut().for_each(visit),
            Self::LogicalNot { operand } => visit(operand),
            Self::LogicalAnd { left, right } | Self::LogicalOr { left, right } => {
                visit(left);
                visit(right);
            }
            _ => {}
        }
    }
}
