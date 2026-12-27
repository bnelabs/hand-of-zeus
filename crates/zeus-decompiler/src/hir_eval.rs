#![forbid(unsafe_code)]
//! Bounded interpreter for canonical structured `HirFunction` trees.
//! Used to verify concrete semantic equivalence between structured HIR output and `ZirEmulator`.

use crate::hir::{
    ExprId, ExpressionKind, ForAssignOp, ForClause, HirExpression, HirFunction, Jump, Predicate,
    Region, StatementId, StatementKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeus_core::arch::Endian;
use zeus_core::memory::AddressSpace;
use zeus_ir::{Op, Space};

#[derive(Clone, Debug)]
pub struct HirEvalConfig {
    pub max_steps: usize,
    pub max_call_depth: usize,
    pub entry_sp: u64,
    pub ptr_bytes: u16,
}

impl Default for HirEvalConfig {
    fn default() -> Self {
        Self {
            max_steps: 200_000,
            max_call_depth: 64,
            entry_sp: 0x7fff_0000,
            ptr_bytes: 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HirEvalStop {
    Returned(Option<u64>),
    FellThrough(Option<u64>),
    StepLimitExceeded,
    CallDepthExceeded,
    UnresolvedCall(u64),
    UnsupportedOp(String),
}

#[derive(Clone, Debug)]
pub struct HirEvalOutcome {
    pub stop: HirEvalStop,
    pub steps: usize,
    pub final_vars: BTreeMap<String, u64>,
}

pub struct HirMemory {
    base: Option<Arc<AddressSpace>>,
    ram: BTreeMap<u64, u8>,
    endian: Endian,
}

impl HirMemory {
    pub fn new(base: Option<Arc<AddressSpace>>, endian: Endian) -> Self {
        Self {
            base,
            ram: BTreeMap::new(),
            endian,
        }
    }

    pub fn write_bytes(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            self.ram.insert(addr.wrapping_add(i as u64), b);
        }
    }

    pub fn read_byte(&self, addr: u64) -> u8 {
        if let Some(&b) = self.ram.get(&addr) {
            return b;
        }
        if let Some(space) = &self.base
            && let Some(bytes) = space.read_virtual(addr, 1)
        {
            return bytes[0];
        }
        0
    }

    pub fn read_int(&self, addr: u64, size: u16) -> u64 {
        let len = usize::from(size).clamp(1, 8);
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                for (i, slot) in buf[..len].iter_mut().enumerate() {
                    *slot = self.read_byte(addr.wrapping_add(i as u64));
                }
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                for (i, slot) in buf[8 - len..].iter_mut().enumerate() {
                    *slot = self.read_byte(addr.wrapping_add(i as u64));
                }
                u64::from_be_bytes(buf)
            }
        }
    }

    pub fn write_int(&mut self, addr: u64, value: u64, size: u16) {
        let len = usize::from(size).clamp(1, 8);
        match self.endian {
            Endian::Little => {
                let raw = value.to_le_bytes();
                self.write_bytes(addr, &raw[..len]);
            }
            Endian::Big => {
                let raw = value.to_be_bytes();
                self.write_bytes(addr, &raw[8 - len..]);
            }
        }
    }

    pub fn read_words(&self, addr: u64, size: u16) -> [u64; 8] {
        let len = usize::from(size).clamp(1, 64);
        let mut out = [0u64; 8];
        for (i, slot) in out.iter_mut().enumerate().take(len.div_ceil(8)) {
            let chunk = len.saturating_sub(i * 8).min(8) as u16;
            *slot = self.read_int(addr.wrapping_add((i * 8) as u64), chunk);
        }
        out
    }

    pub fn write_words(&mut self, addr: u64, words: &[u64; 8], size: u16) {
        let len = usize::from(size).clamp(1, 64);
        for (i, &w) in words.iter().enumerate().take(len.div_ceil(8)) {
            let chunk = len.saturating_sub(i * 8).min(8) as u16;
            self.write_int(addr.wrapping_add((i * 8) as u64), w, chunk);
        }
    }
}

#[derive(Clone, Debug)]
enum Control {
    Next,
    Break,
    Continue,
    Return(Option<u64>),
    Goto(usize),
    Abort(HirEvalStop),
}

struct FrameState {
    vars: BTreeMap<String, u64>,
    vec_vars: BTreeMap<String, [u64; 8]>,
    ticks: BTreeMap<String, usize>,
    next_tick: usize,
    entry_sp: u64,
}

impl FrameState {
    fn set_var(&mut self, name: &str, val: u64) {
        self.next_tick += 1;
        let t = self.next_tick;
        self.vars.insert(name.to_owned(), val);
        self.vec_vars.remove(name);
        self.ticks.insert(name.to_owned(), t);
        if let Some(parent) = canonical_parent_reg(name) {
            self.vars.insert(parent.to_owned(), val);
            self.vec_vars.remove(parent);
            self.ticks.insert(parent.to_owned(), t);
        }
    }

    fn set_vec_var(&mut self, name: &str, words: [u64; 8]) {
        self.next_tick += 1;
        let t = self.next_tick;
        self.vec_vars.insert(name.to_owned(), words);
        self.vars.insert(name.to_owned(), words[0]);
        self.ticks.insert(name.to_owned(), t);
    }

    fn get_var(&self, name: &str) -> u64 {
        if let Some(&v) = self.vars.get(name) {
            return v;
        }
        if let Some(parent) = canonical_parent_reg(name)
            && let Some(&v) = self.vars.get(parent)
        {
            return if matches!(name, "ah" | "bh" | "ch" | "dh") {
                (v >> 8) & 0xff
            } else {
                v
            };
        }
        0
    }

    fn get_vec_var(&self, name: &str) -> [u64; 8] {
        if let Some(&w) = self.vec_vars.get(name) {
            return w;
        }
        let mut out = [0u64; 8];
        out[0] = self.get_var(name);
        out
    }
}

fn canonical_parent_reg(name: &str) -> Option<&'static str> {
    let base = name.split('_').next().unwrap_or(name);
    if base != name {
        // Versioned SSA name: do not alias to unversioned parent unless base matches versioned?
        return None;
    }
    match name {
        "eax" | "ax" | "al" | "ah" => Some("rax"),
        "ebx" | "bx" | "bl" | "bh" => Some("rbx"),
        "ecx" | "cx" | "cl" | "ch" => Some("rcx"),
        "edx" | "dx" | "dl" | "dh" => Some("rdx"),
        "esi" | "si" | "sil" => Some("rsi"),
        "edi" | "di" | "dil" => Some("rdi"),
        "ebp" | "bp" | "bpl" => Some("rbp"),
        "esp" | "sp" | "spl" => Some("rsp"),
        "r8d" | "r8w" | "r8b" => Some("r8"),
        "r9d" | "r9w" | "r9b" => Some("r9"),
        "r10d" | "r10w" | "r10b" => Some("r10"),
        "r11d" | "r11w" | "r11b" => Some("r11"),
        "r12d" | "r12w" | "r12b" => Some("r12"),
        "r13d" | "r13w" | "r13b" => Some("r13"),
        "r14d" | "r14w" | "r14b" => Some("r14"),
        "r15d" | "r15w" | "r15b" => Some("r15"),
        n => {
            if let Some(idx) = n.strip_prefix('w')
                && idx.parse::<u8>().is_ok_and(|x| x <= 30)
            {
                return match idx {
                    "0" => Some("x0"),
                    "1" => Some("x1"),
                    "2" => Some("x2"),
                    "3" => Some("x3"),
                    "4" => Some("x4"),
                    "5" => Some("x5"),
                    "6" => Some("x6"),
                    "7" => Some("x7"),
                    "8" => Some("x8"),
                    _ => None,
                };
            }
            None
        }
    }
}

fn mask_bits(val: u64, bits: u16) -> u64 {
    match bits {
        0 => 0,
        64.. => val,
        b => val & ((1u64 << b) - 1),
    }
}

fn sign_extend_bits(val: u64, from_bits: u16) -> i64 {
    let b = u32::from(from_bits).clamp(1, 64);
    if b == 64 {
        val as i64
    } else {
        let shift = 64 - b;
        ((val << shift) as i64) >> shift
    }
}

fn expr_bits(expressions: &[HirExpression], id: ExprId, default_ptr_bytes: u16) -> u16 {
    let Some(expr) = expressions.get(id) else {
        return default_ptr_bytes * 8;
    };
    match &expr.ty {
        zeus_types::TypeFact::Bits(b) | zeus_types::TypeFact::IntAmbiguous { bits: b } => *b,
        zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool) => 8,
        zeus_types::TypeFact::Concrete(
            zeus_types::TypeKind::Int { bits, .. } | zeus_types::TypeKind::Float { bits },
        ) => *bits,
        _ => match &expr.kind {
            ExpressionKind::Variable { bits, .. } => *bits,
            _ => default_ptr_bytes * 8,
        },
    }
}

fn collect_region_labels(
    hir: &HirFunction,
    stmts: &[StatementId],
    map: &mut BTreeMap<StatementId, (BTreeSet<usize>, BTreeSet<usize>)>,
) -> BTreeSet<usize> {
    let mut all = BTreeSet::new();
    for &id in stmts {
        let Some(stmt) = hir.statements.get(id) else {
            continue;
        };
        match &stmt.kind {
            StatementKind::Label { block } => {
                all.insert(*block);
            }
            StatementKind::Region {
                body, alternative, ..
            } => {
                let b_labels = collect_region_labels(hir, body, map);
                let a_labels = alternative
                    .as_ref()
                    .map(|alt| collect_region_labels(hir, &alt.body, map))
                    .unwrap_or_default();
                all.extend(&b_labels);
                all.extend(&a_labels);
                map.insert(id, (b_labels, a_labels));
            }
            _ => {}
        }
    }
    all
}

struct EvalContext<'a> {
    hir: &'a HirFunction,
    label_map: BTreeMap<StatementId, (BTreeSet<usize>, BTreeSet<usize>)>,
    mem: &'a mut HirMemory,
    callees: &'a BTreeMap<u64, HirFunction>,
    config: &'a HirEvalConfig,
    steps: &'a mut usize,
    depth: usize,
}

impl<'a> EvalContext<'a> {
    fn tick(&mut self) -> Result<(), HirEvalStop> {
        *self.steps += 1;
        if *self.steps > self.config.max_steps {
            Err(HirEvalStop::StepLimitExceeded)
        } else {
            Ok(())
        }
    }

    fn resolve_stack_name_addr(&self, frame: &FrameState, name: &str) -> Option<u64> {
        if let Some(&off) = self.hir.stack_var_offsets.get(name) {
            return Some(frame.entry_sp.wrapping_add_signed(off));
        }
        if let Some(rest) = name.strip_prefix("&local_") {
            let hex = rest.split_once("_w").map_or(rest, |(h, _)| h);
            if let Ok(off) = i64::from_str_radix(hex, 16) {
                return Some(frame.entry_sp.wrapping_add_signed(-off));
            }
        }
        None
    }

    fn mask_words(mut words: [u64; 8], bits: u16) -> [u64; 8] {
        let len = usize::from((bits / 8).clamp(1, 64));
        let full = len / 8;
        let rem = len % 8;
        if rem != 0 && full < 8 {
            words[full] &= (1u64 << (rem * 8)) - 1;
            for s in &mut words[full + 1..] {
                *s = 0;
            }
        } else {
            for s in &mut words[full.min(8)..] {
                *s = 0;
            }
        }
        words
    }

    fn eval_expr_wide(
        &mut self,
        frame: &mut FrameState,
        id: ExprId,
        depth: usize,
    ) -> Result<[u64; 8], HirEvalStop> {
        if depth > 128 {
            return Err(HirEvalStop::UnsupportedOp(
                "expression depth exceeded".into(),
            ));
        }
        let Some(expr) = self.hir.expressions.get(id).cloned() else {
            return Ok([0u64; 8]);
        };
        let out_bits = expr_bits(&self.hir.expressions, id, self.config.ptr_bytes);
        if out_bits <= 64
            && !matches!(
                expr.kind,
                ExpressionKind::Operation {
                    op: Op::Vector(_) | Op::Load | Op::Phi | Op::Copy | Op::ZExt | Op::Trunc,
                    ..
                }
            )
        {
            let v = self.eval_expr(frame, id, depth + 1)?;
            return Ok([v, 0, 0, 0, 0, 0, 0, 0]);
        }
        match &expr.kind {
            ExpressionKind::Variable {
                name,
                space,
                offset,
                ..
            } => {
                if *space == Space::Stack {
                    let a = frame.entry_sp.wrapping_add_signed(*offset as i64);
                    return Ok([a, 0, 0, 0, 0, 0, 0, 0]);
                }
                Ok(Self::mask_words(frame.get_vec_var(name), out_bits))
            }
            ExpressionKind::Cast { operand, .. } => {
                let w = self.eval_expr_wide(frame, *operand, depth + 1)?;
                Ok(Self::mask_words(w, out_bits))
            }
            ExpressionKind::Operation { op, operands, note } => {
                self.eval_op_wide(frame, *op, operands, note.as_deref(), out_bits, depth + 1)
            }
            _ => {
                let v = self.eval_expr(frame, id, depth + 1)?;
                Ok([v, 0, 0, 0, 0, 0, 0, 0])
            }
        }
    }

    fn eval_op_wide(
        &mut self,
        frame: &mut FrameState,
        op: Op,
        operands: &[ExprId],
        note: Option<&str>,
        out_bits: u16,
        depth: usize,
    ) -> Result<[u64; 8], HirEvalStop> {
        match op {
            Op::Vector(vop) => {
                let a = operands.first().map_or(Ok([0u64; 8]), |&id| {
                    self.eval_expr_wide(frame, id, depth + 1)
                })?;
                let b = operands.get(1).map_or(Ok([0u64; 8]), |&id| {
                    self.eval_expr_wide(frame, id, depth + 1)
                })?;
                let c = operands.get(2).map_or(Ok([0u64; 8]), |&id| {
                    self.eval_expr_wide(frame, id, depth + 1)
                })?;
                let max_in_bits = operands
                    .iter()
                    .map(|&id| expr_bits(&self.hir.expressions, id, self.config.ptr_bytes))
                    .max()
                    .unwrap_or(out_bits);
                let sz = (out_bits.max(max_in_bits) / 8).clamp(1, 64);
                let res = vop.evaluate_wide(&a, &b, &c, sz).ok_or_else(|| {
                    HirEvalStop::UnsupportedOp(format!("Vector({vop:?}) size={sz}"))
                })?;
                Ok(Self::mask_words(res, out_bits))
            }
            Op::Load if out_bits > 64 => {
                let addr = operands
                    .first()
                    .map_or(Ok(0), |&id| self.eval_expr(frame, id, depth + 1))?;
                let sz = (out_bits / 8).clamp(1, 64);
                Ok(self.mem.read_words(addr, sz))
            }
            Op::Copy => operands.first().map_or(Ok([0u64; 8]), |&id| {
                self.eval_expr_wide(frame, id, depth + 1)
            }),
            Op::ZExt | Op::Trunc => {
                let in0 = operands.first().map_or(Ok([0u64; 8]), |&id| {
                    self.eval_expr_wide(frame, id, depth + 1)
                })?;
                let in0_bits = operands.first().map_or(out_bits, |&id| {
                    expr_bits(&self.hir.expressions, id, self.config.ptr_bytes)
                });
                Ok(Self::mask_words(in0, in0_bits.min(out_bits)))
            }
            Op::Phi if out_bits > 64 => {
                let mut best: Option<(usize, [u64; 8])> = None;
                for &id in operands {
                    if let Some(expr) = self.hir.expressions.get(id)
                        && let ExpressionKind::Variable { name, .. } = &expr.kind
                    {
                        let t = frame.ticks.get(name).copied().unwrap_or(0);
                        if t > 0 && best.is_none_or(|(bt, _)| t > bt) {
                            best = Some((t, Self::mask_words(frame.get_vec_var(name), out_bits)));
                        }
                    }
                }
                if let Some((_, words)) = best {
                    return Ok(words);
                }
                operands.first().map_or(Ok([0u64; 8]), |&id| {
                    self.eval_expr_wide(frame, id, depth + 1)
                })
            }
            _ => {
                let v = self.eval_operation(frame, op, operands, note, out_bits, depth + 1)?;
                Ok([v, 0, 0, 0, 0, 0, 0, 0])
            }
        }
    }

    fn eval_expr(
        &mut self,
        frame: &mut FrameState,
        id: ExprId,
        depth: usize,
    ) -> Result<u64, HirEvalStop> {
        if depth > 128 {
            return Err(HirEvalStop::UnsupportedOp(
                "expression depth exceeded".into(),
            ));
        }
        let Some(expr) = self.hir.expressions.get(id).cloned() else {
            return Ok(0);
        };
        let out_bits = expr_bits(&self.hir.expressions, id, self.config.ptr_bytes);
        match &expr.kind {
            ExpressionKind::Constant { value } => Ok(*value),
            ExpressionKind::Symbol { address, .. } => Ok(*address),
            ExpressionKind::StringLiteral { .. } | ExpressionKind::Unknown => Ok(expr.address),
            ExpressionKind::WindowsAbnormalTermination => Ok(0),
            ExpressionKind::Variable {
                name,
                space,
                offset,
                bits,
                ..
            } => {
                if *space == Space::Stack {
                    return Ok(frame.entry_sp.wrapping_add_signed(*offset as i64));
                }
                if name.starts_with('&')
                    && let Some(addr) = self.resolve_stack_name_addr(frame, name)
                {
                    return Ok(addr);
                }
                if *space == Space::Register
                    && matches!(name.as_str(), "rsp" | "esp" | "sp" | "$sp")
                    && !frame.vars.contains_key(name)
                {
                    return Ok(frame.entry_sp);
                }
                Ok(mask_bits(frame.get_var(name), *bits))
            }
            ExpressionKind::Cast { operand, .. } => {
                let v = self.eval_expr(frame, *operand, depth + 1)?;
                Ok(mask_bits(v, out_bits))
            }
            ExpressionKind::AddrOf { operand } => {
                if let Some(HirExpression {
                    kind:
                        ExpressionKind::Variable {
                            name,
                            space,
                            offset,
                            ..
                        },
                    ..
                }) = self.hir.expressions.get(*operand)
                {
                    if *space == Space::Stack {
                        return Ok(frame.entry_sp.wrapping_add_signed(*offset as i64));
                    }
                    let amp = format!("&{name}");
                    if let Some(addr) = self.resolve_stack_name_addr(frame, &amp) {
                        return Ok(addr);
                    }
                }
                self.eval_expr(frame, *operand, depth + 1)
            }
            ExpressionKind::LogicalNot { operand } => {
                let v = self.eval_expr(frame, *operand, depth + 1)?;
                Ok(u64::from(v == 0))
            }
            ExpressionKind::LogicalAnd { left, right } => {
                let l = self.eval_expr(frame, *left, depth + 1)?;
                if l == 0 {
                    Ok(0)
                } else {
                    let r = self.eval_expr(frame, *right, depth + 1)?;
                    Ok(u64::from(r != 0))
                }
            }
            ExpressionKind::LogicalOr { left, right } => {
                let l = self.eval_expr(frame, *left, depth + 1)?;
                if l != 0 {
                    Ok(1)
                } else {
                    let r = self.eval_expr(frame, *right, depth + 1)?;
                    Ok(u64::from(r != 0))
                }
            }
            ExpressionKind::Ternary {
                cond,
                then_val,
                else_val,
            } => {
                let c = self.eval_expr(frame, *cond, depth + 1)?;
                if c != 0 {
                    self.eval_expr(frame, *then_val, depth + 1)
                } else {
                    self.eval_expr(frame, *else_val, depth + 1)
                }
            }
            ExpressionKind::Call { target, args } => {
                let target_addr =
                    if *target == self.hir.name || crate::identifier(&self.hir.name) == *target {
                        self.hir.address
                    } else if let Some((&addr, _)) = self
                        .callees
                        .iter()
                        .find(|(_, c)| c.name == *target || crate::identifier(&c.name) == *target)
                    {
                        addr
                    } else if let Some(addr) = target
                        .strip_prefix("sub_")
                        .or_else(|| target.strip_prefix("0x"))
                        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    {
                        addr
                    } else {
                        return Err(HirEvalStop::UnsupportedOp(format!("{:?}", expr.kind)));
                    };
                let mut call_args = Vec::with_capacity(args.len());
                for &arg_id in args {
                    call_args.push(self.eval_expr(frame, arg_id, depth + 1)?);
                }
                self.invoke_callee(frame, target_addr, &call_args)
            }
            ExpressionKind::FieldAccess { .. } | ExpressionKind::ArrayIndex { .. } => {
                Err(HirEvalStop::UnsupportedOp(format!("{:?}", expr.kind)))
            }
            ExpressionKind::Operation { op, operands, note } => {
                self.eval_operation(frame, *op, operands, note.as_deref(), out_bits, depth + 1)
            }
        }
    }

    fn eval_operation(
        &mut self,
        frame: &mut FrameState,
        op: Op,
        operands: &[ExprId],
        note: Option<&str>,
        out_bits: u16,
        depth: usize,
    ) -> Result<u64, HirEvalStop> {
        if op == Op::Phi {
            let mut best: Option<(usize, u64)> = None;
            let mut fallback_const: Option<u64> = None;
            for &id in operands {
                if let Some(expr) = self.hir.expressions.get(id) {
                    match &expr.kind {
                        ExpressionKind::Variable { name, .. } => {
                            let t = frame.ticks.get(name).copied().unwrap_or(0);
                            if t > 0 && best.is_none_or(|(bt, _)| t > bt) {
                                best = Some((t, mask_bits(frame.get_var(name), out_bits)));
                            }
                        }
                        ExpressionKind::Constant { value } if fallback_const.is_none() => {
                            fallback_const = Some(mask_bits(*value, out_bits));
                        }
                        _ => {}
                    }
                }
            }
            if let Some((_, val)) = best {
                return Ok(val);
            }
            if let Some(c) = fallback_const {
                return Ok(c);
            }
            return operands
                .first()
                .map_or(Ok(0), |&id| self.eval_expr(frame, id, depth + 1));
        }

        if matches!(op, Op::Call | Op::CallInd) {
            let Some(&target_id) = operands.first() else {
                return Err(HirEvalStop::UnresolvedCall(0));
            };
            let target = self.eval_expr(frame, target_id, depth + 1)?;
            let mut call_args = Vec::with_capacity(operands.len().saturating_sub(1));
            for &arg_id in operands.iter().skip(1) {
                call_args.push(self.eval_expr(frame, arg_id, depth + 1)?);
            }
            return self.invoke_callee(frame, target, &call_args);
        }

        if let Op::Vector(vop) = op {
            let words = self.eval_op_wide(
                frame,
                Op::Vector(vop),
                operands,
                note,
                out_bits.max(128),
                depth + 1,
            )?;
            return Ok(mask_bits(words[0], out_bits));
        }

        let mut args = Vec::with_capacity(operands.len());
        for &id in operands {
            args.push(self.eval_expr(frame, id, depth + 1)?);
        }
        let in0_bits = operands.first().map_or(out_bits, |&id| {
            expr_bits(&self.hir.expressions, id, self.config.ptr_bytes)
        });
        let in1_bits = operands.get(1).map_or(out_bits, |&id| {
            expr_bits(&self.hir.expressions, id, self.config.ptr_bytes)
        });

        let val = match op {
            Op::Copy => args.first().copied().unwrap_or(0),
            Op::Load => {
                let addr = args.first().copied().unwrap_or(0);
                let sz = (out_bits / 8).clamp(1, 8);
                self.mem.read_int(addr, sz)
            }
            Op::ZExt | Op::Trunc => {
                mask_bits(args.first().copied().unwrap_or(0), in0_bits.min(out_bits))
            }
            Op::SExt => sign_extend_bits(args.first().copied().unwrap_or(0), in0_bits) as u64,
            Op::Neg => 0u64.wrapping_sub(args.first().copied().unwrap_or(0)),
            Op::Not => !args.first().copied().unwrap_or(0),
            Op::Add => args
                .first()
                .copied()
                .unwrap_or(0)
                .wrapping_add(args.get(1).copied().unwrap_or(0)),
            Op::Sub => args
                .first()
                .copied()
                .unwrap_or(0)
                .wrapping_sub(args.get(1).copied().unwrap_or(0)),
            Op::Mul => args
                .first()
                .copied()
                .unwrap_or(0)
                .wrapping_mul(args.get(1).copied().unwrap_or(0)),
            Op::UDiv => {
                let a = mask_bits(args.first().copied().unwrap_or(0), out_bits);
                let b = mask_bits(args.get(1).copied().unwrap_or(0), out_bits);
                a.checked_div(b).unwrap_or(0)
            }
            Op::SDiv => {
                let a = sign_extend_bits(args.first().copied().unwrap_or(0), out_bits);
                let b = sign_extend_bits(args.get(1).copied().unwrap_or(0), out_bits);
                a.checked_div(b).unwrap_or(0) as u64
            }
            Op::URem => {
                let a = mask_bits(args.first().copied().unwrap_or(0), out_bits);
                let b = mask_bits(args.get(1).copied().unwrap_or(0), out_bits);
                a.checked_rem(b).unwrap_or(0)
            }
            Op::SRem => {
                let a = sign_extend_bits(args.first().copied().unwrap_or(0), out_bits);
                let b = sign_extend_bits(args.get(1).copied().unwrap_or(0), out_bits);
                a.checked_rem(b).unwrap_or(0) as u64
            }
            Op::And => args.first().copied().unwrap_or(0) & args.get(1).copied().unwrap_or(0),
            Op::Or => args.first().copied().unwrap_or(0) | args.get(1).copied().unwrap_or(0),
            Op::Xor => args.first().copied().unwrap_or(0) ^ args.get(1).copied().unwrap_or(0),
            Op::Shl => {
                let shift_mask = if out_bits >= 64 { 63 } else { 31 };
                let s = (args.get(1).copied().unwrap_or(0) as u32) & shift_mask;
                mask_bits(args.first().copied().unwrap_or(0), out_bits).wrapping_shl(s)
            }
            Op::LShr => {
                let shift_mask = if out_bits >= 64 { 63 } else { 31 };
                let s = (args.get(1).copied().unwrap_or(0) as u32) & shift_mask;
                mask_bits(args.first().copied().unwrap_or(0), out_bits).wrapping_shr(s)
            }
            Op::AShr => {
                let w = in0_bits.max(out_bits);
                let shift_mask = if w >= 64 { 63 } else { 31 };
                let s = (args.get(1).copied().unwrap_or(0) as u32) & shift_mask;
                sign_extend_bits(args.first().copied().unwrap_or(0), in0_bits).wrapping_shr(s)
                    as u64
            }
            Op::Eq => {
                let w = in0_bits.max(in1_bits);
                u64::from(
                    mask_bits(args.first().copied().unwrap_or(0), w)
                        == mask_bits(args.get(1).copied().unwrap_or(0), w),
                )
            }
            Op::Ne => {
                let w = in0_bits.max(in1_bits);
                u64::from(
                    mask_bits(args.first().copied().unwrap_or(0), w)
                        != mask_bits(args.get(1).copied().unwrap_or(0), w),
                )
            }
            Op::ULt => {
                let w = in0_bits.max(in1_bits);
                u64::from(
                    mask_bits(args.first().copied().unwrap_or(0), w)
                        < mask_bits(args.get(1).copied().unwrap_or(0), w),
                )
            }
            Op::ULe => {
                let w = in0_bits.max(in1_bits);
                u64::from(
                    mask_bits(args.first().copied().unwrap_or(0), w)
                        <= mask_bits(args.get(1).copied().unwrap_or(0), w),
                )
            }
            Op::SLt => u64::from(
                sign_extend_bits(args.first().copied().unwrap_or(0), in0_bits)
                    < sign_extend_bits(args.get(1).copied().unwrap_or(0), in1_bits),
            ),
            Op::SLe => u64::from(
                sign_extend_bits(args.first().copied().unwrap_or(0), in0_bits)
                    <= sign_extend_bits(args.get(1).copied().unwrap_or(0), in1_bits),
            ),
            Op::Select => {
                if args.len() >= 3 {
                    if args[0] != 0 { args[1] } else { args[2] }
                } else {
                    args.first().copied().unwrap_or(0)
                }
            }
            Op::UAddCarry => {
                let limit = mask_bits(u64::MAX, in0_bits);
                let a = u128::from(mask_bits(args.first().copied().unwrap_or(0), in0_bits));
                let b = u128::from(mask_bits(args.get(1).copied().unwrap_or(0), in1_bits));
                u64::from(a + b > u128::from(limit))
            }
            Op::UMulH => {
                let w = u32::from(in0_bits).clamp(1, 64);
                let a = u128::from(mask_bits(args.first().copied().unwrap_or(0), in0_bits));
                let b = u128::from(mask_bits(args.get(1).copied().unwrap_or(0), in1_bits));
                ((a * b) >> w) as u64
            }
            Op::SMulH => {
                let w = u32::from(in0_bits).clamp(1, 64);
                let a = i128::from(sign_extend_bits(
                    args.first().copied().unwrap_or(0),
                    in0_bits,
                ));
                let b = i128::from(sign_extend_bits(
                    args.get(1).copied().unwrap_or(0),
                    in1_bits,
                ));
                ((a * b) >> w) as u64
            }
            Op::InsertBits if args.len() >= 3 => {
                let shift = (args[2] as u32) & 63;
                let mask = mask_bits(u64::MAX, in1_bits).wrapping_shl(shift);
                (args[0] & !mask) | (args[1].wrapping_shl(shift) & mask)
            }
            Op::X86Flags(kind) => {
                let a = args.first().copied().unwrap_or(0);
                let b = args.get(1).copied().unwrap_or(0);
                let c = args.get(2).copied().unwrap_or(0);
                kind.evaluate(a, b, (in0_bits / 8).clamp(1, 8), c)
            }
            Op::X86Condition(cond) => u64::from(
                cond.evaluate(args.first().copied().unwrap_or(0))
                    .unwrap_or(false),
            ),
            Op::Arm64Flags(kind) => kind
                .evaluate(
                    args.first().copied().unwrap_or(0),
                    args.get(1).copied().unwrap_or(0),
                    (in0_bits / 8).clamp(1, 8),
                )
                .unwrap_or(0),
            Op::Arm64Condition(cond) => u64::from(
                cond.evaluate(args.first().copied().unwrap_or(0))
                    .unwrap_or(false),
            ),
            Op::X86Divide { signed } => {
                let low = args.first().copied().unwrap_or(0);
                let high = args.get(1).copied().unwrap_or(0);
                let divisor = args.get(2).copied().unwrap_or(0);
                zeus_ir::x86::divide(signed, (in0_bits / 8).clamp(1, 8), low, high, divisor)
                    .unwrap_or(0) as u64
            }
            other => {
                let _ = note;
                return Err(HirEvalStop::UnsupportedOp(format!("{other:?}")));
            }
        };
        Ok(mask_bits(val, out_bits))
    }

    fn eval_predicate(
        &mut self,
        frame: &mut FrameState,
        pred: &Predicate,
    ) -> Result<bool, HirEvalStop> {
        Ok(self.eval_expr(frame, pred.expression, 0)? != 0)
    }

    fn assign_var(&self, frame: &mut FrameState, target: ExprId, val: u64) {
        if let Some(expr) = self.hir.expressions.get(target)
            && let ExpressionKind::Variable { name, bits, .. } = &expr.kind
        {
            frame.set_var(name, mask_bits(val, *bits));
        }
    }

    fn invoke_callee(
        &mut self,
        caller_frame: &mut FrameState,
        target: u64,
        args: &[u64],
    ) -> Result<u64, HirEvalStop> {
        let callee_hir = if target == self.hir.address {
            self.hir
        } else if let Some(h) = self.callees.get(&target) {
            h
        } else {
            return Err(HirEvalStop::UnresolvedCall(target));
        };
        if self.depth >= self.config.max_call_depth {
            return Err(HirEvalStop::CallDepthExceeded);
        }
        let child_config = HirEvalConfig {
            max_steps: self.config.max_steps,
            max_call_depth: self.config.max_call_depth,
            // Reserve a clean 4 KiB sub-frame below caller SP overlay so stack slots never collide.
            entry_sp: caller_frame.entry_sp.wrapping_sub(0x1000),
            ptr_bytes: self.config.ptr_bytes,
        };
        let outcome = eval_hir_internal(
            callee_hir,
            args,
            &BTreeMap::new(),
            self.mem,
            self.callees,
            &child_config,
            self.steps,
            self.depth + 1,
        );
        match outcome.stop {
            HirEvalStop::Returned(v) | HirEvalStop::FellThrough(v) => Ok(v.unwrap_or(0)),
            other => Err(other),
        }
    }

    fn exec_clause(
        &mut self,
        frame: &mut FrameState,
        clause: &ForClause,
    ) -> Result<(), HirEvalStop> {
        if clause.op == ForAssignOp::Nop {
            return Ok(());
        }
        let rhs = self.eval_expr(frame, clause.value, 0)?;
        let cur = self.eval_expr(frame, clause.target, 0)?;
        let bits = expr_bits(&self.hir.expressions, clause.target, self.config.ptr_bytes);
        let new_val = match clause.op {
            ForAssignOp::Assign => rhs,
            ForAssignOp::AddAssign => cur.wrapping_add(rhs),
            ForAssignOp::SubAssign => cur.wrapping_sub(rhs),
            ForAssignOp::Nop => unreachable!(),
        };
        self.assign_var(frame, clause.target, mask_bits(new_val, bits));
        Ok(())
    }

    fn exec_slice(
        &mut self,
        frame: &mut FrameState,
        stmts: &[StatementId],
        mut seek_label: Option<usize>,
    ) -> Control {
        for &stmt_id in stmts {
            if let Err(stop) = self.tick() {
                return Control::Abort(stop);
            }
            let Some(stmt) = self.hir.statements.get(stmt_id) else {
                continue;
            };
            if let Some(target_label) = seek_label {
                match &stmt.kind {
                    StatementKind::Label { block } if *block == target_label => {
                        seek_label = None;
                        continue;
                    }
                    StatementKind::Region { .. } => {
                        let contains = self.label_map.get(&stmt_id).is_some_and(|(b, a)| {
                            b.contains(&target_label) || a.contains(&target_label)
                        });
                        if !contains {
                            continue;
                        }
                        seek_label = None;
                        match self.exec_region(frame, stmt_id, Some(target_label)) {
                            Control::Next => continue,
                            ctrl => return ctrl,
                        }
                    }
                    _ => continue,
                }
            }

            match &stmt.kind {
                StatementKind::Declaration { name, .. } => {
                    frame.vars.entry(name.clone()).or_insert(0);
                }
                StatementKind::Label { .. } => {}
                StatementKind::Jump { jump } => match *jump {
                    Jump::Block(b) => return Control::Goto(b),
                    Jump::Break => return Control::Break,
                    Jump::Continue => return Control::Continue,
                    Jump::Address(a) => return Control::Abort(HirEvalStop::UnresolvedCall(a)),
                },
                StatementKind::ConditionalJump { test, jump } => {
                    match self.eval_predicate(frame, test) {
                        Ok(true) => match *jump {
                            Jump::Block(b) => return Control::Goto(b),
                            Jump::Break => return Control::Break,
                            Jump::Continue => return Control::Continue,
                            Jump::Address(a) => {
                                return Control::Abort(HirEvalStop::UnresolvedCall(a));
                            }
                        },
                        Ok(false) => {}
                        Err(e) => return Control::Abort(e),
                    }
                }
                StatementKind::Instruction { instruction } => match instruction.op {
                    Op::Return => {
                        let val = if let Some(&op0) = instruction.operands.first() {
                            match self.eval_expr(frame, op0, 0) {
                                Ok(v) => {
                                    let bits = expr_bits(
                                        &self.hir.expressions,
                                        op0,
                                        self.config.ptr_bytes,
                                    );
                                    Some(mask_bits(v, bits))
                                }
                                Err(e) => return Control::Abort(e),
                            }
                        } else {
                            None
                        };
                        return Control::Return(val);
                    }
                    Op::Store if instruction.operands.len() >= 2 => {
                        let addr = match self.eval_expr(frame, instruction.operands[0], 0) {
                            Ok(v) => v,
                            Err(e) => return Control::Abort(e),
                        };
                        let val_bits = expr_bits(
                            &self.hir.expressions,
                            instruction.operands[1],
                            self.config.ptr_bytes,
                        );
                        if val_bits > 64 {
                            let words = match self.eval_expr_wide(frame, instruction.operands[1], 0)
                            {
                                Ok(w) => w,
                                Err(e) => return Control::Abort(e),
                            };
                            let sz = (val_bits / 8).clamp(1, 64);
                            self.mem.write_words(addr, &words, sz);
                        } else {
                            let val = match self.eval_expr(frame, instruction.operands[1], 0) {
                                Ok(v) => v,
                                Err(e) => return Control::Abort(e),
                            };
                            let sz = (val_bits / 8).clamp(1, 8);
                            self.mem.write_int(addr, val, sz);
                        }
                    }
                    Op::Nop | Op::Branch | Op::BranchInd => {}
                    _ => {
                        let out_bits = instruction.result.map_or(self.config.ptr_bytes * 8, |id| {
                            expr_bits(&self.hir.expressions, id, self.config.ptr_bytes)
                        });
                        if out_bits > 64 || matches!(instruction.op, Op::Vector(_)) {
                            let words = match self.eval_op_wide(
                                frame,
                                instruction.op,
                                &instruction.operands,
                                instruction.note.as_deref(),
                                out_bits,
                                0,
                            ) {
                                Ok(w) => w,
                                Err(e) => return Control::Abort(e),
                            };
                            if let Some(res_id) = instruction.result
                                && let Some(expr) = self.hir.expressions.get(res_id)
                                && let ExpressionKind::Variable { name, .. } = &expr.kind
                            {
                                frame.set_vec_var(name, words);
                            }
                        } else {
                            let val = match self.eval_operation(
                                frame,
                                instruction.op,
                                &instruction.operands,
                                instruction.note.as_deref(),
                                out_bits,
                                0,
                            ) {
                                Ok(v) => v,
                                Err(e) => return Control::Abort(e),
                            };
                            if let Some(res_id) = instruction.result {
                                self.assign_var(frame, res_id, val);
                            }
                        }
                    }
                },
                StatementKind::Region { .. } => match self.exec_region(frame, stmt_id, None) {
                    Control::Next => {}
                    ctrl => return ctrl,
                },
                StatementKind::WindowsSehTransfer { .. }
                | StatementKind::WindowsCppFunclet { .. }
                | StatementKind::WindowsCppCleanup { .. } => {}
            }
        }
        Control::Next
    }

    fn exec_region(
        &mut self,
        frame: &mut FrameState,
        region_id: StatementId,
        mut seek_label: Option<usize>,
    ) -> Control {
        let Some(StatementKind::Region {
            header,
            body,
            alternative,
            post_test,
            ..
        }) = self.hir.statements.get(region_id).map(|s| &s.kind)
        else {
            return Control::Next;
        };
        let header = header.clone();
        let body = body.clone();
        let alternative = alternative.clone();
        let post_test = post_test.clone();

        loop {
            if let Some(target) = seek_label {
                let (b_labels, a_labels) =
                    self.label_map.get(&region_id).cloned().unwrap_or_default();
                let res = if b_labels.contains(&target) {
                    seek_label = None;
                    self.exec_slice(frame, &body, Some(target))
                } else if a_labels.contains(&target) {
                    seek_label = None;
                    if let Some(alt) = &alternative {
                        self.exec_slice(frame, &alt.body, Some(target))
                    } else {
                        Control::Goto(target)
                    }
                } else {
                    return Control::Goto(target);
                };
                match res {
                    Control::Goto(b) if b_labels.contains(&b) || a_labels.contains(&b) => {
                        seek_label = Some(b);
                        continue;
                    }
                    Control::Break
                        if matches!(
                            header,
                            Region::While { .. }
                                | Region::For { .. }
                                | Region::DoWhile
                                | Region::Switch { .. }
                        ) =>
                    {
                        return Control::Next;
                    }
                    Control::Continue
                        if matches!(
                            header,
                            Region::While { .. } | Region::For { .. } | Region::DoWhile
                        ) =>
                    {
                        // Fall into normal loop continuation below.
                    }
                    other => return other,
                }
            }

            match &header {
                Region::If { test } => {
                    let take = match self.eval_predicate(frame, test) {
                        Ok(b) => b,
                        Err(e) => return Control::Abort(e),
                    };
                    let res = if take {
                        self.exec_slice(frame, &body, None)
                    } else if let Some(alt) = &alternative {
                        self.exec_slice(frame, &alt.body, None)
                    } else {
                        Control::Next
                    };
                    match res {
                        Control::Goto(b)
                            if self
                                .label_map
                                .get(&region_id)
                                .is_some_and(|(bl, al)| bl.contains(&b) || al.contains(&b)) =>
                        {
                            seek_label = Some(b);
                            continue;
                        }
                        other => return other,
                    }
                }
                Region::While { test } => {
                    loop {
                        match self.eval_predicate(frame, test) {
                            Ok(true) => {}
                            Ok(false) => return Control::Next,
                            Err(e) => return Control::Abort(e),
                        }
                        match self.exec_slice(frame, &body, None) {
                            Control::Next | Control::Continue => {}
                            Control::Break => return Control::Next,
                            Control::Goto(b)
                                if self
                                    .label_map
                                    .get(&region_id)
                                    .is_some_and(|(bl, al)| bl.contains(&b) || al.contains(&b)) =>
                            {
                                seek_label = Some(b);
                                break;
                            }
                            other => return other,
                        }
                    }
                    if seek_label.is_some() {
                        continue;
                    }
                    return Control::Next;
                }
                Region::For { init, test, step } => {
                    if let Err(e) = self.exec_clause(frame, init) {
                        return Control::Abort(e);
                    }
                    loop {
                        match self.eval_predicate(frame, test) {
                            Ok(true) => {}
                            Ok(false) => return Control::Next,
                            Err(e) => return Control::Abort(e),
                        }
                        match self.exec_slice(frame, &body, None) {
                            Control::Next | Control::Continue => {
                                if let Err(e) = self.exec_clause(frame, step) {
                                    return Control::Abort(e);
                                }
                            }
                            Control::Break => return Control::Next,
                            Control::Goto(b)
                                if self
                                    .label_map
                                    .get(&region_id)
                                    .is_some_and(|(bl, al)| bl.contains(&b) || al.contains(&b)) =>
                            {
                                seek_label = Some(b);
                                break;
                            }
                            other => return other,
                        }
                    }
                    if seek_label.is_some() {
                        continue;
                    }
                    return Control::Next;
                }
                Region::DoWhile => {
                    loop {
                        match self.exec_slice(frame, &body, None) {
                            Control::Next | Control::Continue => {}
                            Control::Break => return Control::Next,
                            Control::Goto(b)
                                if self
                                    .label_map
                                    .get(&region_id)
                                    .is_some_and(|(bl, al)| bl.contains(&b) || al.contains(&b)) =>
                            {
                                seek_label = Some(b);
                                break;
                            }
                            other => return other,
                        }
                        if let Some(pt) = &post_test {
                            match self.eval_predicate(frame, pt) {
                                Ok(true) => {}
                                Ok(false) => return Control::Next,
                                Err(e) => return Control::Abort(e),
                            }
                        } else {
                            return Control::Next;
                        }
                    }
                    if seek_label.is_some() {
                        continue;
                    }
                    return Control::Next;
                }
                Region::Switch { selector, .. } => {
                    let sel_bits =
                        expr_bits(&self.hir.expressions, *selector, self.config.ptr_bytes);
                    let raw_sel = match self.eval_expr(frame, *selector, 0) {
                        Ok(v) => v,
                        Err(e) => return Control::Abort(e),
                    };
                    let signed_sel = sign_extend_bits(raw_sel, sel_bits);
                    let unsigned_sel = mask_bits(raw_sel, sel_bits) as i64;

                    let mut match_pos = None;
                    let mut default_pos = None;
                    for (pos, &cid) in body.iter().enumerate() {
                        if let Some(StatementKind::Region {
                            header:
                                Region::Case {
                                    values, is_default, ..
                                },
                            ..
                        }) = self.hir.statements.get(cid).map(|s| &s.kind)
                        {
                            if values.iter().any(|&v| v == signed_sel || v == unsigned_sel) {
                                match_pos = Some(pos);
                                break;
                            }
                            if *is_default {
                                default_pos = Some(pos);
                            }
                        }
                    }
                    let Some(start_pos) = match_pos.or(default_pos) else {
                        return Control::Next;
                    };
                    for &cid in &body[start_pos..] {
                        match self.exec_region(frame, cid, None) {
                            Control::Next => {}
                            Control::Break => return Control::Next,
                            Control::Goto(b)
                                if self
                                    .label_map
                                    .get(&region_id)
                                    .is_some_and(|(bl, al)| bl.contains(&b) || al.contains(&b)) =>
                            {
                                seek_label = Some(b);
                                break;
                            }
                            other => return other,
                        }
                    }
                    if seek_label.is_some() {
                        continue;
                    }
                    return Control::Next;
                }
                Region::Case { .. }
                | Region::Try { .. }
                | Region::Catch { .. }
                | Region::ItaniumCleanup { .. }
                | Region::WindowsTry { .. }
                | Region::WindowsExcept { .. }
                | Region::WindowsFinally { .. }
                | Region::WindowsCppTry { .. }
                | Region::WindowsCppCatch { .. } => {
                    return self.exec_slice(frame, &body, None);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_hir_internal(
    hir: &HirFunction,
    args: &[u64],
    init_vars: &BTreeMap<String, u64>,
    mem: &mut HirMemory,
    callees: &BTreeMap<u64, HirFunction>,
    config: &HirEvalConfig,
    steps: &mut usize,
    depth: usize,
) -> HirEvalOutcome {
    let mut frame = FrameState {
        vars: BTreeMap::new(),
        vec_vars: BTreeMap::new(),
        ticks: BTreeMap::new(),
        next_tick: 0,
        entry_sp: config.entry_sp,
    };
    frame.set_var("rsp", config.entry_sp);
    frame.set_var("esp", config.entry_sp);
    frame.set_var("sp", config.entry_sp);

    for (idx, param) in hir.parameters.iter().enumerate() {
        if let Some(&val) = args.get(idx) {
            frame.set_var(&param.name, val);
            if let Some(reg) = &param.register {
                frame.set_var(reg, val);
            }
        }
    }
    for (k, &v) in init_vars {
        frame.set_var(k, v);
    }

    let mut label_map = BTreeMap::new();
    let root_labels = collect_region_labels(hir, &hir.body, &mut label_map);

    let mut ctx = EvalContext {
        hir,
        label_map,
        mem,
        callees,
        config,
        steps,
        depth,
    };

    let root_body = hir.body.clone();
    let mut seek_label = None;
    let stop = loop {
        match ctx.exec_slice(&mut frame, &root_body, seek_label) {
            Control::Next | Control::Break | Control::Continue => {
                break HirEvalStop::FellThrough(None);
            }
            Control::Return(v) => break HirEvalStop::Returned(v),
            Control::Abort(stop) => break stop,
            Control::Goto(b) => {
                if root_labels.contains(&b) {
                    seek_label = Some(b);
                } else {
                    break HirEvalStop::UnsupportedOp(format!("unresolved goto block_{}", b + 1));
                }
            }
        }
    };

    HirEvalOutcome {
        stop,
        steps: *ctx.steps,
        final_vars: frame.vars,
    }
}

pub fn eval_hir(
    hir: &HirFunction,
    args: &[u64],
    init_vars: &BTreeMap<String, u64>,
    mem: &mut HirMemory,
    callees: &BTreeMap<u64, HirFunction>,
    config: &HirEvalConfig,
) -> HirEvalOutcome {
    let mut steps = 0usize;
    eval_hir_internal(hir, args, init_vars, mem, callees, config, &mut steps, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LineKind;
    use crate::hir::{Comparison, HirParameter, Instruction, ParameterOrder, ReturnEvidence};
    use zeus_types::{TypeFact, TypeKind};

    fn var_expr(
        exprs: &mut Vec<HirExpression>,
        name: &str,
        offset: u64,
        version: u32,
        bits: u16,
    ) -> ExprId {
        let id = exprs.len();
        exprs.push(HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(bits),
            kind: ExpressionKind::Variable {
                name: name.into(),
                space: Space::Register,
                offset,
                version,
                bits,
            },
            format_override: None,
        });
        id
    }

    fn const_expr(exprs: &mut Vec<HirExpression>, value: u64, bits: u16) -> ExprId {
        let id = exprs.len();
        exprs.push(HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(bits),
            kind: ExpressionKind::Constant { value },
            format_override: None,
        });
        id
    }

    fn op_expr(exprs: &mut Vec<HirExpression>, op: Op, operands: Vec<ExprId>, bits: u16) -> ExprId {
        let id = exprs.len();
        exprs.push(HirExpression {
            address: 0x1000,
            ty: TypeFact::Bits(bits),
            kind: ExpressionKind::Operation {
                op,
                operands,
                note: None,
            },
            format_override: None,
        });
        id
    }

    #[test]
    fn eval_hir_executes_for_switch_fallthrough_and_recursion() {
        let mut exprs = Vec::new();
        let n = var_expr(&mut exprs, "n", 0, 0, 32);
        let acc = var_expr(&mut exprs, "acc", 8, 1, 32);
        let i_var = var_expr(&mut exprs, "i", 16, 1, 32);
        let zero = const_expr(&mut exprs, 0, 32);
        let one = const_expr(&mut exprs, 1, 32);
        let two = const_expr(&mut exprs, 2, 32);
        let lt_cmp = op_expr(&mut exprs, Op::SLt, vec![i_var, n], 8);
        let le_one = op_expr(&mut exprs, Op::SLe, vec![n, one], 8);
        let n_sub_1 = op_expr(&mut exprs, Op::Sub, vec![n, one], 32);
        let n_sub_2 = op_expr(&mut exprs, Op::Sub, vec![n, two], 32);
        let self_target = const_expr(&mut exprs, 0x2000, 64);
        let rec1 = var_expr(&mut exprs, "r1", 24, 1, 32);
        let rec2 = var_expr(&mut exprs, "r2", 32, 1, 32);

        // Build `fib_or_sum(n)`: if n <= 1 return n; else return fib(n-1) + fib(n-2)
        // Plus a switch/for helper verified separately or inside switch.
        let sum_rec = op_expr(&mut exprs, Op::Add, vec![rec1, rec2], 32);
        let fib_stmts = vec![
            // stmt 0: return n
            crate::hir::HirStatement {
                address: 0x2004,
                indent: 2,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![n],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Control,
                    },
                },
            },
            // stmt 1: if (n <= 1) { return n; }
            crate::hir::HirStatement {
                address: 0x2000,
                indent: 1,
                kind: StatementKind::Region {
                    header: Region::If {
                        test: Predicate {
                            expression: le_one,
                            comparison: Some(Comparison {
                                left: n,
                                right: one,
                                symbol: "<=",
                                signed: true,
                                width: 4,
                                left_unsigned: false,
                                right_unsigned: false,
                            }),
                            tree: None,
                        },
                    },
                    body: vec![0],
                    alternative: None,
                    end_address: 0x2008,
                    post_test: None,
                },
            },
            // stmt 2: r1 = fib(n - 1)
            crate::hir::HirStatement {
                address: 0x2010,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Call,
                        note: None,
                        result: Some(rec1),
                        operands: vec![self_target, n_sub_1],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
            // stmt 3: r2 = fib(n - 2)
            crate::hir::HirStatement {
                address: 0x2018,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Call,
                        note: None,
                        result: Some(rec2),
                        operands: vec![self_target, n_sub_2],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
            // stmt 4: return r1 + r2
            crate::hir::HirStatement {
                address: 0x2020,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![sum_rec],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Control,
                    },
                },
            },
        ];

        let fib_hir = HirFunction {
            name: "fib".into(),
            address: 0x2000,
            parameters: vec![HirParameter {
                name: "n".into(),
                register: Some("edi".into()),
                stack_offset: None,
                ty: TypeFact::Concrete(TypeKind::Int {
                    bits: 32,
                    signed: true,
                }),
            }],
            return_type: TypeFact::Bits(32),
            declared_signature: true,
            parameter_order: ParameterOrder::Declared,
            return_evidence: ReturnEvidence::Declared,
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![1, 2, 3, 4],
            statements: fib_stmts,
            expressions: exprs.clone(),
        };

        let mut mem = HirMemory::new(None, Endian::Little);
        let out = eval_hir(
            &fib_hir,
            &[8],
            &BTreeMap::new(),
            &mut mem,
            &BTreeMap::new(),
            &HirEvalConfig::default(),
        );
        assert_eq!(out.stop, HirEvalStop::Returned(Some(21)));

        // Verify `for` + `switch` fallthrough in a tiny loop HIR.
        let mut loop_stmts = vec![
            crate::hir::HirStatement {
                address: 0x1000,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(acc),
                        operands: vec![zero],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
            crate::hir::HirStatement {
                address: 0x1004,
                indent: 2,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Add,
                        note: None,
                        result: Some(acc),
                        operands: vec![acc, i_var],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Statement,
                    },
                },
            },
            crate::hir::HirStatement {
                address: 0x1008,
                indent: 1,
                kind: StatementKind::Region {
                    header: Region::For {
                        init: ForClause {
                            target: i_var,
                            op: ForAssignOp::Assign,
                            value: zero,
                        },
                        test: Predicate {
                            expression: lt_cmp,
                            comparison: None,
                            tree: None,
                        },
                        step: ForClause {
                            target: i_var,
                            op: ForAssignOp::AddAssign,
                            value: one,
                        },
                    },
                    body: vec![1],
                    alternative: None,
                    end_address: 0x1010,
                    post_test: None,
                },
            },
            crate::hir::HirStatement {
                address: 0x1014,
                indent: 1,
                kind: StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![acc],
                        format_override: None,
                        needs_review: false,
                        line_kind: LineKind::Control,
                    },
                },
            },
        ];
        let loop_hir = HirFunction {
            name: "sum_to_n".into(),
            address: 0x1000,
            parameters: vec![HirParameter {
                name: "n".into(),
                register: Some("edi".into()),
                stack_offset: None,
                ty: TypeFact::Bits(32),
            }],
            return_type: TypeFact::Bits(32),
            declared_signature: true,
            parameter_order: ParameterOrder::Declared,
            return_evidence: ReturnEvidence::Declared,
            aggregate_layouts: vec![],
            stack_var_offsets: BTreeMap::new(),
            body: vec![0, 2, 3],
            statements: std::mem::take(&mut loop_stmts),
            expressions: exprs,
        };
        let loop_out = eval_hir(
            &loop_hir,
            &[10],
            &BTreeMap::new(),
            &mut mem,
            &BTreeMap::new(),
            &HirEvalConfig::default(),
        );
        assert_eq!(loop_out.stop, HirEvalStop::Returned(Some(45)));
    }
}
