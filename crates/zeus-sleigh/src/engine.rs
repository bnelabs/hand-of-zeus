use crate::ast::*;
use crate::decision::{TableDecisionTree, extract_field, extract_field_u128, read_token_word};
use std::collections::BTreeMap;
use zeus_core::arch::Endian;

pub struct SleighEngine {
    pub spec: SleighSpec,
    sorted_tables: BTreeMap<String, Vec<ConstructorDef>>,
    decision_trees: BTreeMap<String, TableDecisionTree>,
    uses_inst_next2: bool,
}

struct MatchEnv<'a> {
    ctor: &'a ConstructorDef,
    byte_len: usize,
    token_values: BTreeMap<String, i64>,
    subtables: BTreeMap<String, MatchEnv<'a>>,
    context_out: u128,
    global_context_sets: Vec<(u64, u128, u128)>,
}

#[derive(Clone)]
enum EvalVal {
    Var(SleighVar),
    Label(u32),
}

struct EmitCtx {
    pointer_bytes: u16,
    inst_start: u64,
    inst_next: u64,
    inst_next2: u64,
    next_temp: u64,
    next_label: u32,
    locals: BTreeMap<String, SleighVar>,
    labels: BTreeMap<String, u32>,
    ops: Vec<SleighPcodeOp>,
    exported: Option<SleighVar>,
    exported_ref: Option<(SleighVar, u16)>,
    delay_slots: u8,
}

impl SleighEngine {
    pub fn from_spec(spec: SleighSpec) -> Self {
        let mut sorted_tables = BTreeMap::new();
        let mut decision_trees = BTreeMap::new();
        for (name, ctors) in &spec.tables {
            let mut list = ctors.clone();
            list.sort_by(|a, b| {
                b.specificity
                    .cmp(&a.specificity)
                    .then_with(|| a.ordinal.cmp(&b.ordinal))
            });
            decision_trees.insert(name.clone(), TableDecisionTree::build(&list, &spec));
            sorted_tables.insert(name.clone(), list);
        }
        let uses_inst_next2 = spec_uses_symbol(&spec, "inst_next2");
        Self {
            spec,
            sorted_tables,
            decision_trees,
            uses_inst_next2,
        }
    }

    pub fn default_wordsize(&self) -> u16 {
        self.spec
            .spaces
            .iter()
            .find(|s| s.name == self.spec.default_space)
            .or_else(|| self.spec.spaces.iter().find(|s| s.is_default))
            .map_or(1, |s| s.wordsize.max(1))
    }

    pub fn decision_stats(&self) -> (usize, usize) {
        let nodes: usize = self
            .decision_trees
            .values()
            .map(TableDecisionTree::node_count)
            .sum();
        let depth = self
            .decision_trees
            .values()
            .map(|t| t.max_depth)
            .max()
            .unwrap_or(0);
        (nodes, depth)
    }

    pub fn match_table_linear_for_test(
        &self,
        bytes: &[u8],
        initial_context: u32,
    ) -> Option<(String, u8)> {
        let ctors = self.sorted_tables.get("instruction")?;
        for ctor in ctors {
            if let Some(env) = self.match_pattern(
                &ctor.pattern,
                ctor,
                bytes,
                0,
                None,
                u128::from(initial_context),
                0,
            ) {
                let (m, _) = self.format_display(&env, 0, env.byte_len as u64);
                return Some((m, env.byte_len as u8));
            }
        }
        None
    }

    pub fn decode(
        &self,
        bytes: &[u8],
        address: u64,
        endian_override: Option<Endian>,
        initial_context: u32,
    ) -> Option<SleighDecoded> {
        self.lift(bytes, address, endian_override, initial_context)
            .map(|lifted| lifted.decoded)
    }

    pub fn decode_u128(
        &self,
        bytes: &[u8],
        address: u64,
        endian_override: Option<Endian>,
        initial_context: u128,
    ) -> Option<SleighDecoded> {
        self.lift_result_u128(bytes, address, endian_override, initial_context)
            .ok()
            .map(|lifted| lifted.decoded)
    }

    pub fn lift(
        &self,
        bytes: &[u8],
        address: u64,
        endian_override: Option<Endian>,
        initial_context: u32,
    ) -> Option<SleighLifted> {
        self.lift_result(bytes, address, endian_override, initial_context)
            .ok()
    }

    pub fn lift_result(
        &self,
        bytes: &[u8],
        address: u64,
        endian_override: Option<Endian>,
        initial_context: u32,
    ) -> Result<SleighLifted, String> {
        self.lift_result_u128(bytes, address, endian_override, u128::from(initial_context))
    }

    pub fn lift_result_u128(
        &self,
        bytes: &[u8],
        address: u64,
        endian_override: Option<Endian>,
        initial_context: u128,
    ) -> Result<SleighLifted, String> {
        let mut matched = self
            .match_table("instruction", bytes, 0, endian_override, initial_context, 0)
            .ok_or_else(|| format!("No matching SLEIGH constructor at 0x{address:X}"))?;
        if matched.byte_len == 0 || matched.byte_len > bytes.len() {
            return Err(format!("Matched length {} out of bounds", matched.byte_len));
        }
        let size =
            u8::try_from(matched.byte_len).map_err(|_| "Instruction too long".to_string())?;
        let wordsize = self.default_wordsize();
        if wordsize > 1 && !usize::from(size).is_multiple_of(usize::from(wordsize)) {
            return Err(format!(
                "Matched byte length {size} is not a multiple of wordsize {wordsize}"
            ));
        }
        let addr_len = u64::from(size) / u64::from(wordsize);
        let inst_next = address.wrapping_add(addr_len);
        self.resolve_computed_symbols(&mut matched, address, inst_next, initial_context);
        let inst_next2 = if self.uses_inst_next2 && bytes.len() > matched.byte_len {
            let next_len = self
                .match_table(
                    "instruction",
                    bytes,
                    matched.byte_len,
                    endian_override,
                    matched.context_out,
                    0,
                )
                .map_or(usize::from(self.spec.alignment.max(1)), |m| m.byte_len);
            inst_next.wrapping_add((next_len as u64) / u64::from(wordsize))
        } else {
            inst_next
        };
        if self.uses_inst_next2 {
            self.resolve_inst_next2_symbols(
                &mut matched,
                address,
                inst_next,
                inst_next2,
                initial_context,
            );
        }

        let (mnemonic, operands) = self.format_display(&matched, address, inst_next);
        let mut ctx = EmitCtx {
            pointer_bytes: self.spec.pointer_bytes,
            inst_start: address,
            inst_next,
            inst_next2,
            next_temp: 1,
            next_label: 1,
            locals: BTreeMap::new(),
            labels: BTreeMap::new(),
            ops: Vec::new(),
            exported: None,
            exported_ref: None,
            delay_slots: 0,
        };

        if !matched.ctor.unimpl {
            self.emit_env(&matched, &mut ctx)?;
        }

        let (flow, target, data_target) = summarize_flow(&ctx.ops, inst_next);
        let mut seq_context_out = matched.context_out;
        let mut assigned_fields = Vec::new();
        collect_assigned_ctx_fields(&matched, &mut assigned_fields);
        for (fname, &noflow) in &self.spec.context_noflow {
            if noflow
                && !assigned_fields.iter().any(|f| f == fname)
                && let Some(def) = self.spec.context_fields.get(fname)
                && def.bit_start < 128
            {
                let width = def.bit_len();
                let mask = if width >= 128 {
                    u128::MAX
                } else {
                    (1u128 << width) - 1
                };
                seq_context_out &= !(mask << def.bit_start);
            }
        }
        let mut global_context_sets = Vec::new();
        collect_global_context_sets(&matched, &mut global_context_sets);
        Ok(SleighLifted {
            decoded: SleighDecoded {
                address,
                size,
                mnemonic,
                operands,
                flow,
                target,
                data_target,
                delay_slots: ctx.delay_slots,
                context_out: seq_context_out as u32,
                global_context_sets,
            },
            ops: ctx.ops,
        })
    }

    fn match_table<'a>(
        &'a self,
        table: &str,
        bytes: &[u8],
        offset: usize,
        endian_override: Option<Endian>,
        context: u128,
        depth: usize,
    ) -> Option<MatchEnv<'a>> {
        if depth > 16 {
            return None;
        }
        let ctors = self.sorted_tables.get(table)?;
        let tree = self.decision_trees.get(table)?;
        tree.find_first_match(
            bytes,
            offset,
            self.spec.endian,
            endian_override,
            context,
            |ctor_idx| {
                let ctor = &ctors[ctor_idx];
                let mut env = self.match_pattern(
                    &ctor.pattern,
                    ctor,
                    bytes,
                    offset,
                    endian_override,
                    context,
                    depth,
                )?;
                env.context_out =
                    self.apply_context_actions(&ctor.context_actions, &env, env.context_out);
                Some(env)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn match_pattern<'a>(
        &'a self,
        pat: &PatternExpr,
        ctor: &'a ConstructorDef,
        bytes: &[u8],
        offset: usize,
        endian_override: Option<Endian>,
        context: u128,
        depth: usize,
    ) -> Option<MatchEnv<'a>> {
        match pat {
            PatternExpr::Any => Some(MatchEnv {
                ctor,
                byte_len: 0,
                token_values: BTreeMap::new(),
                subtables: BTreeMap::new(),
                context_out: context,
                global_context_sets: Vec::new(),
            }),
            PatternExpr::BitConstraint {
                token,
                field,
                op,
                value,
            } => {
                let tok_def = self.spec.tokens.get(token)?;
                let field_def = tok_def.fields.iter().find(|f| &f.name == field)?;
                let tok_bytes = usize::from(tok_def.bit_size / 8);
                let slice = bytes.get(offset..offset.checked_add(tok_bytes)?)?;
                let endian = endian_override
                    .or(tok_def.endian)
                    .unwrap_or(self.spec.endian);
                let word = read_token_word(slice, endian)?;
                let extracted = extract_field(word, field_def);
                if !cmp_i64(extracted, *op, *value) {
                    return None;
                }
                let mut token_values = BTreeMap::new();
                for f in &tok_def.fields {
                    token_values.insert(f.name.clone(), extract_field(word, f));
                }
                Some(MatchEnv {
                    ctor,
                    byte_len: tok_bytes,
                    token_values,
                    subtables: BTreeMap::new(),
                    context_out: context,
                    global_context_sets: Vec::new(),
                })
            }
            PatternExpr::ContextConstraint { field, op, value } => {
                let field_def = self.spec.context_fields.get(field)?;
                let extracted = extract_field_u128(context, field_def);
                if !cmp_i64(extracted, *op, *value) {
                    return None;
                }
                let mut token_values = BTreeMap::new();
                token_values.insert(field.clone(), extracted);
                Some(MatchEnv {
                    ctor,
                    byte_len: 0,
                    token_values,
                    subtables: BTreeMap::new(),
                    context_out: context,
                    global_context_sets: Vec::new(),
                })
            }
            PatternExpr::SubtableRef {
                binding_name,
                table_name,
            } => {
                let sub = self.match_table(
                    table_name,
                    bytes,
                    offset,
                    endian_override,
                    context,
                    depth + 1,
                )?;
                let byte_len = sub.byte_len;
                let ctx_out = sub.context_out;
                let mut subtables = BTreeMap::new();
                subtables.insert(binding_name.clone(), sub);
                Some(MatchEnv {
                    ctor,
                    byte_len,
                    token_values: BTreeMap::new(),
                    subtables,
                    context_out: ctx_out,
                    global_context_sets: Vec::new(),
                })
            }
            PatternExpr::And(lhs, rhs) => {
                let mut a =
                    self.match_pattern(lhs, ctor, bytes, offset, endian_override, context, depth)?;
                let b =
                    self.match_pattern(rhs, ctor, bytes, offset, endian_override, context, depth)?;
                a.byte_len = a.byte_len.max(b.byte_len);
                a.token_values.extend(b.token_values);
                a.subtables.extend(b.subtables);
                if b.context_out != context {
                    a.context_out = b.context_out;
                }
                Some(a)
            }
            PatternExpr::Or(lhs, rhs) => self
                .match_pattern(lhs, ctor, bytes, offset, endian_override, context, depth)
                .or_else(|| {
                    self.match_pattern(rhs, ctor, bytes, offset, endian_override, context, depth)
                }),
            PatternExpr::Concat(lhs, rhs) => {
                let mut a =
                    self.match_pattern(lhs, ctor, bytes, offset, endian_override, context, depth)?;
                let next_off = offset + a.byte_len;
                let b = self.match_pattern(
                    rhs,
                    ctor,
                    bytes,
                    next_off,
                    endian_override,
                    a.context_out,
                    depth,
                )?;
                a.byte_len += b.byte_len;
                a.token_values.extend(b.token_values);
                a.subtables.extend(b.subtables);
                a.context_out = b.context_out;
                Some(a)
            }
            PatternExpr::EllipsisRight(inner) => {
                self.match_pattern(inner, ctor, bytes, offset, endian_override, context, depth)
            }
            PatternExpr::EllipsisLeft(inner) => {
                let step = usize::from(self.spec.alignment.max(1));
                let avail = bytes.len().saturating_sub(offset).min(16);
                let mut shift = 0usize;
                while shift < avail {
                    if let Some(mut env) = self.match_pattern(
                        inner,
                        ctor,
                        bytes,
                        offset + shift,
                        endian_override,
                        context,
                        depth,
                    ) {
                        env.byte_len += shift;
                        return Some(env);
                    }
                    shift += step;
                }
                None
            }
            PatternExpr::ByteMask {
                offset: pat_off,
                mask,
                value,
            } => {
                let start = offset.checked_add(usize::from(*pat_off))?;
                let end = start.checked_add(mask.len())?;
                let slice = bytes.get(start..end)?;
                for (&b, (&m, &v)) in slice.iter().zip(mask.iter().zip(value.iter())) {
                    if (b & m) != v {
                        return None;
                    }
                }
                Some(MatchEnv {
                    ctor,
                    byte_len: usize::from(*pat_off) + mask.len(),
                    token_values: BTreeMap::new(),
                    subtables: BTreeMap::new(),
                    context_out: context,
                    global_context_sets: Vec::new(),
                })
            }
            PatternExpr::ContextMask { mask, value } => {
                if (context & *mask) != *value {
                    return None;
                }
                Some(MatchEnv {
                    ctor,
                    byte_len: 0,
                    token_values: BTreeMap::new(),
                    subtables: BTreeMap::new(),
                    context_out: context,
                    global_context_sets: Vec::new(),
                })
            }
            PatternExpr::SlaMatch {
                fixed_len,
                pat,
                operands,
            } => {
                let mut env =
                    self.match_pattern(pat, ctor, bytes, offset, endian_override, context, depth)?;
                let sub_ctx =
                    self.apply_context_actions(&ctor.context_actions, &env, env.context_out);
                let n = operands.len();
                let mut op_ends: Vec<Option<usize>> = vec![None; n];
                for _pass in 0..=n {
                    let mut progressed = false;
                    for (idx, op) in operands.iter().enumerate() {
                        if op_ends[idx].is_some() {
                            continue;
                        }
                        let rel_base = if op.base_idx < 0 {
                            0usize
                        } else if let Some(b_end) =
                            op_ends.get(op.base_idx as usize).and_then(|v| *v)
                        {
                            b_end
                        } else {
                            continue;
                        };
                        let rel_start = rel_base.checked_add_signed(isize::from(op.offset))?;
                        let abs_start = offset.checked_add(rel_start)?;
                        if let Some(tbl) = &op.subtable {
                            let sub = self.match_table(
                                tbl,
                                bytes,
                                abs_start,
                                endian_override,
                                sub_ctx,
                                depth + 1,
                            )?;
                            let end = rel_start + sub.byte_len.max(usize::from(op.min_len));
                            if sub.context_out != sub_ctx {
                                env.context_out = sub.context_out;
                            }
                            env.subtables.insert(op.binding_name.clone(), sub);
                            op_ends[idx] = Some(end);
                        } else if let Some(ts) = &op.token_slice {
                            let sb = usize::from(ts.start_byte);
                            let eb = usize::from(ts.end_byte);
                            let slice = bytes
                                .get(abs_start.checked_add(sb)?..=abs_start.checked_add(eb)?)?;
                            if slice.len() > 8 {
                                return None;
                            }
                            let mut word = 0u64;
                            if ts.big_endian {
                                for &b in slice {
                                    word = (word << 8) | u64::from(b);
                                }
                            } else {
                                for (i, &b) in slice.iter().enumerate() {
                                    word |= u64::from(b) << (i * 8);
                                }
                            }
                            let width = u16::from(ts.end_bit.saturating_sub(ts.start_bit)) + 1;
                            let shifted = word.wrapping_shr(u32::from(ts.shift));
                            let mask = if width >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << width) - 1
                            };
                            let mut val = shifted & mask;
                            if ts.signed
                                && width > 0
                                && width < 64
                                && ((val >> (width - 1)) & 1) != 0
                            {
                                val |= !mask;
                            }
                            env.token_values.insert(op.binding_name.clone(), val as i64);
                            op_ends[idx] = Some(rel_start + (eb + 1).max(usize::from(op.min_len)));
                        } else if let Some(cf) = &op.context_field {
                            if let Some(field_def) = self.spec.context_fields.get(cf) {
                                env.token_values.insert(
                                    op.binding_name.clone(),
                                    extract_field_u128(context, field_def),
                                );
                            }
                            op_ends[idx] = Some(rel_start + usize::from(op.min_len));
                        } else {
                            op_ends[idx] = Some(rel_start + usize::from(op.min_len));
                        }
                        progressed = true;
                    }
                    if !progressed {
                        break;
                    }
                }
                if op_ends.iter().any(Option::is_none) {
                    return None;
                }
                let max_end = op_ends
                    .into_iter()
                    .flatten()
                    .max()
                    .unwrap_or(0)
                    .max(usize::from(*fixed_len));
                if offset.checked_add(max_end)? > bytes.len() {
                    return None;
                }
                env.byte_len = max_end;
                Some(env)
            }
        }
    }

    fn resolve_computed_symbols(
        &self,
        env: &mut MatchEnv<'_>,
        inst_start: u64,
        inst_next: u64,
        initial_context: u128,
    ) {
        self.resolve_inst_next2_symbols(env, inst_start, inst_next, inst_next, initial_context);
    }

    fn resolve_inst_next2_symbols(
        &self,
        env: &mut MatchEnv<'_>,
        inst_start: u64,
        inst_next: u64,
        inst_next2: u64,
        initial_context: u128,
    ) {
        for sub in env.subtables.values_mut() {
            self.resolve_inst_next2_symbols(
                sub,
                inst_start,
                inst_next,
                inst_next2,
                initial_context,
            );
        }
        env.global_context_sets.clear();
        for action in &env.ctor.context_actions {
            match action {
                ContextAction::Assign { field, expr } => {
                    if let Some(val) = eval_ctx_expr(
                        expr,
                        env,
                        &self.spec.context_fields,
                        initial_context,
                        inst_start,
                        inst_next,
                        inst_next2,
                    ) {
                        if let Some(def) = self.spec.context_fields.get(field) {
                            if def.bit_start < 128 {
                                let width = def.bit_len();
                                let mask = if width >= 128 {
                                    u128::MAX
                                } else {
                                    (1u128 << width) - 1
                                };
                                env.context_out &= !(mask << def.bit_start);
                                env.context_out |= (u128::from(val as u64) & mask) << def.bit_start;
                            }
                        } else {
                            env.token_values.insert(field.clone(), val);
                        }
                    }
                }
                ContextAction::GlobalSet { addr_sym, field } => {
                    let target_addr = match addr_sym.as_str() {
                        "inst_start" => Some(inst_start),
                        "inst_next" => Some(inst_next),
                        "inst_next2" => Some(inst_next2),
                        other => {
                            lookup_ctx_sym(other, env, &self.spec.context_fields, env.context_out)
                                .map(|v| v as u64)
                        }
                    };
                    if let (Some(addr), Some(def)) =
                        (target_addr, self.spec.context_fields.get(field))
                        && def.bit_start < 128
                    {
                        let width = def.bit_len();
                        let mask = if width >= 128 {
                            u128::MAX
                        } else {
                            (1u128 << width) - 1
                        };
                        let shifted_mask = mask << def.bit_start;
                        let val = env.context_out & shifted_mask;
                        env.global_context_sets.push((addr, shifted_mask, val));
                    }
                }
            }
        }
    }

    fn apply_context_actions(
        &self,
        actions: &[ContextAction],
        env: &MatchEnv<'_>,
        mut ctx: u128,
    ) -> u128 {
        let initial_ctx = ctx;
        for action in actions {
            if let ContextAction::Assign { field, expr } = action
                && let Some(def) = self.spec.context_fields.get(field)
                && def.bit_start < 128
                && let Some(val) =
                    eval_ctx_expr(expr, env, &self.spec.context_fields, initial_ctx, 0, 0, 0)
            {
                let width = def.bit_len();
                let mask = if width >= 128 {
                    u128::MAX
                } else {
                    (1u128 << width) - 1
                };
                ctx &= !(mask << def.bit_start);
                ctx |= (u128::from(val as u64) & mask) << def.bit_start;
            }
        }
        ctx
    }

    fn format_display(&self, env: &MatchEnv<'_>, address: u64, inst_next: u64) -> (String, String) {
        let raw = self.render_display(env, address, inst_next);
        let trimmed = raw.trim();
        let (mut mnemonic, mut operands) =
            if let Some((m, ops)) = trimmed.split_once(char::is_whitespace) {
                (m.to_string(), ops.trim().to_string())
            } else {
                (trimmed.to_string(), String::new())
            };
        mnemonic.shrink_to_fit();
        operands.shrink_to_fit();
        (mnemonic, operands)
    }

    fn render_display(&self, env: &MatchEnv<'_>, address: u64, inst_next: u64) -> String {
        let mut out = String::new();
        for piece in &env.ctor.display {
            match piece {
                DisplayPiece::Literal(text) => out.push_str(text),
                DisplayPiece::MnemonicSep => {
                    if !out.ends_with(' ') && !out.is_empty() {
                        out.push(' ');
                    }
                }
                DisplayPiece::Symbol(sym) => {
                    if sym == "inst_start" {
                        out.push_str(&format!("0x{address:X}"));
                    } else if sym == "inst_next" {
                        out.push_str(&format!("0x{inst_next:X}"));
                    } else if let Some(sub) = env.subtables.get(sym) {
                        out.push_str(&self.render_display(sub, address, inst_next));
                    } else if let Some(val) = env.token_values.get(sym).copied() {
                        out.push_str(&self.format_field_value(sym, val));
                    } else {
                        out.push_str(sym);
                    }
                }
            }
        }
        out
    }

    fn lookup_attachment(&self, name: &str) -> Option<&AttachKind> {
        self.spec.attachments.get(name).or_else(|| {
            name.split_once('#')
                .and_then(|(base, _)| self.spec.attachments.get(base))
        })
    }

    fn format_field_value(&self, field: &str, val: i64) -> String {
        if let Some(attach) = self.lookup_attachment(field) {
            let idx = usize::try_from(val).ok();
            match (attach, idx) {
                (AttachKind::Variables(regs), Some(i)) => {
                    if let Some(Some(name)) = regs.get(i) {
                        return name.clone();
                    }
                }
                (AttachKind::Values(vals), Some(i)) => {
                    if let Some(Some(v)) = vals.get(i) {
                        return format_i64(*v, true);
                    }
                }
                (AttachKind::Names(names), Some(i)) => {
                    if let Some(Some(n)) = names.get(i) {
                        return n.clone();
                    }
                }
                _ => {}
            }
        }
        let hex = self
            .spec
            .field_tokens
            .get(field)
            .and_then(|t| self.spec.tokens.get(t))
            .and_then(|tok| tok.fields.iter().find(|f| f.name == field))
            .is_some_and(|f| f.hex)
            || self.spec.context_fields.get(field).is_some_and(|f| f.hex);
        format_i64(val, hex)
    }

    fn emit_env(&self, env: &MatchEnv<'_>, ctx: &mut EmitCtx) -> Result<(), String> {
        let mut sub_exports = BTreeMap::<String, SleighVar>::new();
        let mut sub_mem_exports = BTreeMap::<String, (SleighVar, u16)>::new();
        // Pre-populate locals for statements in this constructor
        let saved_locals = ctx.locals.clone();
        for stmt in &env.ctor.semantics {
            if let PcodeStmt::LocalDecl { name, size } = stmt {
                let id = ctx.next_temp;
                ctx.next_temp += 1;
                ctx.locals.insert(name.clone(), SleighVar::temp(id, *size));
            }
            if let PcodeStmt::Label(label) = stmt {
                let lid = ctx.next_label;
                ctx.next_label += 1;
                ctx.labels.insert(label.clone(), lid);
            }
        }

        // If constructor does NOT explicitly `build` a subtable, materialize subtable exports upfront
        let has_explicit_build: Vec<&str> = env
            .ctor
            .semantics
            .iter()
            .filter_map(|s| match s {
                PcodeStmt::Build(name) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        for (sub_name, sub_env) in &env.subtables {
            if !has_explicit_build.contains(&sub_name.as_str()) {
                let prev_export = ctx.exported.take();
                let prev_ref = ctx.exported_ref.take();
                self.emit_env(sub_env, ctx)?;
                if let Some(exp) = ctx.exported.take() {
                    sub_exports.insert(sub_name.clone(), exp);
                }
                if let Some(mref) = ctx.exported_ref.take() {
                    sub_mem_exports.insert(sub_name.clone(), mref);
                }
                ctx.exported = prev_export;
                ctx.exported_ref = prev_ref;
            }
        }

        for stmt in &env.ctor.semantics {
            match stmt {
                PcodeStmt::LocalDecl { .. } | PcodeStmt::Nop => {}
                PcodeStmt::Label(name) => {
                    let id = *ctx.labels.get(name).unwrap();
                    ctx.ops.push(SleighPcodeOp::LocalLabel(id));
                }
                PcodeStmt::Build(sub_name) => {
                    if let Some(sub_env) = env.subtables.get(sub_name) {
                        let prev_export = ctx.exported.take();
                        let prev_ref = ctx.exported_ref.take();
                        self.emit_env(sub_env, ctx)?;
                        if let Some(exp) = ctx.exported.take() {
                            sub_exports.insert(sub_name.clone(), exp);
                        }
                        if let Some(mref) = ctx.exported_ref.take() {
                            sub_mem_exports.insert(sub_name.clone(), mref);
                        }
                        ctx.exported = prev_export;
                        ctx.exported_ref = prev_ref;
                    }
                }
                PcodeStmt::DelaySlot(n) => {
                    ctx.delay_slots = ctx.delay_slots.max(*n);
                    ctx.ops.push(SleighPcodeOp::DelaySlot(*n));
                }
                PcodeStmt::Export(expr) => {
                    if let PcodeExpr::Load { space, size, addr } = expr {
                        if space == "const" {
                            let mut v = self.eval_expr(
                                addr,
                                Some(*size),
                                env,
                                &sub_exports,
                                &sub_mem_exports,
                                ctx,
                            )?;
                            if v.size != *size {
                                v = coerce_size(v, *size, &mut ctx.next_temp, &mut ctx.ops);
                            }
                            ctx.exported = Some(v);
                        } else {
                            let addr_v = self.eval_expr(
                                addr,
                                None,
                                env,
                                &sub_exports,
                                &sub_mem_exports,
                                ctx,
                            )?;
                            ctx.exported_ref = Some((addr_v, *size));
                        }
                    } else if let PcodeExpr::Sym(name) = expr
                        && let Some(mref) = sub_mem_exports.get(name)
                    {
                        ctx.exported_ref = Some(mref.clone());
                    } else {
                        let var =
                            self.eval_expr(expr, None, env, &sub_exports, &sub_mem_exports, ctx)?;
                        ctx.exported = Some(var);
                    }
                }
                PcodeStmt::Assign { dst, expr } => {
                    let hint = self.lhs_size_hint(dst, env, &sub_exports, &sub_mem_exports, ctx);
                    let rhs =
                        self.eval_expr(expr, hint, env, &sub_exports, &sub_mem_exports, ctx)?;
                    self.emit_assign(dst, rhs, env, &sub_exports, &sub_mem_exports, ctx)?;
                }
                PcodeStmt::Store {
                    space: _,
                    size,
                    addr,
                    val,
                } => {
                    let addr_v =
                        self.eval_expr(addr, None, env, &sub_exports, &sub_mem_exports, ctx)?;
                    let mut val_v =
                        self.eval_expr(val, Some(*size), env, &sub_exports, &sub_mem_exports, ctx)?;
                    if val_v.size != *size {
                        val_v = coerce_size(val_v, *size, &mut ctx.next_temp, &mut ctx.ops);
                    }
                    ctx.ops.push(SleighPcodeOp::Store {
                        addr: addr_v,
                        value: val_v,
                    });
                }
                PcodeStmt::Branch(target) => match self.resolve_branch_target(
                    target,
                    env,
                    &sub_exports,
                    &sub_mem_exports,
                    ctx,
                )? {
                    EvalVal::Label(id) => ctx.ops.push(SleighPcodeOp::LocalBranch(id)),
                    EvalVal::Var(v) if v.space == SleighSpace::Constant => {
                        ctx.ops.push(SleighPcodeOp::Branch { target: v.offset });
                    }
                    EvalVal::Var(v) => ctx.ops.push(SleighPcodeOp::BranchInd { target: v }),
                },
                PcodeStmt::CBranch { cond, target } => {
                    let cond_v =
                        self.eval_expr(cond, None, env, &sub_exports, &sub_mem_exports, ctx)?;
                    match self.resolve_branch_target(
                        target,
                        env,
                        &sub_exports,
                        &sub_mem_exports,
                        ctx,
                    )? {
                        EvalVal::Label(id) => ctx.ops.push(SleighPcodeOp::LocalCBranch {
                            cond: cond_v,
                            label: id,
                        }),
                        EvalVal::Var(v) if v.space == SleighSpace::Constant => {
                            ctx.ops.push(SleighPcodeOp::CBranch {
                                cond: cond_v,
                                target: v.offset,
                            });
                        }
                        EvalVal::Var(_) => {
                            return Err("Indirect conditional branch not supported".into());
                        }
                    }
                }
                PcodeStmt::BranchInd(expr) => {
                    let v = self.eval_expr(expr, None, env, &sub_exports, &sub_mem_exports, ctx)?;
                    ctx.ops.push(SleighPcodeOp::BranchInd { target: v });
                }
                PcodeStmt::Call(target) => match self.resolve_branch_target(
                    target,
                    env,
                    &sub_exports,
                    &sub_mem_exports,
                    ctx,
                )? {
                    EvalVal::Var(v) if v.space == SleighSpace::Constant => {
                        ctx.ops.push(SleighPcodeOp::Call { target: v.offset });
                    }
                    EvalVal::Var(v) => ctx.ops.push(SleighPcodeOp::CallInd { target: v }),
                    EvalVal::Label(_) => return Err("Cannot call a local p-code label".into()),
                },
                PcodeStmt::CallInd(expr) => {
                    let v = self.eval_expr(expr, None, env, &sub_exports, &sub_mem_exports, ctx)?;
                    ctx.ops.push(SleighPcodeOp::CallInd { target: v });
                }
                PcodeStmt::Return(_) => {
                    ctx.ops.push(SleighPcodeOp::Return);
                }
                PcodeStmt::UserOp { name, dst, args } => {
                    let mut inputs = Vec::with_capacity(args.len());
                    for a in args {
                        inputs.push(self.eval_expr(
                            a,
                            None,
                            env,
                            &sub_exports,
                            &sub_mem_exports,
                            ctx,
                        )?);
                    }
                    let output = match dst {
                        Some(PcodeLhs::Sym { name: lhs, size }) => {
                            let mut v = self.resolve_lhs_var(lhs, *size, env, &sub_exports, ctx)?;
                            if let Some(sz) = size {
                                v.size = *sz;
                            }
                            Some(v)
                        }
                        _ => None,
                    };
                    ctx.ops.push(SleighPcodeOp::UserOp {
                        name: name.clone(),
                        output,
                        inputs,
                    });
                }
            }
        }
        ctx.locals = saved_locals;
        Ok(())
    }

    fn resolve_branch_target(
        &self,
        target: &BranchTarget,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        sub_mem_exports: &BTreeMap<String, (SleighVar, u16)>,
        ctx: &mut EmitCtx,
    ) -> Result<EvalVal, String> {
        match target {
            BranchTarget::LocalLabel(name) => {
                let id = *ctx
                    .labels
                    .get(name)
                    .ok_or_else(|| format!("Undefined local label <{name}>"))?;
                Ok(EvalVal::Label(id))
            }
            BranchTarget::Direct(expr) => {
                if let PcodeExpr::Sym(name) = expr
                    && let Some((addr, _)) = sub_mem_exports.get(name)
                {
                    return Ok(EvalVal::Var(addr.clone()));
                }
                let v = self.eval_expr(expr, None, env, sub_exports, sub_mem_exports, ctx)?;
                Ok(EvalVal::Var(v))
            }
        }
    }

    fn lhs_size_hint(
        &self,
        dst: &PcodeLhs,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        sub_mem_exports: &BTreeMap<String, (SleighVar, u16)>,
        ctx: &EmitCtx,
    ) -> Option<u16> {
        let PcodeLhs::Sym { name, size } = dst else {
            return None;
        };
        if let Some(sz) = size {
            return Some(*sz);
        }
        if let Some((_, mem_size)) = sub_mem_exports.get(name) {
            return Some(*mem_size);
        }
        if let Some(local) = ctx.locals.get(name) {
            return Some(local.size);
        }
        if let Some(exp) = sub_exports.get(name) {
            return Some(exp.size);
        }
        if let Some(val) = env.token_values.get(name).copied()
            && let Some(AttachKind::Variables(regs)) = self.lookup_attachment(name)
            && let Ok(idx) = usize::try_from(val)
            && let Some(Some(reg_name)) = regs.get(idx)
            && let Some(reg) = self.spec.registers.get(reg_name)
        {
            return Some(reg.size);
        }
        if let Some((_, _, bit_len)) = self.spec.bitranges.get(name) {
            return Some((*bit_len).div_ceil(8).max(1));
        }
        self.spec.registers.get(name).map(|reg| reg.size)
    }

    fn emit_assign(
        &self,
        dst: &PcodeLhs,
        mut rhs: SleighVar,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        sub_mem_exports: &BTreeMap<String, (SleighVar, u16)>,
        ctx: &mut EmitCtx,
    ) -> Result<(), String> {
        match dst {
            PcodeLhs::Sym { name, size } => {
                if let Some((addr, mem_size)) = sub_mem_exports.get(name) {
                    let target_sz = size.unwrap_or(*mem_size);
                    if rhs.size != target_sz {
                        rhs = coerce_size(rhs, target_sz, &mut ctx.next_temp, &mut ctx.ops);
                    }
                    ctx.ops.push(SleighPcodeOp::Store {
                        addr: addr.clone(),
                        value: rhs,
                    });
                    return Ok(());
                }
                if let Some((reg_name, bit_off, bit_len)) = self.spec.bitranges.get(name)
                    && let Some(reg_def) = self.spec.registers.get(reg_name)
                {
                    let reg = SleighVar::reg(reg_def.name.clone(), reg_def.offset, reg_def.size);
                    ctx.ops.push(SleighPcodeOp::InsertBits {
                        output: reg.clone(),
                        prev: reg,
                        value: rhs,
                        bit_offset: *bit_off,
                        bit_len: *bit_len,
                    });
                    return Ok(());
                }
                let mut out = self.resolve_lhs_var(name, *size, env, sub_exports, ctx)?;
                if let Some(sz) = size {
                    out.size = *sz;
                }
                if !ctx.locals.contains_key(name)
                    && !self.spec.registers.contains_key(name)
                    && !sub_exports.contains_key(name)
                {
                    ctx.locals.insert(name.clone(), out.clone());
                }
                if rhs.size != out.size {
                    rhs = coerce_size(rhs, out.size, &mut ctx.next_temp, &mut ctx.ops);
                }
                ctx.ops.push(SleighPcodeOp::Copy {
                    output: out,
                    input: rhs,
                });
            }
            PcodeLhs::BitSlice {
                name,
                bit_offset,
                bit_len,
            } => {
                let reg = self.resolve_lhs_var(name, None, env, sub_exports, ctx)?;
                ctx.ops.push(SleighPcodeOp::InsertBits {
                    output: reg.clone(),
                    prev: reg,
                    value: rhs,
                    bit_offset: *bit_offset,
                    bit_len: *bit_len,
                });
            }
        }
        Ok(())
    }

    fn resolve_lhs_var(
        &self,
        name: &str,
        explicit_size: Option<u16>,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        ctx: &mut EmitCtx,
    ) -> Result<SleighVar, String> {
        if let Some(local) = ctx.locals.get(name) {
            return Ok(local.clone());
        }
        if let Some(exp) = sub_exports.get(name) {
            return Ok(exp.clone());
        }
        if let Some(val) = env.token_values.get(name).copied()
            && let Some(AttachKind::Variables(regs)) = self.lookup_attachment(name)
            && let Ok(idx) = usize::try_from(val)
            && let Some(Some(reg_name)) = regs.get(idx)
            && let Some(reg) = self.spec.registers.get(reg_name)
        {
            return Ok(SleighVar::reg(
                reg.name.clone(),
                reg.offset,
                explicit_size.unwrap_or(reg.size),
            ));
        }
        if let Some(reg) = self.spec.registers.get(name) {
            return Ok(SleighVar::reg(
                reg.name.clone(),
                reg.offset,
                explicit_size.unwrap_or(reg.size),
            ));
        }
        let id = ctx.next_temp;
        ctx.next_temp += 1;
        Ok(SleighVar::temp(
            id,
            explicit_size.unwrap_or(self.spec.pointer_bytes),
        ))
    }

    fn eval_expr(
        &self,
        expr: &PcodeExpr,
        size_hint: Option<u16>,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        sub_mem_exports: &BTreeMap<String, (SleighVar, u16)>,
        ctx: &mut EmitCtx,
    ) -> Result<SleighVar, String> {
        if let PcodeExpr::Const(val, size) = expr {
            return Ok(SleighVar::constant(*val, size.unwrap_or(ctx.pointer_bytes)));
        }
        match expr {
            PcodeExpr::Const(..) => unreachable!(),
            PcodeExpr::AddrOf { sym, size } => {
                let sz = size.unwrap_or(ctx.pointer_bytes);
                if let Some((addr, _)) = sub_mem_exports.get(sym) {
                    return Ok(addr.clone());
                }
                if let Some(v) = sub_exports.get(sym) {
                    return Ok(SleighVar::constant(v.offset, sz));
                }
                if let Some(val) = env.token_values.get(sym).copied() {
                    return Ok(SleighVar::constant(val as u64, sz));
                }
                Ok(SleighVar::constant(0, sz))
            }
            PcodeExpr::Sym(name) => match name.as_str() {
                "inst_start" => Ok(SleighVar::constant(ctx.inst_start, self.spec.pointer_bytes)),
                "inst_next" => Ok(SleighVar::constant(ctx.inst_next, self.spec.pointer_bytes)),
                "inst_next2" => Ok(SleighVar::constant(ctx.inst_next2, self.spec.pointer_bytes)),
                _ => {
                    if let Some((addr, size)) = sub_mem_exports.get(name) {
                        let out = alloc_temp(ctx, *size);
                        ctx.ops.push(SleighPcodeOp::Load {
                            output: out.clone(),
                            addr: addr.clone(),
                        });
                        return Ok(out);
                    }
                    if let Some(local) = ctx.locals.get(name) {
                        return Ok(local.clone());
                    }
                    if let Some(exp) = sub_exports.get(name) {
                        return Ok(exp.clone());
                    }
                    if let Some(val) = env.token_values.get(name).copied() {
                        if let Some(attach) = self.lookup_attachment(name)
                            && let Ok(idx) = usize::try_from(val)
                        {
                            match attach {
                                AttachKind::Variables(regs) => {
                                    if let Some(Some(r)) = regs.get(idx)
                                        && let Some(reg) = self.spec.registers.get(r)
                                    {
                                        return Ok(SleighVar::reg(
                                            reg.name.clone(),
                                            reg.offset,
                                            reg.size,
                                        ));
                                    }
                                }
                                AttachKind::Values(vals) => {
                                    if let Some(Some(v)) = vals.get(idx) {
                                        return Ok(SleighVar::constant(
                                            *v as u64,
                                            self.spec.pointer_bytes,
                                        ));
                                    }
                                }
                                AttachKind::Names(_) => {}
                            }
                        }
                        return Ok(SleighVar::constant(val as u64, self.spec.pointer_bytes));
                    }
                    if let Some((reg_name, bit_off, bit_len)) = self.spec.bitranges.get(name)
                        && let Some(reg_def) = self.spec.registers.get(reg_name)
                    {
                        let reg =
                            SleighVar::reg(reg_def.name.clone(), reg_def.offset, reg_def.size);
                        let out = alloc_temp(ctx, (*bit_len).div_ceil(8).max(1));
                        ctx.ops.push(SleighPcodeOp::ExtractBits {
                            output: out.clone(),
                            input: reg,
                            bit_offset: *bit_off,
                            bit_len: *bit_len,
                        });
                        return Ok(out);
                    }
                    if let Some(reg) = self.spec.registers.get(name) {
                        return Ok(SleighVar::reg(reg.name.clone(), reg.offset, reg.size));
                    }
                    Err(format!("Undefined SLEIGH symbol '{name}'"))
                }
            },
            PcodeExpr::BitSlice {
                expr,
                bit_offset,
                bit_len,
            } => {
                let inner = self.eval_expr(expr, None, env, sub_exports, sub_mem_exports, ctx)?;
                let out_bytes = (*bit_len).div_ceil(8).max(1);
                if inner.space == SleighSpace::Constant {
                    let mask = if *bit_len >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << *bit_len) - 1
                    };
                    return Ok(SleighVar::constant(
                        (inner.offset >> *bit_offset) & mask,
                        out_bytes,
                    ));
                }
                let out = alloc_temp(ctx, out_bytes);
                ctx.ops.push(SleighPcodeOp::ExtractBits {
                    output: out.clone(),
                    input: inner,
                    bit_offset: *bit_offset,
                    bit_len: *bit_len,
                });
                Ok(out)
            }
            PcodeExpr::Trunc { expr, bytes } => {
                let inner =
                    self.eval_expr(expr, Some(*bytes), env, sub_exports, sub_mem_exports, ctx)?;
                if inner.space == SleighSpace::Constant {
                    let bits = (*bytes).saturating_mul(8);
                    let mask = if bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << bits) - 1
                    };
                    return Ok(SleighVar::constant(inner.offset & mask, *bytes));
                }
                if inner.size == *bytes {
                    return Ok(inner);
                }
                let out = alloc_temp(ctx, *bytes);
                let op = if *bytes < inner.size {
                    SleighPcodeOp::Trunc {
                        output: out.clone(),
                        input: inner,
                    }
                } else {
                    SleighPcodeOp::ZExt {
                        output: out.clone(),
                        input: inner,
                    }
                };
                ctx.ops.push(op);
                Ok(out)
            }
            PcodeExpr::Subpiece {
                expr,
                byte_offset,
                size,
            } => {
                let target_size = size.or(size_hint).unwrap_or(self.spec.pointer_bytes).max(1);
                let inner = self.eval_expr(expr, None, env, sub_exports, sub_mem_exports, ctx)?;
                let bit_offset = byte_offset.saturating_mul(8);
                let bit_len = target_size.saturating_mul(8);
                if inner.space == SleighSpace::Constant {
                    let shifted = if bit_offset >= 64 {
                        0
                    } else {
                        inner.offset >> bit_offset
                    };
                    return Ok(SleighVar::constant(
                        shifted & width_mask(target_size),
                        target_size,
                    ));
                }
                let out = alloc_temp(ctx, target_size);
                ctx.ops.push(SleighPcodeOp::ExtractBits {
                    output: out.clone(),
                    input: inner,
                    bit_offset,
                    bit_len,
                });
                Ok(out)
            }
            PcodeExpr::Load {
                space: _,
                size,
                addr,
            } => {
                let addr_v = self.eval_expr(addr, None, env, sub_exports, sub_mem_exports, ctx)?;
                let out = alloc_temp(ctx, *size);
                ctx.ops.push(SleighPcodeOp::Load {
                    output: out.clone(),
                    addr: addr_v,
                });
                Ok(out)
            }
            PcodeExpr::Unary(op, inner) => {
                let inner_hint = if matches!(op, UnaryOp::BoolNot) {
                    None
                } else {
                    size_hint
                };
                let v =
                    self.eval_expr(inner, inner_hint, env, sub_exports, sub_mem_exports, ctx)?;
                if v.space == SleighSpace::Constant {
                    let mask = width_mask(v.size);
                    let res = match op {
                        UnaryOp::Not => (!v.offset) & mask,
                        UnaryOp::Neg => (0u64.wrapping_sub(v.offset)) & mask,
                        UnaryOp::BoolNot => u64::from((v.offset & mask) == 0),
                    };
                    return Ok(SleighVar::constant(
                        res,
                        if matches!(op, UnaryOp::BoolNot) {
                            1
                        } else {
                            v.size
                        },
                    ));
                }
                let out_size = if matches!(op, UnaryOp::BoolNot) {
                    1
                } else {
                    v.size
                };
                let out = alloc_temp(ctx, out_size);
                ctx.ops.push(match op {
                    UnaryOp::Not => SleighPcodeOp::Not {
                        output: out.clone(),
                        input: v,
                    },
                    UnaryOp::Neg => SleighPcodeOp::Neg {
                        output: out.clone(),
                        input: v,
                    },
                    UnaryOp::BoolNot => SleighPcodeOp::BoolNot {
                        output: out.clone(),
                        input: v,
                    },
                });
                Ok(out)
            }
            PcodeExpr::Binary(op, lhs, rhs) => {
                let (lhs_hint, rhs_hint) = match op {
                    BinOp::Add
                    | BinOp::Sub
                    | BinOp::Mul
                    | BinOp::UDiv
                    | BinOp::SDiv
                    | BinOp::URem
                    | BinOp::SRem
                    | BinOp::And
                    | BinOp::Or
                    | BinOp::Xor => (size_hint, size_hint),
                    BinOp::Shl | BinOp::LShr | BinOp::AShr => (size_hint, None),
                    _ => (None, None),
                };
                let mut l =
                    self.eval_expr(lhs, lhs_hint, env, sub_exports, sub_mem_exports, ctx)?;
                let mut r =
                    self.eval_expr(rhs, rhs_hint, env, sub_exports, sub_mem_exports, ctx)?;
                // Constant fold when both sides are constant
                if l.space == SleighSpace::Constant
                    && r.space == SleighSpace::Constant
                    && let Some((val, sz)) = fold_const_binop(*op, &l, &r)
                {
                    return Ok(SleighVar::constant(val, sz));
                }
                if let PcodeExpr::Const(val, None) = rhs.as_ref()
                    && l.space != SleighSpace::Constant
                    && fits_in_bytes(*val, l.size)
                {
                    r = SleighVar::constant(*val & width_mask(l.size), l.size);
                } else if let PcodeExpr::Const(val, None) = lhs.as_ref()
                    && r.space != SleighSpace::Constant
                    && fits_in_bytes(*val, r.size)
                {
                    l = SleighVar::constant(*val & width_mask(r.size), r.size);
                }
                let target_size = l.size.max(r.size);
                if !matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr) {
                    let signed_op = matches!(
                        op,
                        BinOp::SLt
                            | BinOp::SLe
                            | BinOp::SGt
                            | BinOp::SGe
                            | BinOp::SDiv
                            | BinOp::SRem
                    );
                    if l.size < target_size {
                        l = coerce_size_with_sign(
                            l,
                            target_size,
                            signed_op,
                            &mut ctx.next_temp,
                            &mut ctx.ops,
                        );
                    }
                    if r.size < target_size {
                        r = coerce_size_with_sign(
                            r,
                            target_size,
                            signed_op,
                            &mut ctx.next_temp,
                            &mut ctx.ops,
                        );
                    }
                }
                let is_cmp = matches!(
                    op,
                    BinOp::Eq
                        | BinOp::Ne
                        | BinOp::ULt
                        | BinOp::ULe
                        | BinOp::UGt
                        | BinOp::UGe
                        | BinOp::SLt
                        | BinOp::SLe
                        | BinOp::SGt
                        | BinOp::SGe
                        | BinOp::FEq
                        | BinOp::FNe
                        | BinOp::FLt
                        | BinOp::FLe
                        | BinOp::FGt
                        | BinOp::FGe
                        | BinOp::BoolAnd
                        | BinOp::BoolOr
                        | BinOp::BoolXor
                );
                let out = alloc_temp(ctx, if is_cmp { 1 } else { l.size });
                let pcode = match op {
                    BinOp::Add => SleighPcodeOp::Add {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Sub => SleighPcodeOp::Sub {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Mul => SleighPcodeOp::Mul {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::UDiv => SleighPcodeOp::UDiv {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::SDiv => SleighPcodeOp::SDiv {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::URem => SleighPcodeOp::URem {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::SRem => SleighPcodeOp::SRem {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::And => SleighPcodeOp::And {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Or => SleighPcodeOp::Or {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Xor => SleighPcodeOp::Xor {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Shl => SleighPcodeOp::Shl {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::LShr => SleighPcodeOp::LShr {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::AShr => SleighPcodeOp::AShr {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Eq => SleighPcodeOp::Eq {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::Ne => SleighPcodeOp::Ne {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::ULt => SleighPcodeOp::ULt {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::ULe => SleighPcodeOp::ULe {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::UGt => SleighPcodeOp::ULt {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                    BinOp::UGe => SleighPcodeOp::ULe {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                    BinOp::SLt => SleighPcodeOp::SLt {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::SLe => SleighPcodeOp::SLe {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::SGt => SleighPcodeOp::SLt {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                    BinOp::SGe => SleighPcodeOp::SLe {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                    BinOp::BoolAnd => SleighPcodeOp::BoolAnd {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::BoolOr => SleighPcodeOp::BoolOr {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::BoolXor => SleighPcodeOp::BoolXor {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FAdd => SleighPcodeOp::FAdd {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FSub => SleighPcodeOp::FSub {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FMul => SleighPcodeOp::FMul {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FDiv => SleighPcodeOp::FDiv {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FEq => SleighPcodeOp::FCmpEq {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FNe => {
                        let eq = alloc_temp(ctx, 1);
                        ctx.ops.push(SleighPcodeOp::FCmpEq {
                            output: eq.clone(),
                            lhs: l,
                            rhs: r,
                        });
                        SleighPcodeOp::BoolNot {
                            output: out.clone(),
                            input: eq,
                        }
                    }
                    BinOp::FLt => SleighPcodeOp::FCmpLt {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FLe => SleighPcodeOp::FCmpLe {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    BinOp::FGt => SleighPcodeOp::FCmpLt {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                    BinOp::FGe => SleighPcodeOp::FCmpLe {
                        output: out.clone(),
                        lhs: r,
                        rhs: l,
                    },
                };
                ctx.ops.push(pcode);
                Ok(out)
            }
            PcodeExpr::CallIntrinsic { name, args } => self.eval_intrinsic(
                name,
                args,
                size_hint,
                env,
                sub_exports,
                sub_mem_exports,
                ctx,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_intrinsic(
        &self,
        name: &str,
        args: &[PcodeExpr],
        size_hint: Option<u16>,
        env: &MatchEnv<'_>,
        sub_exports: &BTreeMap<String, SleighVar>,
        sub_mem_exports: &BTreeMap<String, (SleighVar, u16)>,
        ctx: &mut EmitCtx,
    ) -> Result<SleighVar, String> {
        let mut vals = Vec::with_capacity(args.len());
        for a in args {
            vals.push(self.eval_expr(a, None, env, sub_exports, sub_mem_exports, ctx)?);
        }
        match name {
            "zext" => {
                let v = vals.into_iter().next().ok_or("zext requires 1 argument")?;
                let target_sz = size_hint.unwrap_or(self.spec.pointer_bytes).max(v.size);
                if v.space == SleighSpace::Constant {
                    return Ok(SleighVar::constant(
                        v.offset & width_mask(v.size),
                        target_sz,
                    ));
                }
                if v.size == target_sz {
                    return Ok(v);
                }
                let out = alloc_temp(ctx, target_sz);
                ctx.ops.push(SleighPcodeOp::ZExt {
                    output: out.clone(),
                    input: v,
                });
                Ok(out)
            }
            "sext" => {
                let v = vals.into_iter().next().ok_or("sext requires 1 argument")?;
                let target_sz = size_hint.unwrap_or(self.spec.pointer_bytes).max(v.size);
                if v.space == SleighSpace::Constant {
                    let bits = u32::from(v.size.clamp(1, 8)) * 8;
                    let signed = if bits >= 64 {
                        v.offset
                    } else {
                        let mask = (1u64 << bits) - 1;
                        let val = v.offset & mask;
                        if (val >> (bits - 1)) != 0 {
                            val | !mask
                        } else {
                            val
                        }
                    };
                    return Ok(SleighVar::constant(
                        signed & width_mask(target_sz),
                        target_sz,
                    ));
                }
                if v.size == target_sz {
                    return Ok(v);
                }
                let out = alloc_temp(ctx, target_sz);
                ctx.ops.push(SleighPcodeOp::SExt {
                    output: out.clone(),
                    input: v,
                });
                Ok(out)
            }
            "carry" | "scarry" | "sborrow" => {
                if vals.len() != 2 {
                    return Err(format!("{name} requires 2 arguments"));
                }
                let out = alloc_temp(ctx, 1);
                let l = vals[0].clone();
                let r = vals[1].clone();
                ctx.ops.push(match name {
                    "carry" => SleighPcodeOp::Carry {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    "scarry" => SleighPcodeOp::SCarry {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                    _ => SleighPcodeOp::SBorrow {
                        output: out.clone(),
                        lhs: l,
                        rhs: r,
                    },
                });
                Ok(out)
            }
            "int2float" => {
                let v = vals
                    .into_iter()
                    .next()
                    .ok_or("int2float requires 1 argument")?;
                let out = alloc_temp(ctx, size_hint.unwrap_or(self.spec.pointer_bytes));
                ctx.ops.push(SleighPcodeOp::IntToFloat {
                    output: out.clone(),
                    input: v,
                });
                Ok(out)
            }
            "trunc" => {
                let v = vals.into_iter().next().ok_or("trunc requires 1 argument")?;
                let out = alloc_temp(ctx, size_hint.unwrap_or(self.spec.pointer_bytes));
                ctx.ops.push(SleighPcodeOp::FloatToInt {
                    output: out.clone(),
                    input: v,
                });
                Ok(out)
            }
            "lzcount" | "popcount" | "abs" | "sqrt" | "ceil" | "floor" | "round" | "nan"
            | "float2float" => {
                let out = alloc_temp(ctx, size_hint.unwrap_or(self.spec.pointer_bytes));
                ctx.ops.push(SleighPcodeOp::UserOp {
                    name: name.to_string(),
                    output: Some(out.clone()),
                    inputs: vals,
                });
                Ok(out)
            }
            _ => {
                let out = alloc_temp(ctx, size_hint.unwrap_or(self.spec.pointer_bytes));
                ctx.ops.push(SleighPcodeOp::UserOp {
                    name: name.to_string(),
                    output: Some(out.clone()),
                    inputs: vals,
                });
                Ok(out)
            }
        }
    }
}

fn alloc_temp(ctx: &mut EmitCtx, size: u16) -> SleighVar {
    let id = ctx.next_temp;
    ctx.next_temp += 1;
    SleighVar::temp(id, size.max(1))
}

fn fits_in_bytes(val: u64, bytes: u16) -> bool {
    if bytes >= 8 {
        return true;
    }
    let bits = bytes * 8;
    val < (1u64 << bits)
}

fn coerce_size(
    var: SleighVar,
    target_size: u16,
    next_temp: &mut u64,
    ops: &mut Vec<SleighPcodeOp>,
) -> SleighVar {
    coerce_size_with_sign(var, target_size, false, next_temp, ops)
}

fn coerce_size_with_sign(
    var: SleighVar,
    target_size: u16,
    signed: bool,
    next_temp: &mut u64,
    ops: &mut Vec<SleighPcodeOp>,
) -> SleighVar {
    if var.size == target_size {
        return var;
    }
    if var.space == SleighSpace::Constant {
        return SleighVar::constant(var.offset & width_mask(target_size), target_size);
    }
    let id = *next_temp;
    *next_temp += 1;
    let out = SleighVar::temp(id, target_size);
    if target_size < var.size {
        ops.push(SleighPcodeOp::Trunc {
            output: out.clone(),
            input: var,
        });
    } else if signed {
        ops.push(SleighPcodeOp::SExt {
            output: out.clone(),
            input: var,
        });
    } else {
        ops.push(SleighPcodeOp::ZExt {
            output: out.clone(),
            input: var,
        });
    }
    out
}

fn width_mask(bytes: u16) -> u64 {
    let bits = bytes.saturating_mul(8);
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        (1u64 << bits) - 1
    }
}

fn cmp_i64(lhs: i64, op: CmpOp, rhs: i64) -> bool {
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Le => lhs <= rhs,
        CmpOp::Ge => lhs >= rhs,
        CmpOp::Any => true,
    }
}

fn collect_assigned_ctx_fields(env: &MatchEnv<'_>, out: &mut Vec<String>) {
    for sub in env.subtables.values() {
        collect_assigned_ctx_fields(sub, out);
    }
    for action in &env.ctor.context_actions {
        if let ContextAction::Assign { field, .. } = action {
            out.push(field.clone());
        }
    }
}

fn collect_global_context_sets(env: &MatchEnv<'_>, out: &mut Vec<(u64, u32, u32)>) {
    for sub in env.subtables.values() {
        collect_global_context_sets(sub, out);
    }
    out.extend(
        env.global_context_sets
            .iter()
            .map(|&(a, m, v)| (a, m as u32, v as u32)),
    );
}

fn lookup_ctx_sym(
    name: &str,
    env: &MatchEnv<'_>,
    context_fields: &BTreeMap<String, FieldDef>,
    context: u128,
) -> Option<i64> {
    if let Some(val) = env.token_values.get(name).copied() {
        return Some(val);
    }
    for sub in env.subtables.values() {
        if let Some(val) = lookup_ctx_sym(name, sub, context_fields, context) {
            return Some(val);
        }
    }
    if let Some(def) = context_fields.get(name) {
        return Some(extract_field_u128(context, def));
    }
    None
}

fn eval_ctx_expr(
    expr: &ContextExpr,
    env: &MatchEnv<'_>,
    context_fields: &BTreeMap<String, FieldDef>,
    context: u128,
    inst_start: u64,
    inst_next: u64,
    inst_next2: u64,
) -> Option<i64> {
    match expr {
        ContextExpr::Const(v) => Some(*v),
        ContextExpr::Sym(s) => match s.as_str() {
            "inst_start" => Some(inst_start as i64),
            "inst_next" => Some(inst_next as i64),
            "inst_next2" => Some(inst_next2 as i64),
            _ => lookup_ctx_sym(s, env, context_fields, context),
        },
        ContextExpr::Unary(op, inner) => {
            let v = eval_ctx_expr(
                inner,
                env,
                context_fields,
                context,
                inst_start,
                inst_next,
                inst_next2,
            )?;
            Some(match op {
                UnaryOp::Neg => -v,
                UnaryOp::Not => !v,
                UnaryOp::BoolNot => i64::from(v == 0),
            })
        }
        ContextExpr::Binary(op, l, r) => {
            let lv = eval_ctx_expr(
                l,
                env,
                context_fields,
                context,
                inst_start,
                inst_next,
                inst_next2,
            )?;
            let rv = eval_ctx_expr(
                r,
                env,
                context_fields,
                context,
                inst_start,
                inst_next,
                inst_next2,
            )?;
            Some(match op {
                BinOp::Add => lv.wrapping_add(rv),
                BinOp::Sub => lv.wrapping_sub(rv),
                BinOp::Mul => lv.wrapping_mul(rv),
                BinOp::UDiv => (lv as u64).checked_div(rv as u64)? as i64,
                BinOp::URem => (lv as u64).checked_rem(rv as u64)? as i64,
                BinOp::And => lv & rv,
                BinOp::Or => lv | rv,
                BinOp::Xor => lv ^ rv,
                BinOp::Shl => lv.wrapping_shl(rv as u32),
                BinOp::LShr => ((lv as u64).wrapping_shr(rv as u32)) as i64,
                BinOp::AShr => lv.wrapping_shr(rv as u32),
                _ => return None,
            })
        }
    }
}

fn format_i64(val: i64, hex: bool) -> String {
    if val < 0 {
        let abs = val.unsigned_abs();
        if hex {
            format!("-0x{abs:X}")
        } else {
            format!("-{abs}")
        }
    } else if hex {
        format!("0x{val:X}")
    } else {
        format!("{val}")
    }
}

fn fold_const_binop(op: BinOp, l: &SleighVar, r: &SleighVar) -> Option<(u64, u16)> {
    let sz = l.size.max(r.size);
    let mask = width_mask(sz);
    let lv = l.offset & width_mask(l.size);
    let rv = r.offset & width_mask(r.size);
    let (val, out_sz) = match op {
        BinOp::Add => (lv.wrapping_add(rv) & mask, sz),
        BinOp::Sub => (lv.wrapping_sub(rv) & mask, sz),
        BinOp::Mul => (lv.wrapping_mul(rv) & mask, sz),
        BinOp::And => ((lv & rv) & mask, sz),
        BinOp::Or => ((lv | rv) & mask, sz),
        BinOp::Xor => ((lv ^ rv) & mask, sz),
        BinOp::Shl => (lv.wrapping_shl(rv as u32) & mask, sz),
        BinOp::LShr => (lv.wrapping_shr(rv as u32) & mask, sz),
        BinOp::Eq => (u64::from(lv == rv), 1),
        BinOp::Ne => (u64::from(lv != rv), 1),
        BinOp::ULt => (u64::from(lv < rv), 1),
        BinOp::ULe => (u64::from(lv <= rv), 1),
        BinOp::UGt => (u64::from(lv > rv), 1),
        BinOp::UGe => (u64::from(lv >= rv), 1),
        _ => return None,
    };
    Some((val, out_sz))
}

fn summarize_flow(ops: &[SleighPcodeOp], inst_next: u64) -> (SleighFlow, Option<u64>, Option<u64>) {
    let mut flow = SleighFlow::Linear;
    let mut target = None;
    let mut data_target = None;
    for op in ops {
        match op {
            SleighPcodeOp::Call { target: t } => {
                flow = SleighFlow::Call;
                target = Some(*t);
            }
            SleighPcodeOp::CallInd { .. } => {
                flow = SleighFlow::Call;
                target = None;
            }
            SleighPcodeOp::Return => {
                flow = SleighFlow::Return;
                target = None;
            }
            SleighPcodeOp::CBranch { target: t, .. } => {
                flow = SleighFlow::Conditional;
                if *t != inst_next {
                    target = Some(*t);
                }
            }
            SleighPcodeOp::Branch { target: t } => {
                if flow == SleighFlow::Linear {
                    flow = SleighFlow::Jump;
                    target = Some(*t);
                } else if flow == SleighFlow::Conditional && target.is_none() && *t != inst_next {
                    target = Some(*t);
                }
            }
            SleighPcodeOp::BranchInd { .. } => {
                if flow == SleighFlow::Linear {
                    flow = SleighFlow::Jump;
                    target = None;
                }
            }
            SleighPcodeOp::Load { addr, .. } | SleighPcodeOp::Store { addr, .. }
                if addr.space == SleighSpace::Constant && data_target.is_none() =>
            {
                data_target = Some(addr.offset);
            }
            _ => {}
        }
    }
    (flow, target, data_target)
}

fn spec_uses_symbol(spec: &SleighSpec, sym: &str) -> bool {
    spec.tables.values().flatten().any(|ctor| {
        ctor.display
            .iter()
            .any(|piece| matches!(piece, DisplayPiece::Symbol(s) if s == sym))
            || ctor.context_actions.iter().any(|action| match action {
                ContextAction::Assign { expr, .. } => ctx_expr_uses_symbol(expr, sym),
                ContextAction::GlobalSet { addr_sym, .. } => addr_sym == sym,
            })
            || stmts_use_symbol(&ctor.semantics, sym)
    }) || spec
        .macros
        .values()
        .any(|macro_def| stmts_use_symbol(&macro_def.body, sym))
}

fn ctx_expr_uses_symbol(expr: &ContextExpr, sym: &str) -> bool {
    match expr {
        ContextExpr::Const(_) => false,
        ContextExpr::Sym(s) => s == sym,
        ContextExpr::Unary(_, inner) => ctx_expr_uses_symbol(inner, sym),
        ContextExpr::Binary(_, lhs, rhs) => {
            ctx_expr_uses_symbol(lhs, sym) || ctx_expr_uses_symbol(rhs, sym)
        }
    }
}

fn stmts_use_symbol(stmts: &[PcodeStmt], sym: &str) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PcodeStmt::LocalDecl { .. }
        | PcodeStmt::Build(_)
        | PcodeStmt::Label(_)
        | PcodeStmt::Nop => false,
        PcodeStmt::Assign { expr, .. }
        | PcodeStmt::BranchInd(expr)
        | PcodeStmt::CallInd(expr)
        | PcodeStmt::Export(expr) => pcode_expr_uses_symbol(expr, sym),
        PcodeStmt::Store { addr, val, .. } => {
            pcode_expr_uses_symbol(addr, sym) || pcode_expr_uses_symbol(val, sym)
        }
        PcodeStmt::Branch(target) | PcodeStmt::Call(target) => match target {
            BranchTarget::Direct(expr) => pcode_expr_uses_symbol(expr, sym),
            BranchTarget::LocalLabel(_) => false,
        },
        PcodeStmt::CBranch { cond, target } => {
            pcode_expr_uses_symbol(cond, sym)
                || match target {
                    BranchTarget::Direct(expr) => pcode_expr_uses_symbol(expr, sym),
                    BranchTarget::LocalLabel(_) => false,
                }
        }
        PcodeStmt::Return(expr) => expr
            .as_ref()
            .is_some_and(|e| pcode_expr_uses_symbol(e, sym)),
        PcodeStmt::DelaySlot(_) => false,
        PcodeStmt::UserOp { args, .. } => args.iter().any(|a| pcode_expr_uses_symbol(a, sym)),
    })
}

fn pcode_expr_uses_symbol(expr: &PcodeExpr, sym: &str) -> bool {
    match expr {
        PcodeExpr::Const(..) => false,
        PcodeExpr::Sym(s) => s == sym,
        PcodeExpr::BitSlice { expr, .. }
        | PcodeExpr::Trunc { expr, .. }
        | PcodeExpr::Subpiece { expr, .. }
        | PcodeExpr::Unary(_, expr) => pcode_expr_uses_symbol(expr, sym),
        PcodeExpr::Load { addr, .. } => pcode_expr_uses_symbol(addr, sym),
        PcodeExpr::Binary(_, lhs, rhs) => {
            pcode_expr_uses_symbol(lhs, sym) || pcode_expr_uses_symbol(rhs, sym)
        }
        PcodeExpr::CallIntrinsic { args, .. } => {
            args.iter().any(|a| pcode_expr_uses_symbol(a, sym))
        }
        PcodeExpr::AddrOf { sym: s, .. } => s == sym,
    }
}
