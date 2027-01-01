use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn prepare_block_folding(&self, bid: usize) -> (FoldedInputs, BTreeSet<usize>) {
        let block = &self.zir.blocks[bid];
        let mut definitions = BTreeMap::<SsaKey, FoldedDefinition>::new();
        let mut inlined_keys = BTreeSet::<SsaKey>::new();
        let mut folded_uses = BTreeMap::<usize, usize>::new();
        let mut register_writes = BTreeMap::<String, usize>::new();

        // Track memory dependencies of the entire folded expression.
        let mut last_mem_effect = 0usize;
        let mut last_mem_rw_effect = 0usize;
        let mut folded_inputs_by_insn = FoldedInputs::new();
        let mut block_ssa_defs = BTreeMap::<SsaKey, &ZirInsn>::new();

        for (idx, insn) in block.insns.iter().enumerate() {
            let is_self_copy = insn.op == Op::Copy
                && insn.inputs.len() == 1
                && insn
                    .output
                    .as_ref()
                    .is_some_and(|out| self.fmt_var(out) == self.fmt_var(&insn.inputs[0]));
            let mut depends_on_memory = insn.op == Op::Load;
            let mut has_call_input = false;
            let mut registers: BTreeSet<String> = BTreeSet::new();
            let resolved: Vec<_> = insn
                .inputs
                .iter()
                .enumerate()
                .map(|(slot, v)| {
                    if v.space == Space::Constant
                        && (native_abi::scalar_vfp_width(insn).is_some()
                            || slot < 2
                                && matches!(
                                    insn.op,
                                    Op::FAdd
                                        | Op::FSub
                                        | Op::FMul
                                        | Op::FDiv
                                        | Op::FCmp
                                        | Op::FloatToInt
                                        | Op::Arm64Flags(
                                            zeus_ir::arm64::FlagOperation::FloatCompare
                                        )
                                        | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
                                ))
                        && let Some(text) = format_float_bits(v)
                    {
                        return FoldedValue {
                            display: FoldExpr::Text(text),
                            expression: self.expression(
                                insn.address,
                                TypeFact::Concrete(TypeKind::Float { bits: v.size * 8 }),
                                ExpressionKind::Constant { value: v.offset },
                            ),
                            predicate: None,
                        };
                    }
                    let key = (v.space, v.offset, v.version);
                    let widen_word = v.size == 8 && self.word_writes.contains(&key);
                    let allow_global = self.allow_global_for_operand(insn, slot);
                    let is_call_fold_consumer = matches!(
                        insn.op,
                        Op::Eq
                            | Op::Ne
                            | Op::ULt
                            | Op::ULe
                            | Op::SLt
                            | Op::SLe
                            | Op::CBranch
                            | Op::Return
                            | Op::Copy
                            | Op::ZExt
                            | Op::SExt
                            | Op::Trunc
                    );
                    let can_inline_call = |def: &FoldedDefinition| {
                        def.call_seq.is_none()
                            || (is_call_fold_consumer
                                && def.call_seq == Some(last_mem_rw_effect)
                                && !has_call_input
                                && !depends_on_memory)
                    };
                    let mut resolved = if v.is_ssa_trackable()
                        && v.version > 0
                        && let Some(def) = definitions.get(&key)
                        && def
                            .memory_epoch
                            .is_none_or(|epoch| epoch == last_mem_effect)
                        && can_inline_call(def)
                        && def.registers.iter().all(|reg| {
                            register_writes.get(reg).is_none_or(|&write_idx| {
                                write_idx < def.instruction
                                    || (def.single_use && write_idx == def.instruction)
                            })
                        }) {
                        depends_on_memory |= def.memory_epoch.is_some();
                        if def.call_seq.is_some() {
                            has_call_input = true;
                        }
                        registers.extend(def.registers.iter().cloned());
                        *folded_uses.entry(def.instruction).or_default() += 1;
                        def.value.clone()
                    } else {
                        if (v.is_ssa_trackable() && v.version > 0) || v.space == Space::Register {
                            registers.insert(self.fmt_var(v));
                        }
                        if widen_word {
                            let mut word = v.clone();
                            word.size = 4;
                            self.operand_value_ctx(insn.address, &word, allow_global)
                        } else {
                            self.operand_value_ctx(insn.address, v, allow_global)
                        }
                    };
                    if widen_word {
                        let literal = literal_copy(&self.expressions.borrow(), resolved.expression);
                        if let Some(value) =
                            literal.map(|value| u64::from(value as u32)).filter(|&v| {
                                v <= i32::MAX as u64
                                    || (!matches!(insn.op, Op::Shl | Op::LShr | Op::AShr)
                                        && v <= u64::from(u32::MAX))
                            })
                        {
                            return self.operand_value_ctx(
                                insn.address,
                                &VarNode::constant(value, 8),
                                allow_global,
                            );
                        }
                        let val_s = resolved.as_value_str();
                        let val_inner = strip_outer_parens(&val_s);
                        let is_u32_var = self
                            .var_c_types
                            .get(val_inner)
                            .is_some_and(|t| t.trim() == "uint32_t");
                        let has_u32_cast = is_u32_var || val_inner.starts_with("(uint32_t)");
                        let ret_is_32 = insn.op == Op::Return
                            && matches!(
                                self.ret_c_type.as_str(),
                                "int32_t" | "uint32_t" | "int" | "unsigned int"
                            );
                        let needs_64_arith = matches!(
                            insn.op,
                            Op::Shl | Op::LShr | Op::AShr | Op::Mul | Op::Add | Op::Sub
                        );
                        let atom = wrap_cast_atom_ssa(val_inner);
                        let wid_text = if ret_is_32 || !needs_64_arith {
                            if has_u32_cast {
                                val_s
                            } else {
                                format!("(uint32_t){atom}")
                            }
                        } else if has_u32_cast {
                            format!("(uint64_t){atom}")
                        } else {
                            let is_signed_var = self
                                .var_c_types
                                .get(val_inner)
                                .is_some_and(|t| t.trim() == "int32_t" || t.trim() == "int");
                            if is_signed_var {
                                format!("(uint64_t)((uint32_t){atom})")
                            } else {
                                format!("(uint64_t){atom}")
                            }
                        };
                        resolved = FoldedValue {
                            display: FoldExpr::Text(wid_text),
                            expression: self.expression(
                                insn.address,
                                TypeFact::Bits(64),
                                ExpressionKind::Operation {
                                    op: Op::ZExt,
                                    operands: vec![resolved.expression],
                                    note: None,
                                },
                            ),
                            predicate: None,
                        };
                    }
                    resolved
                })
                .collect();

            for (slot, value) in resolved.iter().enumerate() {
                folded_inputs_by_insn.insert((idx, slot), value.clone());
            }

            if insn.op.may_write_memory() {
                last_mem_effect = idx + 1;
            }
            if insn.op == Op::Load || insn.op.may_write_memory() {
                last_mem_rw_effect = idx + 1;
            }

            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && insn.op == Op::Call
                && !resolved.is_empty()
                && insn
                    .inputs
                    .first()
                    .is_some_and(|v| v.space == Space::Constant)
                && insn.note.as_deref() != Some("resolved virtual call")
            {
                let key = (out.space, out.offset, out.version);
                let total_uses = self.use_counts.get(&key).copied().unwrap_or(0);
                let target_addr = insn.inputs[0].offset;
                let raw_name = self.analysis.display_name(target_addr);
                let is_special_runtime = (self.fold_arc
                    && raw_name
                        .and_then(apple_runtime::classify_arc_call)
                        .is_some())
                    || raw_name.is_some_and(|n| {
                        n.starts_with("swift_")
                            || n.starts_with("_swift_")
                            || n.starts_with("objc_")
                    });
                if total_uses == 1
                    && !self.unresolved_call_orders.contains(&target_addr)
                    && !is_special_runtime
                {
                    let (callee, args, arg_exprs) =
                        self.format_direct_call_parts(target_addr, &resolved[1..]);
                    let call_expr = format!("{callee}({})", args.join(", "));
                    let expression = self.expression(
                        insn.address,
                        self.inferred_types.for_value(out),
                        ExpressionKind::Call {
                            target: callee,
                            args: arg_exprs,
                        },
                    );
                    self.expressions.borrow_mut()[expression].format_override =
                        Some(call_expr.clone());
                    inlined_keys.insert(key);
                    definitions.insert(
                        key,
                        FoldedDefinition {
                            instruction: idx,
                            single_use: true,
                            memory_epoch: Some(last_mem_effect),
                            call_seq: Some(last_mem_rw_effect),
                            registers,
                            value: FoldedValue {
                                display: FoldExpr::Text(call_expr),
                                expression,
                                predicate: None,
                            },
                        },
                    );
                    if out.is_ssa_trackable() && out.version > 0 {
                        block_ssa_defs.insert(key, insn);
                    }
                    if matches!(out.space, Space::Register | Space::Temp) {
                        register_writes.insert(self.fmt_var(out), idx);
                    }
                    continue;
                }
            }

            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && !self
                    .stack_addrs
                    .contains_key(&(out.space, out.offset, out.version))
                && is_pure_foldable(insn.op)
            {
                let key = (out.space, out.offset, out.version);
                let total_uses = self.use_counts.get(&key).copied().unwrap_or(0);
                let always_fold =
                    total_uses == 1 || (out.space == Space::Temp && !depends_on_memory);
                let maybe_multi_addr = !always_fold
                    && !depends_on_memory
                    && (2..=8).contains(&total_uses)
                    && matches!(insn.op, Op::Add | Op::Sub | Op::Copy);
                if (always_fold || maybe_multi_addr)
                    && let Some(display) =
                        self.build_pure_expr(insn, &resolved, &block_ssa_defs, &inlined_keys)
                    && (always_fold || self.is_foldable_struct_or_global_addr(&display))
                {
                    let is_bool_logic = matches!(insn.op, Op::And | Op::Or)
                        && out.size == 1
                        && resolved.len() >= 2
                        && {
                            let exprs = self.expressions.borrow();
                            is_boolean_folded_value(&exprs, &resolved[0])
                                && is_boolean_folded_value(&exprs, &resolved[1])
                        };
                    let (ty, kind) = if is_bool_logic {
                        let left = resolved[0].expression;
                        let right = resolved[1].expression;
                        let k = if insn.op == Op::Or {
                            ExpressionKind::LogicalOr { left, right }
                        } else {
                            ExpressionKind::LogicalAnd { left, right }
                        };
                        (TypeFact::Concrete(TypeKind::Bool), k)
                    } else {
                        (
                            self.inferred_types.for_value(out),
                            ExpressionKind::Operation {
                                op: insn.op,
                                operands: resolved.iter().map(|value| value.expression).collect(),
                                note: insn.note.clone(),
                            },
                        )
                    };
                    let expression = self.expression(insn.address, ty, kind);
                    if insn.op == Op::Load {
                        let disp_s = display.as_value_str();
                        if !disp_s.starts_with("*(") {
                            self.expressions.borrow_mut()[expression].format_override =
                                Some(disp_s);
                        }
                    } else if matches!(
                        insn.op,
                        Op::FCmp
                            | Op::X86Condition(_)
                            | Op::Arm64Condition(_)
                            | Op::X86Flags(_)
                            | Op::Arm64Flags(_)
                            | Op::UMulH
                            | Op::SMulH
                            | Op::UAddCarry
                            | Op::InsertBits
                            | Op::Vector(_)
                    ) {
                        self.expressions.borrow_mut()[expression].format_override =
                            Some(display.as_value_str());
                    }
                    let predicate = if insn.op == Op::Copy {
                        resolved.first().and_then(|v| v.predicate.clone())
                    } else if matches!(
                        insn.op,
                        Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                    ) && resolved.len() >= 2
                    {
                        let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                        let w = insn
                            .inputs
                            .iter()
                            .take(2)
                            .map(|v| v.size)
                            .filter(|&s| s > 0)
                            .min()
                            .unwrap_or(8);
                        let left_s = strip_outer_parens(&resolved[0].as_value_str()).to_owned();
                        let right_s = strip_outer_parens(&resolved[1].as_value_str()).to_owned();
                        let sym = binop_sym(insn.op);
                        let lifted_range = if matches!(insn.op, Op::ULt | Op::ULe) {
                            if insn.inputs[1].space == Space::Constant {
                                crate::idioms::try_lift_range_check_structured(
                                    &left_s,
                                    sym,
                                    insn.inputs[1].offset,
                                    w.saturating_mul(8),
                                    self.inferred_types.is_signed(&insn.inputs[0]),
                                )
                            } else if insn.inputs[0].space == Space::Constant {
                                crate::idioms::try_lift_range_check_structured(
                                    &right_s,
                                    flip_cmp_sym(sym),
                                    insn.inputs[0].offset,
                                    w.saturating_mul(8),
                                    self.inferred_types.is_signed(&insn.inputs[1]),
                                )
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(rc) = lifted_range {
                            let base_var = self.expression(
                                insn.address,
                                TypeFact::Concrete(TypeKind::Int {
                                    bits: rc.width_bytes.saturating_mul(8),
                                    signed: rc.signed,
                                }),
                                ExpressionKind::Variable {
                                    name: rc.inner_var.clone(),
                                    space: Space::Temp,
                                    offset: 0,
                                    version: 0,
                                    bits: rc.width_bytes.saturating_mul(8),
                                },
                            );
                            let lhs_expr = if let Some(cbits) = rc.signed_cast_bits {
                                self.expression(
                                    insn.address,
                                    TypeFact::Concrete(TypeKind::Int {
                                        bits: cbits,
                                        signed: true,
                                    }),
                                    ExpressionKind::Cast {
                                        target_type: format!("int{cbits}_t"),
                                        operand: base_var,
                                    },
                                )
                            } else {
                                base_var
                            };
                            let const_ty = TypeFact::Concrete(TypeKind::Int {
                                bits: rc.width_bytes.saturating_mul(8),
                                signed: rc.signed,
                            });
                            let rhs1_expr = self.expression(
                                insn.address,
                                const_ty.clone(),
                                ExpressionKind::Constant { value: rc.rhs1_val },
                            );
                            let rhs2_expr = self.expression(
                                insn.address,
                                const_ty,
                                ExpressionKind::Constant { value: rc.rhs2_val },
                            );
                            let c1 = Predicate {
                                expression,
                                comparison: Some(Comparison {
                                    left: lhs_expr,
                                    right: rhs1_expr,
                                    symbol: rc.op1,
                                    signed: rc.signed,
                                    width: rc.width_bytes,
                                    left_unsigned: !rc.signed,
                                    right_unsigned: !rc.signed,
                                }),
                                tree: None,
                            };
                            let c2 = Predicate {
                                expression,
                                comparison: Some(Comparison {
                                    left: lhs_expr,
                                    right: rhs2_expr,
                                    symbol: rc.op2,
                                    signed: rc.signed,
                                    width: rc.width_bytes,
                                    left_unsigned: !rc.signed,
                                    right_unsigned: !rc.signed,
                                }),
                                tree: None,
                            };
                            Some(Predicate {
                                expression,
                                comparison: None,
                                tree: Some(if rc.is_or {
                                    PredicateTree::Or(vec![c1, c2])
                                } else {
                                    PredicateTree::And(vec![c1, c2])
                                }),
                            })
                        } else {
                            let (l_un, r_un) = if signed {
                                (false, false)
                            } else {
                                (
                                    self.is_concretely_unsigned_for_cmp(
                                        &insn.inputs[0],
                                        w,
                                        &left_s,
                                    ),
                                    self.is_concretely_unsigned_for_cmp(
                                        &insn.inputs[1],
                                        w,
                                        &right_s,
                                    ),
                                )
                            };
                            Some(Predicate {
                                expression,
                                comparison: Some(Comparison {
                                    left: resolved[0].expression,
                                    right: resolved[1].expression,
                                    symbol: sym,
                                    signed,
                                    width: w,
                                    left_unsigned: l_un,
                                    right_unsigned: r_un,
                                }),
                                tree: None,
                            })
                        }
                    } else if is_bool_logic {
                        let is_or = insn.op == Op::Or;
                        let mut items = Vec::new();
                        for child in &resolved[..2] {
                            let child_pred = child.predicate.clone().unwrap_or(Predicate {
                                expression: child.expression,
                                comparison: None,
                                tree: None,
                            });
                            match &child_pred.tree {
                                Some(PredicateTree::Or(sub)) if is_or => {
                                    items.extend(sub.iter().cloned())
                                }
                                Some(PredicateTree::And(sub)) if !is_or => {
                                    items.extend(sub.iter().cloned())
                                }
                                _ => items.push(child_pred),
                            }
                        }
                        Some(Predicate {
                            expression,
                            comparison: None,
                            tree: Some(if is_or {
                                PredicateTree::Or(items)
                            } else {
                                PredicateTree::And(items)
                            }),
                        })
                    } else {
                        None
                    };
                    inlined_keys.insert(key);
                    definitions.insert(
                        key,
                        FoldedDefinition {
                            instruction: idx,
                            single_use: total_uses == 1,
                            memory_epoch: depends_on_memory.then_some(last_mem_effect),
                            call_seq: None,
                            registers,
                            value: FoldedValue {
                                display,
                                expression,
                                predicate,
                            },
                        },
                    );
                }
            }
            if let Some(out) = &insn.output {
                if out.is_ssa_trackable() && out.version > 0 {
                    block_ssa_defs.insert((out.space, out.offset, out.version), insn);
                }
                if matches!(out.space, Space::Register | Space::Temp) && !is_self_copy {
                    register_writes.insert(self.fmt_var(out), idx);
                }
            }
        }
        // A rendered local can represent multiple SSA versions. Keep a definition when any use
        // cannot inline it across a redefinition, memory effect, or basic-block boundary.
        let inline_at_def = folded_uses
            .into_iter()
            .filter_map(|(index, uses)| {
                let out = block.insns[index].output.as_ref()?;
                let total = self.use_counts.get(&(out.space, out.offset, out.version))?;
                (uses == *total).then_some(index)
            })
            .collect();
        (folded_inputs_by_insn, inline_at_def)
    }

    pub(super) fn record_called_extern(&self, name: &str, ret_ty: &str) {
        self.called_externs
            .borrow_mut()
            .entry(name.to_owned())
            .and_modify(|existing| {
                if existing == "void" && ret_ty != "void" {
                    *existing = ret_ty.to_owned();
                }
            })
            .or_insert_with(|| ret_ty.to_owned());
    }

    pub(super) fn clean_call_symbol_name(raw: &str) -> String {
        let mut s = raw.trim();
        if let Some((dll, sym)) = s.rsplit_once('!')
            && !dll.is_empty()
            && !sym.is_empty()
            && !sym.starts_with("ordinal ")
        {
            s = sym;
        }
        s = s
            .strip_prefix("__imp__")
            .or_else(|| s.strip_prefix("__imp_"))
            .or_else(|| s.strip_prefix("_imp__"))
            .unwrap_or(s);
        identifier(s)
    }

    pub(super) fn call_target_name(&self, target_addr: u64) -> String {
        if let Some(raw) = self.analysis.display_name(target_addr) {
            return Self::clean_call_symbol_name(raw);
        }
        if let Some(got) = self.analysis.layout.elf_got_imports.get(&target_addr) {
            return Self::clean_call_symbol_name(got);
        }
        let mut cur = target_addr;
        let mut resolved_internal: Option<u64> = None;
        let mut visited = [0u64; 4];
        for hop in 0..visited.len() {
            if visited[..hop].contains(&cur) {
                break;
            }
            visited[hop] = cur;
            let Some(func) = self
                .analysis
                .function(cur)
                .filter(|f| f.start == cur && f.end.saturating_sub(f.start) <= 16)
            else {
                break;
            };
            let Ok(entry) = self.analysis.function_entry_instructions(func, 2) else {
                break;
            };
            let jmp = match entry.as_ref() {
                [j] => Some(j),
                [e, j] if e.mnemonic == "endbr64" => Some(j),
                _ => None,
            };
            let Some(direct) = jmp
                .filter(|j| j.flow == zeus_arch::decode::Flow::Jump)
                .and_then(|j| j.target)
            else {
                break;
            };
            if direct == cur {
                break;
            }
            if let Some(raw) = self.analysis.display_name(direct).or_else(|| {
                self.analysis
                    .layout
                    .elf_got_imports
                    .get(&direct)
                    .map(String::as_str)
            }) {
                let clean = Self::clean_call_symbol_name(raw);
                if !clean.starts_with("sub_") {
                    return clean;
                }
            }
            if self.analysis.function(direct).is_some() {
                resolved_internal = Some(direct);
            }
            cur = direct;
        }
        if let Some(direct) = resolved_internal {
            return format!("sub_{direct:X}");
        }
        format!("sub_{target_addr:X}")
    }

    pub(super) fn find_ssa_def<'b>(
        &'b self,
        key: SsaKey,
        local_defs: &'b BTreeMap<SsaKey, &'b ZirInsn>,
    ) -> Option<&'b ZirInsn> {
        if let Some(&insn) = local_defs.get(&key) {
            return Some(insn);
        }
        for block in &self.zir.blocks {
            for insn in &block.insns {
                if let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                    && (out.space, out.offset, out.version) == key
                {
                    return Some(insn);
                }
            }
        }
        None
    }

    pub(super) fn resolve_const_expr_addr(
        &self,
        var: &VarNode,
        ssa_defs: &BTreeMap<SsaKey, &ZirInsn>,
        depth: usize,
    ) -> Option<u64> {
        if depth == 0 {
            return None;
        }
        if var.space == Space::Constant {
            return Some(var.offset);
        }
        if !var.is_ssa_trackable() || var.version == 0 {
            return None;
        }
        let def = self.find_ssa_def((var.space, var.offset, var.version), ssa_defs)?;
        match def.op {
            Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                self.resolve_const_expr_addr(def.inputs.first()?, ssa_defs, depth - 1)
            }
            Op::Add if def.inputs.len() >= 2 => {
                let a = self.resolve_const_expr_addr(&def.inputs[0], ssa_defs, depth - 1)?;
                let b = self.resolve_const_expr_addr(&def.inputs[1], ssa_defs, depth - 1)?;
                Some(a.wrapping_add(b))
            }
            Op::Sub if def.inputs.len() >= 2 => {
                let a = self.resolve_const_expr_addr(&def.inputs[0], ssa_defs, depth - 1)?;
                let b = self.resolve_const_expr_addr(&def.inputs[1], ssa_defs, depth - 1)?;
                Some(a.wrapping_sub(b))
            }
            _ => None,
        }
    }

    pub(super) fn resolve_indirect_slot_addr(&self, slot_va: u64) -> Option<(Option<u64>, String)> {
        if let Some(&target) = self
            .analysis
            .layout
            .elf_ifuncs
            .get(&slot_va)
            .or_else(|| self.analysis.layout.elf_relative_targets.get(&slot_va))
        {
            return Some((Some(target), self.call_target_name(target)));
        }
        if let Some(got) = self.analysis.layout.elf_got_imports.get(&slot_va) {
            return Some((Some(slot_va), Self::clean_call_symbol_name(got)));
        }
        if let Some(raw) = self.analysis.display_name(slot_va) {
            return Some((Some(slot_va), Self::clean_call_symbol_name(raw)));
        }
        if let Some((local_start, local_end)) = self.analysis.layout.elf_mips_local_got_range {
            let ptr_bytes = usize::try_from(self.pointer_bytes()).unwrap_or(4);
            let step = ptr_bytes as u64;
            if step > 0
                && slot_va >= local_start
                && slot_va < local_end
                && slot_va.is_multiple_of(step)
            {
                let bytes = self.analysis.bytes_at(slot_va, ptr_bytes);
                if bytes.len() == ptr_bytes {
                    let target_va = if ptr_bytes == 8 {
                        let arr: [u8; 8] = bytes.try_into().ok()?;
                        match self.analysis.layout.endian {
                            zeus_core::arch::Endian::Big => u64::from_be_bytes(arr),
                            zeus_core::arch::Endian::Little => u64::from_le_bytes(arr),
                        }
                    } else {
                        let arr: [u8; 4] = bytes.try_into().ok()?;
                        u64::from(match self.analysis.layout.endian {
                            zeus_core::arch::Endian::Big => u32::from_be_bytes(arr),
                            zeus_core::arch::Endian::Little => u32::from_le_bytes(arr),
                        })
                    };
                    if target_va != 0
                        && self
                            .analysis
                            .layout
                            .section(target_va)
                            .is_some_and(|s| s.executable)
                        && self.analysis.function(target_va).is_some()
                    {
                        return Some((Some(target_va), self.call_target_name(target_va)));
                    }
                }
            }
        }
        if self
            .analysis
            .layout
            .section(slot_va)
            .is_some_and(|s| !s.executable && !s.writable)
        {
            let ptr_bytes = usize::try_from(self.pointer_bytes()).unwrap_or(8);
            let bytes = self.analysis.bytes_at(slot_va, ptr_bytes);
            if bytes.len() == ptr_bytes {
                let target_va = if ptr_bytes == 8 {
                    let arr: [u8; 8] = bytes.try_into().ok()?;
                    match self.analysis.layout.endian {
                        zeus_core::arch::Endian::Big => u64::from_be_bytes(arr),
                        zeus_core::arch::Endian::Little => u64::from_le_bytes(arr),
                    }
                } else {
                    let arr: [u8; 4] = bytes.try_into().ok()?;
                    u64::from(match self.analysis.layout.endian {
                        zeus_core::arch::Endian::Big => u32::from_be_bytes(arr),
                        zeus_core::arch::Endian::Little => u32::from_le_bytes(arr),
                    })
                };
                if target_va != 0
                    && self
                        .analysis
                        .layout
                        .section(target_va)
                        .is_some_and(|s| s.executable)
                    && self.analysis.function(target_va).is_some()
                {
                    return Some((Some(target_va), self.call_target_name(target_va)));
                }
            }
        }
        None
    }

    pub(super) fn resolve_indirect_symbol(
        &self,
        target_var: &VarNode,
        ssa_defs: &BTreeMap<SsaKey, &ZirInsn>,
    ) -> Option<String> {
        let mut cur = target_var;
        for _ in 0..8 {
            if cur.space == Space::Constant {
                if let Some(raw) = self.analysis.display_name(cur.offset) {
                    return Some(Self::clean_call_symbol_name(raw));
                }
                if let Some(got) = self.analysis.layout.elf_got_imports.get(&cur.offset) {
                    return Some(Self::clean_call_symbol_name(got));
                }
                if self
                    .analysis
                    .layout
                    .section(cur.offset)
                    .is_some_and(|s| s.executable)
                    && self.analysis.function(cur.offset).is_some()
                {
                    return Some(format!("sub_{:X}", cur.offset));
                }
                return None;
            }
            if cur.is_ssa_trackable()
                && cur.version > 0
                && let Some(def) = self.find_ssa_def((cur.space, cur.offset, cur.version), ssa_defs)
            {
                if matches!(def.op, Op::Copy | Op::ZExt | Op::SExt | Op::Trunc)
                    && !def.inputs.is_empty()
                {
                    cur = &def.inputs[0];
                    continue;
                }
                if def.op == Op::Add
                    && let Some(addr) = self.resolve_const_expr_addr(cur, ssa_defs, 6)
                    && self
                        .analysis
                        .layout
                        .section(addr)
                        .is_some_and(|s| s.executable)
                {
                    return Some(self.call_target_name(addr));
                }
                if def.op == Op::Load
                    && let Some(ptr) = def.inputs.first()
                    && let Some(slot_va) = self.resolve_const_expr_addr(ptr, ssa_defs, 6)
                    && let Some((_, sym)) = self.resolve_indirect_slot_addr(slot_va)
                {
                    return Some(sym);
                }
            }
            break;
        }
        None
    }

    pub(super) fn is_callable_fp_target(&self, target: &str) -> bool {
        let t = strip_outer_parens(target.trim());
        if self.global_fn_ptrs.values().any(|g| g == t) {
            return true;
        }
        if self
            .var_c_types
            .get(t)
            .is_some_and(|ty| is_fn_ptr_c_type(ty))
        {
            return true;
        }
        if let Some((base, field)) = t.rsplit_once('.').or_else(|| t.rsplit_once("->")) {
            let base = strip_outer_parens(base.trim());
            let sty = self.var_c_types.get(base).cloned().or_else(|| {
                self.global_structs
                    .values()
                    .find(|(_, gname, _)| gname == base)
                    .map(|_| {
                        let base_nm = crate::ssa_decompile::types_structs::auto_struct_type_name(
                            &self.zir.name,
                            0,
                        );
                        let prefix = base_nm
                            .rsplit_once('_')
                            .map_or(base_nm.as_str(), |(p, _)| p);
                        format!("struct {prefix}_")
                    })
            });
            if let Some(st) = sty {
                let norm = st.trim().trim_end_matches('*').trim().to_owned();
                if self
                    .struct_field_types
                    .get(&(norm, field.trim().to_owned()))
                    .is_some_and(|fty| is_fn_ptr_c_type(fty))
                {
                    return true;
                }
            }
            if self
                .struct_field_types
                .iter()
                .any(|((_, fname), fty)| fname == field.trim() && is_fn_ptr_c_type(fty))
                && self.global_structs.values().any(|(_, gname, fields)| {
                    gname == base && fields.values().any(|f| f == field.trim())
                })
            {
                return true;
            }
        }
        false
    }

    pub(super) fn format_direct_call_parts(
        &self,
        target_addr: u64,
        arg_vals: &[FoldedValue],
    ) -> (String, Vec<String>, Vec<ExprId>) {
        let callee = self.call_target_name(target_addr);
        let sig = self.call_signatures.get(&target_addr).copied();
        let ret_ty = sig
            .and_then(|s| render_type_name(&s.return_type))
            .map(|s| normalize_c_type(&s))
            .unwrap_or_else(|| "uintptr_t".into());
        self.record_called_extern(&callee, &ret_ty);
        let mut args: Vec<String> = arg_vals
            .iter()
            .enumerate()
            .map(|(slot_idx, val)| {
                let raw = self
                    .call_field_address(target_addr, slot_idx, &val.display)
                    .unwrap_or_else(|| strip_outer_parens(&val.as_value_str()).to_owned());
                let target_pty = sig
                    .and_then(|s| s.params.get(slot_idx))
                    .and_then(|(_, param_ty)| render_type_name(param_ty))
                    .filter(|p| p.trim() != "void")
                    .or_else(|| c_std_param_type(&callee, slot_idx).map(str::to_owned));
                if let Some(pty) = target_pty {
                    let norm_p = normalize_c_type(&pty);
                    if matches!(norm_p.as_str(), "float" | "double") {
                        return coerce_fp_bits_if_needed(
                            &raw,
                            &norm_p,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                    }
                    return coerce_for_target_with_fields(
                        &raw,
                        &pty,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                }
                raw
            })
            .collect();
        let mut exprs: Vec<ExprId> = arg_vals.iter().map(|v| v.expression).collect();
        for i in 0..args.len().saturating_sub(1) {
            let trimmed = args[i].trim();
            let rodata_addr = trimmed
                .strip_prefix("&g_")
                .or_else(|| trimmed.strip_prefix("g_"))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok());
            let slice_len = parse_const_len_arg(&args[i + 1]);
            if let (Some(addr), Some(len)) = (rodata_addr, slice_len)
                && let Some(text) = try_read_rodata_utf8_slice(self.analysis, addr, len)
            {
                args[i] = format_c_string_literal(&text);
                let expr_addr = self.expressions.borrow()[exprs[i]].address;
                exprs[i] = self.expression(
                    expr_addr,
                    TypeFact::Concrete(TypeKind::Pointer(Box::new(TypeKind::Int {
                        signed: true,
                        bits: 8,
                    }))),
                    ExpressionKind::StringLiteral { value: text },
                );
            }
        }
        (callee, args, exprs)
    }

    pub(super) fn resolve_stack_name(&self, raw_slot: String) -> String {
        self.stack_renames
            .get(&raw_slot)
            .cloned()
            .unwrap_or(raw_slot)
    }

    pub(super) fn is_mapped_low_data_addr(&self, addr: u64) -> bool {
        self.zir.architecture != zeus_core::arch::Architecture::Wasm
            && addr > 0
            && addr < 0x1000
            && self.analysis.layout.section(addr).is_some_and(|sec| {
                sec.address > 0
                    && !sec.executable
                    && !sec.writable
                    && sec.name != "__PAGEZERO"
                    && sec.group != "__PAGEZERO"
                    && !is_metadata_section_name(&sec.name)
            })
    }

    pub(super) fn resolve_global_at(&self, addr: u64) -> Option<(u64, String, i64)> {
        if addr == 0 || (addr < 0x1000 && !self.is_mapped_low_data_addr(addr)) {
            return None;
        }
        let non_internal_display = |target: u64| -> Option<String> {
            self.analysis
                .display_name(target)
                .filter(|sym| !sym.starts_with('.'))
                .map(identifier)
        };
        if let Some((kind, name)) = self.uefi_ctx.global_name(addr) {
            self.used_uefi
                .borrow_mut()
                .record_global(addr, kind, name.to_owned());
            return Some((addr, name.to_owned(), 0));
        }
        if self.type_library.data_object_types.contains_key(&addr) {
            let name = non_internal_display(addr).unwrap_or_else(|| format!("g_{addr:X}"));
            return Some((addr, name, 0));
        }
        let ptr_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
        for (&base, ty) in &self.type_library.data_object_types {
            if addr >= base
                && let Ok(layout) = compute_layout(ty, self.type_library, ptr_bytes)
                && addr.saturating_sub(base) < layout.size
                && let Ok(off) = i64::try_from(addr - base)
            {
                let name = non_internal_display(base).unwrap_or_else(|| format!("g_{base:X}"));
                return Some((base, name, off));
            }
        }
        for (&base, (size, gname, _)) in &self.global_structs {
            if addr >= base
                && addr.saturating_sub(base) < *size
                && let Ok(off) = i64::try_from(addr - base)
            {
                return Some((base, gname.clone(), off));
            }
        }
        if self.analysis.string_or_rodata_at(addr).is_some() {
            return None;
        }
        if let Some(name) = non_internal_display(addr)
            && self
                .analysis
                .layout
                .section(addr)
                .is_some_and(|sec| !sec.executable && !is_metadata_section_name(&sec.name))
        {
            return Some((addr, name, 0));
        }
        if let Some(sec) = self.analysis.layout.section(addr)
            && !sec.executable
            && !is_metadata_section_name(&sec.name)
            && (self.zir.architecture != zeus_core::arch::Architecture::Wasm || sec.file_size > 0)
        {
            let gname = self
                .analysis
                .display_name(addr)
                .map(identifier)
                .unwrap_or_else(|| format!("g_{addr:X}"));
            return Some((addr, gname, 0));
        }
        None
    }

    pub(super) fn var_to_fold_expr(&self, var: &VarNode) -> FoldExpr {
        self.var_to_fold_expr_ctx(var, true)
    }

    pub(super) fn var_to_fold_expr_ctx(&self, var: &VarNode, allow_global: bool) -> FoldExpr {
        if var.space == Space::Stack {
            let name = self.resolve_stack_name(stack_node_name(var));
            let is_array = self.stack_buffer_names.contains(&name);
            return FoldExpr::StackSlot { name, is_array };
        }
        if var.is_ssa_trackable()
            && var.version > 0
            && let Some((_, sname)) = self.stack_addrs.get(&(var.space, var.offset, var.version))
        {
            let name = self.resolve_stack_name(sname.clone());
            let is_array = self.stack_buffer_names.contains(&name);
            return FoldExpr::StackSlot { name, is_array };
        }
        let ptr_bytes = (self.analysis.layout.bits / 8).max(4) as u16;
        if allow_global
            && var.space == Space::Constant
            && (var.offset >= 0x1000 || var.size >= ptr_bytes)
            && let Some((base, gname, off)) = self.resolve_global_at(var.offset)
        {
            let is_struct_or_typed = self.global_structs.contains_key(&base)
                || self.type_library.data_object_types.contains_key(&base);
            let raw = if is_struct_or_typed {
                if off == 0 {
                    format!("&{gname}")
                } else {
                    format!("((uintptr_t)&{gname} + 0x{off:X})")
                }
            } else if off == 0 {
                gname.clone()
            } else {
                format!("({gname} + 0x{off:X})")
            };
            return FoldExpr::GlobalAddr {
                addr: base,
                name: gname,
                offset: off,
                index: None,
                raw,
            };
        }
        let raw = self.fmt_var_ctx(var, allow_global);
        let has_rich_var = |name: &str| {
            self.struct_fields.contains_key(name)
                || self.typed_pointer_elems.contains_key(name)
                || self.array_structs.contains_key(name)
                || self.union_fields.contains_key(name)
                || self.var_pointee_types.contains_key(name)
        };
        if has_rich_var(&raw) {
            return FoldExpr::FieldBase {
                param: raw.clone(),
                offset: self.var_pointer_bias.get(&raw).copied().unwrap_or(0),
                index: None,
                raw,
            };
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
            && has_rich_var(param)
        {
            return FoldExpr::FieldBase {
                param: param.clone(),
                offset: self.var_pointer_bias.get(param).copied().unwrap_or(0),
                index: None,
                raw,
            };
        }
        FoldExpr::Text(raw)
    }

    pub(super) fn is_packed_field(&self, ptr_ty: &str, fname: &str) -> bool {
        let Some(sname) = ptr_ty
            .trim()
            .strip_suffix('*')
            .map(str::trim)
            .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())
        else {
            return false;
        };
        let bare = sname
            .strip_prefix("struct ")
            .or_else(|| sname.strip_prefix("union "))
            .unwrap_or(sname);
        self.packed_struct_fields
            .contains(&(bare.to_owned(), "*".to_owned()))
            || self
                .packed_struct_fields
                .contains(&(bare.to_owned(), fname.to_owned()))
            || fname.split(['.', '[']).next().is_some_and(|root| {
                self.packed_struct_fields
                    .contains(&(bare.to_owned(), root.to_owned()))
            })
    }

    pub(super) fn try_format_struct_field_addr(
        &self,
        dst: &str,
        param: &str,
        total_off: u64,
    ) -> Option<String> {
        let dst_ty = self.var_c_types.get(dst)?;
        let param_ty = self.var_c_types.get(param)?;
        if param_ty.trim_start().starts_with("const ") {
            return None;
        }
        let sname = param_ty
            .trim()
            .strip_suffix('*')
            .map(str::trim)
            .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())?;
        let dst_elem_sz = pointer_elem_size(dst_ty).and_then(|b| u16::try_from(b).ok());
        let cand_fname = self
            .struct_fields
            .get(param)
            .and_then(|f| f.get(&total_off))
            .filter(|fnm| !fnm.contains('.'))
            .cloned()
            .or_else(|| {
                let sz = dst_elem_sz?;
                self.union_fields
                    .get(param)
                    .and_then(|u| u.get(&(total_off, sz)))
                    .filter(|fnm| !fnm.contains('['))
                    .cloned()
            })?;
        if self.is_packed_field(param_ty, &cand_fname) {
            return None;
        }
        let fty = resolve_struct_field_addr_type(&self.struct_field_types, sname, &cand_fname)?;
        let ndst = normalize_c_type(dst_ty);
        let nfield_ptr = normalize_c_type(&format!("{fty} *"));
        if ndst == "void *" || ndst == nfield_ptr {
            return Some(format!("{dst} = &{param}->{cand_fname};"));
        }
        // Handle same-width signedness mismatch (e.g. `uint32_t *` dst vs `int32_t` field): saves 1 cast.
        if let (Some(dsz), Some(fsz)) = (
            pointer_elem_size(&ndst),
            scalar_c_int_bits(&fty).map(|(b, _)| u64::from(b / 8)),
        ) && dsz == fsz
            && is_pointer_c_type(&ndst)
            && !is_fn_ptr_c_type(&ndst)
        {
            return Some(format!("{dst} = ({ndst})&{param}->{cand_fname};"));
        }
        None
    }

    pub(super) fn format_zext_clean(&self, insn: &ZirInsn, inner: &str) -> String {
        if insn.op == Op::ZExt
            && let Some(in_var) = insn.inputs.first()
            && in_var.size <= 2
        {
            let trimmed = inner.trim();
            let is_typed_narrow_access = (trimmed.contains('[') && trimmed.ends_with(']'))
                || (!trimmed.starts_with("*(")
                    && (trimmed.contains("->") || trimmed.contains('.')));
            if is_typed_narrow_access {
                return inner.to_owned();
            }
        }
        format_integer_conversion_typed_with_fields(
            insn,
            inner,
            &self.var_c_types,
            &self.struct_field_types,
        )
    }

    pub(super) fn build_pure_expr(
        &self,
        insn: &ZirInsn,
        inputs: &[FoldedValue],
        ssa_defs: &BTreeMap<SsaKey, &ZirInsn>,
        inlined_keys: &BTreeSet<SsaKey>,
    ) -> Option<FoldExpr> {
        let arg = |i: usize| {
            inputs
                .get(i)
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| "0".into())
        };
        match insn.op {
            Op::Copy => inputs.first().map(|value| value.display.clone()),
            Op::ZExt | Op::SExt | Op::Trunc => {
                if insn.op == Op::ZExt
                    && matches!(
                        self.zir.architecture,
                        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
                    )
                {
                    if insn.note.as_deref() == Some("cvtsi32_si128") {
                        return Some(FoldExpr::Text(format!("_mm_cvtsi32_si128({})", arg(0))));
                    }
                    if insn.note.as_deref() == Some("loadl_epi64") {
                        let a0 = arg(0);
                        let trimmed = a0.trim();
                        for pfx in ["*(const uint64_t *)", "*(uint64_t *)"] {
                            if let Some(rest) = trimmed.strip_prefix(pfx) {
                                return Some(FoldExpr::Text(format!(
                                    "_mm_loadl_epi64({})",
                                    wrap_cast_atom_ssa(rest)
                                )));
                            }
                        }
                        let is_plain_lvalue = !trimmed.is_empty()
                            && trimmed
                                .bytes()
                                .next()
                                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                            && !trimmed.contains([
                                '(', ')', '+', '-', '*', '/', '%', '&', '|', '^', '<', '>', '?',
                                ':', ' ',
                            ]);
                        if is_plain_lvalue {
                            return Some(FoldExpr::Text(format!("_mm_loadl_epi64(&({trimmed}))")));
                        }
                        return Some(FoldExpr::Text(format!(
                            "((unsigned __int128)(uint64_t)({trimmed}))"
                        )));
                    }
                }
                if insn.op == Op::ZExt
                    && let (Some(out_v), Some(in_v)) = (insn.output.as_ref(), insn.inputs.first())
                    && out_v.size == 16
                    && matches!(in_v.size, 4 | 8)
                    && matches!(
                        self.inferred_types.for_value(out_v),
                        TypeFact::Concrete(TypeKind::Float { .. })
                    )
                {
                    let inner = arg(0);
                    let helper = if in_v.size == 4 {
                        "float_from_bits"
                    } else {
                        "double_from_bits"
                    };
                    let coerced = coerce_fp_bits_if_needed(
                        &inner,
                        if in_v.size == 4 { "float" } else { "double" },
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                    if coerced != inner.trim() || coerced.starts_with(helper) {
                        return Some(FoldExpr::Text(coerced));
                    }
                }
                Some(FoldExpr::Text(self.format_zext_clean(insn, &arg(0))))
            }
            Op::IntToFloat => {
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                if self.zir.architecture == zeus_core::arch::Architecture::Wasm {
                    let in_bits = insn.inputs.first().map_or(32, |v| v.size * 8);
                    let int_ty = c_int_type(insn.note.as_deref() != Some("unsigned"), in_bits);
                    Some(FoldExpr::Text(format!("({ty})({int_ty})({operand})")))
                } else {
                    Some(FoldExpr::Text(format!("({ty})({operand})")))
                }
            }
            Op::FloatToInt => {
                let bits = insn.output.as_ref().map_or(64, |v| v.size * 8);
                let ty = c_int_type(insn.note.as_deref() != Some("unsigned"), bits);
                let src = if self.zir.architecture == zeus_core::arch::Architecture::Wasm {
                    let fp_ty = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                        "float"
                    } else {
                        "double"
                    };
                    coerce_fp_bits_if_needed(
                        &arg(0),
                        fp_ty,
                        &self.var_c_types,
                        &self.struct_field_types,
                    )
                } else {
                    arg(0)
                };
                Some(FoldExpr::Text(format!("({ty})({src})")))
            }
            Op::Neg => {
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                Some(FoldExpr::Text(format!("-({operand})")))
            }
            Op::Not => {
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                Some(FoldExpr::Text(format!("~({operand})")))
            }
            Op::Load => {
                let ptr = &inputs.first()?.display;
                let value = insn.output.as_ref()?;
                let text = self
                    .format_simd_load(insn, ptr, value)
                    .unwrap_or_else(|| self.format_memory_target(ptr, value));
                Some(FoldExpr::Text(text))
            }
            Op::Select if inputs.len() >= 3 => {
                if let Some(cmp_def) = insn.inputs.first().and_then(|c| {
                    c.is_ssa_trackable()
                        .then(|| ssa_defs.get(&(c.space, c.offset, c.version)).copied())
                        .flatten()
                }) && cmp_def.inputs.len() >= 2
                    && let Some(pred) = &inputs[0].predicate
                    && let Some(cmp) = &pred.comparison
                    && let Some(lifted) = {
                        let exprs = self.expressions.borrow();
                        let cmp_l = render_expr(&exprs, cmp.left);
                        let cmp_r = render_expr(&exprs, cmp.right);
                        crate::idioms::try_lift_select_idiom(
                            cmp_def.op,
                            &cmp_l,
                            &cmp_r,
                            &arg(1),
                            &arg(2),
                        )
                    }
                    .filter(|s| !s.starts_with("min(") && !s.starts_with("max("))
                {
                    if lifted.starts_with("abs(") {
                        self.record_called_extern("abs", "int");
                    }
                    return Some(FoldExpr::Text(lifted));
                }
                let mut a1 = arg(1);
                let mut a2 = arg(2);
                let fp_sel_ty = match insn
                    .output
                    .as_ref()
                    .map(|v| self.inferred_types.for_value(v))
                {
                    Some(TypeFact::Concrete(TypeKind::Float { bits: 32 })) => Some("float"),
                    Some(TypeFact::Concrete(TypeKind::Float { bits: 64 })) => Some("double"),
                    _ => {
                        let t1 = expr_c_type_with_fields(
                            &a1,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                        let t2 = expr_c_type_with_fields(
                            &a2,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                        let is_p1 = t1.as_deref().is_some_and(is_pointer_c_type);
                        let is_p2 = t2.as_deref().is_some_and(is_pointer_c_type);
                        if !is_p1 && !is_p2 {
                            if t1.as_deref() == Some("double") || t2.as_deref() == Some("double") {
                                Some("double")
                            } else if t1.as_deref() == Some("float")
                                || t2.as_deref() == Some("float")
                            {
                                Some("float")
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                };
                if let Some(fp_ty) = fp_sel_ty {
                    a1 = coerce_fp_bits_if_needed(
                        &a1,
                        fp_ty,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                    a2 = coerce_fp_bits_if_needed(
                        &a2,
                        fp_ty,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                    return Some(FoldExpr::Text(format!("({} ? {a1} : {a2})", arg(0))));
                }
                let raw_ternary = format!("({} ? {a1} : {a2})", arg(0));
                let t1 = expr_c_type_with_fields(&a1, &self.var_c_types, &self.struct_field_types);
                let t2 = expr_c_type_with_fields(&a2, &self.var_c_types, &self.struct_field_types);
                let p1 = t1.as_deref().is_some_and(is_pointer_c_type);
                let p2 = t2.as_deref().is_some_and(is_pointer_c_type);
                if p1 != p2 && !(p1 && is_zero_literal(&a2)) && !(p2 && is_zero_literal(&a1)) {
                    let c1 = cast_ptr_to_uintptr_with_fields(
                        &a1,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                    let c2 = cast_ptr_to_uintptr_with_fields(
                        &a2,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                    return Some(FoldExpr::Text(format!("({} ? {c1} : {c2})", arg(0))));
                }
                if p1 && p2 && t1 != t2 && !is_zero_literal(&a1) && !is_zero_literal(&a2) {
                    let c1 = coerce_for_target(&a1, "void *", &self.var_c_types);
                    let c2 = coerce_for_target(&a2, "void *", &self.var_c_types);
                    return Some(FoldExpr::Text(format!("({} ? {c1} : {c2})", arg(0))));
                }
                Some(FoldExpr::Text(raw_ternary))
            }
            Op::Add | Op::Sub if inputs.len() >= 2 => {
                let lhs = &inputs[0].display;
                let rhs = &inputs[1].display;
                let ptr_node = &insn.inputs[0];
                let off_node = &insn.inputs[1];
                let stack_base_off = match lhs {
                    FoldExpr::StackSlot { name, .. } => parse_stack_slot_offset(name),
                    _ if ptr_node.space == Space::Register
                        && ptr_node.version == 0
                        && ptr_node.name.as_deref().is_some_and(is_sp_only_name) =>
                    {
                        Some(0)
                    }
                    _ => None,
                };
                if let Some(base_off) = stack_base_off
                    && off_node.space == Space::Constant
                    && !insn
                        .output
                        .as_ref()
                        .and_then(|o| o.name.as_deref())
                        .is_some_and(is_frame_or_sp_name)
                {
                    let delta = sign_extend_offset(off_node.offset, ptr_node.size);
                    let next_off = if insn.op == Op::Add {
                        base_off.saturating_add(delta)
                    } else {
                        base_off.saturating_sub(delta)
                    };
                    if let FoldExpr::StackSlot { name, .. } = lhs
                        && insn.op == Op::Add
                        && delta > 0
                    {
                        let target_slot = self.resolve_stack_name(stack_slot_name(next_off));
                        if self
                            .stack_slot_fields
                            .get(&target_slot)
                            .is_some_and(|(b, _)| b == name)
                        {
                            return Some(FoldExpr::StackSlot {
                                name: target_slot,
                                is_array: false,
                            });
                        }
                    }
                    if let FoldExpr::StackSlot { name, is_array } = lhs
                        && *is_array
                        && insn.op == Op::Add
                        && delta > 0
                        && delta < 0x10000
                    {
                        return Some(FoldExpr::Text(format!("({name} + 0x{delta:X})")));
                    }
                    if let FoldExpr::StackSlot {
                        name,
                        is_array: false,
                    } = lhs
                        && insn.op == Op::Add
                        && delta > 0
                        && self.struct_fields.contains_key(&format!("&{name}"))
                    {
                        return Some(FoldExpr::Text(format!(
                            "((uint8_t *)&{name} + 0x{delta:X})"
                        )));
                    }
                    if !self.stack_buffer_offsets.contains_key(&base_off)
                        && (-0x10_0000..0).contains(&next_off)
                    {
                        let name = self.resolve_stack_name(stack_slot_name(next_off));
                        let is_array = self.stack_buffer_names.contains(&name);
                        return Some(FoldExpr::StackSlot { name, is_array });
                    }
                }
                let sym = binop_sym(insn.op);
                let lhs_str = lhs.as_value_str();
                let rhs_str = rhs.as_value_str();
                let lhs_ty =
                    expr_c_type_with_fields(&lhs_str, &self.var_c_types, &self.struct_field_types);
                let rhs_ty =
                    expr_c_type_with_fields(&rhs_str, &self.var_c_types, &self.struct_field_types);
                let lhs_is_byte_ptr = matches!(lhs, FoldExpr::StackSlot { is_array: true, .. })
                    || lhs_ty.as_deref().is_some_and(is_byte_pointer_c_type);
                let rhs_is_byte_ptr = matches!(rhs, FoldExpr::StackSlot { is_array: true, .. })
                    || rhs_ty.as_deref().is_some_and(is_byte_pointer_c_type);
                let lhs_is_ptr = lhs_ty.as_deref().is_some_and(is_pointer_c_type);
                let rhs_is_ptr = rhs_ty.as_deref().is_some_and(is_pointer_c_type);
                let safe_byte_offset = off_node.space != Space::Constant
                    || (insn.op == Op::Sub && off_node.offset < 0x1_0000_0000)
                    || (insn.op == Op::Add
                        && (off_node.offset as i64) >= 0
                        && off_node.offset < 0x1_0000_0000);
                let wrap_off = |s: &str| {
                    let r_trim = s.trim();
                    if strip_outer_parens(r_trim).contains(' ') {
                        if r_trim.starts_with('(') && r_trim.ends_with(')') {
                            r_trim.to_owned()
                        } else {
                            format!("({r_trim})")
                        }
                    } else {
                        strip_outer_parens(r_trim).to_owned()
                    }
                };
                let scaled_typed_ptr = (|| -> Option<String> {
                    if !matches!(insn.op, Op::Add | Op::Sub) || rhs_is_ptr {
                        return None;
                    }
                    let elem_sz = lhs_ty.as_deref().and_then(pointer_elem_size)?;
                    if elem_sz <= 1 {
                        return None;
                    }
                    if !lhs_ty
                        .as_deref()
                        .is_some_and(|t| is_pointer_c_type(t) && !is_fn_ptr_c_type(t))
                    {
                        return None;
                    }
                    let base = strip_outer_parens(&lhs_str).trim();
                    if off_node.space == Space::Constant {
                        if off_node.offset < 0x1_0000_0000
                            && off_node.offset.is_multiple_of(elem_sz)
                        {
                            let scaled = off_node.offset / elem_sz;
                            return Some(if scaled == 0 {
                                base.to_owned()
                            } else {
                                format!("({base} {sym} {scaled})")
                            });
                        }
                        return None;
                    }
                    if let FoldExpr::Scaled {
                        index: sc, offset, ..
                    } = rhs
                        && sc.stride % elem_sz == 0
                        && offset.unsigned_abs() % elem_sz == 0
                    {
                        let factor = sc.stride / elem_sz;
                        let idx_s = strip_outer_parens(&sc.value).trim();
                        let term = if factor == 1 {
                            idx_s.to_owned()
                        } else if idx_s.contains(' ') {
                            format!("(({idx_s}) * {factor})")
                        } else {
                            format!("({idx_s} * {factor})")
                        };
                        if *offset == 0 {
                            return Some(format!("({base} {sym} {term})"));
                        }
                        let eff = if insn.op == Op::Sub {
                            offset.checked_neg()?
                        } else {
                            *offset
                        };
                        let scaled_off = eff.unsigned_abs() / elem_sz;
                        let off_sym = if eff < 0 { "-" } else { "+" };
                        return Some(format!("(({base} {sym} {term}) {off_sym} {scaled_off})"));
                    }
                    None
                })();
                let raw = if let Some(s) = scaled_typed_ptr {
                    s
                } else if lhs_is_byte_ptr && !rhs_is_ptr && safe_byte_offset {
                    format!(
                        "({} {sym} {})",
                        strip_outer_parens(&lhs_str),
                        wrap_off(&rhs_str)
                    )
                } else if insn.op == Op::Add && rhs_is_byte_ptr && !lhs_is_ptr {
                    format!(
                        "({} + {})",
                        strip_outer_parens(&rhs_str),
                        wrap_off(&lhs_str)
                    )
                } else {
                    format!(
                        "({} {sym} {})",
                        self.address_bits(lhs),
                        self.address_bits(rhs)
                    )
                };
                let update =
                    |base: &FoldExpr, other: &FoldExpr, operand: &VarNode| -> Option<FoldExpr> {
                        match base {
                            FoldExpr::FieldBase {
                                param,
                                offset,
                                index,
                                ..
                            } => {
                                let (offset, index) =
                                    if let Some(delta) = constant_offset(insn.op, operand) {
                                        (offset.checked_add_signed(delta)?, index.clone())
                                    } else if let FoldExpr::Scaled {
                                        index: scaled,
                                        offset: sc_off,
                                        ..
                                    } = other
                                        && index.is_none()
                                        && insn.op == Op::Add
                                    {
                                        (offset.checked_add_signed(*sc_off)?, Some(scaled.clone()))
                                    } else if let FoldExpr::Text(idx_raw) = other
                                        && index.is_none()
                                        && insn.op == Op::Add
                                        && self
                                            .typed_pointer_elems
                                            .get(param)
                                            .is_some_and(|&(b, _)| b == 1)
                                    {
                                        (
                                            *offset,
                                            Some(ScaledIndex {
                                                value: strip_outer_parens(idx_raw).to_owned(),
                                                stride: 1,
                                            }),
                                        )
                                    } else {
                                        return None;
                                    };
                                let raw_out = if index.is_none()
                                    && offset > 0
                                    && let Some(fname) = self
                                        .struct_fields
                                        .get(param)
                                        .and_then(|fields| fields.get(&offset))
                                    && let Some(t) = self.var_c_types.get(param)
                                    && {
                                        let tr = t.trim();
                                        tr.starts_with("struct ")
                                            && tr.ends_with('*')
                                            && !tr.starts_with("const ")
                                    }
                                    && !self.is_packed_field(t, fname)
                                {
                                    format!("&{param}->{fname}")
                                } else {
                                    raw.clone()
                                };
                                Some(FoldExpr::FieldBase {
                                    param: param.clone(),
                                    offset,
                                    index,
                                    raw: raw_out,
                                })
                            }
                            FoldExpr::GlobalAddr {
                                addr,
                                name,
                                offset,
                                index,
                                ..
                            } => {
                                let (offset, index) =
                                    if let Some(delta) = constant_offset(insn.op, operand) {
                                        (offset.checked_add(delta)?, index.clone())
                                    } else if let FoldExpr::Scaled {
                                        index: scaled,
                                        offset: sc_off,
                                        ..
                                    } = other
                                        && index.is_none()
                                        && insn.op == Op::Add
                                    {
                                        (offset.checked_add(*sc_off)?, Some(scaled.clone()))
                                    } else {
                                        return None;
                                    };
                                Some(FoldExpr::GlobalAddr {
                                    addr: *addr,
                                    name: name.clone(),
                                    offset,
                                    index,
                                    raw: raw.clone(),
                                })
                            }
                            FoldExpr::Scaled { index, offset, .. } => {
                                if let Some(delta) = constant_offset(insn.op, operand) {
                                    let next_off = offset.checked_add(delta)?;
                                    return Some(FoldExpr::Scaled {
                                        index: index.clone(),
                                        offset: next_off,
                                        raw: raw.clone(),
                                    });
                                }
                                if insn.op == Op::Add
                                    && let FoldExpr::Scaled {
                                        index: rhs_idx,
                                        offset: rhs_off,
                                        ..
                                    } = other
                                    && index.value == rhs_idx.value
                                {
                                    let stride = index.stride.checked_add(rhs_idx.stride)?;
                                    if (2..=4096).contains(&stride) {
                                        return Some(FoldExpr::Scaled {
                                            index: ScaledIndex {
                                                value: index.value.clone(),
                                                stride,
                                            },
                                            offset: offset.checked_add(*rhs_off)?,
                                            raw: raw.clone(),
                                        });
                                    }
                                }
                                if strip_outer_parens(&other.as_value_str()) == index.value {
                                    let next_stride = if insn.op == Op::Add {
                                        index.stride.checked_add(1)?
                                    } else if index.stride > 2 {
                                        index.stride - 1
                                    } else {
                                        return None;
                                    };
                                    if (2..=4096).contains(&next_stride) {
                                        return Some(FoldExpr::Scaled {
                                            index: ScaledIndex {
                                                value: index.value.clone(),
                                                stride: next_stride,
                                            },
                                            offset: *offset,
                                            raw: raw.clone(),
                                        });
                                    }
                                }
                                None
                            }
                            _ => None,
                        }
                    };
                if !has_inlined_bitwise_dep(insn, ssa_defs, inlined_keys)
                    && let Some(bw) =
                        crate::idioms::try_lift_bitwise_idiom(insn, ssa_defs, &|v| self.fmt_var(v))
                {
                    if bw.starts_with("abs(") {
                        self.record_called_extern("abs", "int");
                    }
                    return Some(FoldExpr::Text(bw));
                }
                update(lhs, rhs, &insn.inputs[1])
                    .or_else(|| {
                        (insn.op == Op::Add)
                            .then(|| update(rhs, lhs, &insn.inputs[0]))
                            .flatten()
                    })
                    .or(Some(FoldExpr::Text(raw)))
            }
            Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::UMulH
            | Op::SMulH
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_) => Some(FoldExpr::Text(format_ir_intrinsic(
                self.zir.architecture,
                insn,
                (0..inputs.len()).map(arg),
            ))),
            Op::FCmp if inputs.len() >= 2 => {
                let fp_ty = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                    "float"
                } else {
                    "double"
                };
                let lhs = coerce_fp_bits_if_needed(
                    &arg(0),
                    fp_ty,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                let rhs = coerce_fp_bits_if_needed(
                    &arg(1),
                    fp_ty,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                Some(FoldExpr::Text(format!(
                    "({})",
                    format_float_comparison(insn, &lhs, &rhs)
                )))
            }
            Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe
                if inputs.len() >= 2 =>
            {
                let sym = binop_sym(insn.op);
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn
                        .inputs
                        .iter()
                        .take(2)
                        .map(|v| v.size)
                        .filter(|&s| s > 0)
                        .min()
                        .unwrap_or(8);
                    let lhs_s = arg(0);
                    let rhs_s = arg(1);
                    if matches!(insn.op, Op::ULt | Op::ULe) {
                        if insn.inputs[1].space == Space::Constant
                            && let Some(rc) = crate::idioms::try_lift_range_check_structured(
                                &lhs_s,
                                sym,
                                insn.inputs[1].offset,
                                w.saturating_mul(8),
                                self.inferred_types.is_signed(&insn.inputs[0]),
                            )
                        {
                            return Some(FoldExpr::Text(format!("({})", rc.format())));
                        }
                        if insn.inputs[0].space == Space::Constant
                            && let Some(rc) = crate::idioms::try_lift_range_check_structured(
                                &rhs_s,
                                flip_cmp_sym(sym),
                                insn.inputs[0].offset,
                                w.saturating_mul(8),
                                self.inferred_types.is_signed(&insn.inputs[1]),
                            )
                        {
                            return Some(FoldExpr::Text(format!("({})", rc.format())));
                        }
                    }
                    let (l_un, r_un) = if signed {
                        (false, false)
                    } else {
                        (
                            self.is_concretely_unsigned_for_cmp(&insn.inputs[0], w, &lhs_s),
                            self.is_concretely_unsigned_for_cmp(&insn.inputs[1], w, &rhs_s),
                        )
                    };
                    let is_signed_order = matches!(insn.op, Op::SLt | Op::SLe);
                    let (l_co, r_co) = maybe_coerce_cmp_with_signed(
                        &lhs_s,
                        &rhs_s,
                        is_signed_order,
                        w,
                        &self.var_c_types,
                    );
                    Some(FoldExpr::Text(format!(
                        "({})",
                        normalize_cmp_typed(&l_co, sym, &r_co, signed, w, l_un, r_un)
                    )))
                } else if matches!(insn.op, Op::And | Op::Or)
                    && insn.output.as_ref().is_some_and(|o| o.size == 1)
                    && {
                        let exprs = self.expressions.borrow();
                        is_boolean_folded_value(&exprs, &inputs[0])
                            && is_boolean_folded_value(&exprs, &inputs[1])
                    }
                {
                    let is_or = insn.op == Op::Or;
                    let sep = if is_or { "||" } else { "&&" };
                    let mut parts = Vec::new();
                    for child in &inputs[..2] {
                        if let Some(pred) = &child.predicate {
                            let exprs = self.expressions.borrow();
                            match &pred.tree {
                                Some(PredicateTree::Or(sub)) if is_or => {
                                    parts.extend(
                                        sub.iter()
                                            .map(|p| format!("({})", render_predicate(&exprs, p))),
                                    );
                                }
                                Some(PredicateTree::And(sub)) if !is_or => {
                                    parts.extend(
                                        sub.iter()
                                            .map(|p| format!("({})", render_predicate(&exprs, p))),
                                    );
                                }
                                _ => parts.push(format!("({})", render_predicate(&exprs, pred))),
                            }
                        } else {
                            parts.push(format!("({})", strip_outer_parens(&child.as_value_str())));
                        }
                    }
                    Some(FoldExpr::Text(format!(
                        "({})",
                        parts.join(&format!(" {sep} "))
                    )))
                } else {
                    if insn.op == Op::Or
                        && !has_inlined_bitwise_dep(insn, ssa_defs, inlined_keys)
                        && let Some(bw) =
                            crate::idioms::try_lift_bitwise_idiom(insn, ssa_defs, &|v| {
                                cast_ptr_to_uintptr_with_fields(
                                    &self.fmt_var(v),
                                    &self.var_c_types,
                                    &self.struct_field_types,
                                )
                            })
                    {
                        return Some(FoldExpr::Text(bw));
                    }
                    let rhs_rendered =
                        if insn.op == Op::And && insn.inputs[1].space == Space::Constant {
                            crate::idioms::format_bitclear_mask(
                                insn.inputs[1].offset,
                                insn.inputs[1].size,
                            )
                            .unwrap_or_else(|| arg(1))
                        } else {
                            arg(1)
                        };
                    let (left, right) = if matches!(
                        insn.op,
                        Op::Add
                            | Op::Sub
                            | Op::Mul
                            | Op::UDiv
                            | Op::SDiv
                            | Op::URem
                            | Op::SRem
                            | Op::And
                            | Op::Or
                            | Op::Xor
                            | Op::Shl
                            | Op::LShr
                            | Op::AShr
                    ) {
                        (
                            cast_ptr_to_uintptr_with_fields(
                                &arg(0),
                                &self.var_c_types,
                                &self.struct_field_types,
                            ),
                            cast_ptr_to_uintptr_with_fields(
                                &rhs_rendered,
                                &self.var_c_types,
                                &self.struct_field_types,
                            ),
                        )
                    } else {
                        (arg(0), rhs_rendered)
                    };
                    let (left, right) =
                        format_binary_operands_c11(insn, left, right, &self.var_c_types);
                    let raw = if self.zir.architecture == zeus_core::arch::Architecture::Wasm
                        && matches!(insn.op, Op::SDiv | Op::SRem | Op::UDiv | Op::URem)
                    {
                        let bits = match insn
                            .output
                            .as_ref()
                            .or(insn.inputs.first())
                            .map_or(4, |v| v.size)
                        {
                            8 => 64,
                            _ => 32,
                        };
                        let helper = match (insn.op, bits) {
                            (Op::SDiv, 64) => "wasm_div_s64",
                            (Op::SRem, 64) => "wasm_rem_s64",
                            (Op::UDiv, 64) => "wasm_div_u64",
                            (Op::URem, 64) => "wasm_rem_u64",
                            (Op::SDiv, _) => "wasm_div_s32",
                            (Op::SRem, _) => "wasm_rem_s32",
                            (Op::UDiv, _) => "wasm_div_u32",
                            _ => "wasm_rem_u32",
                        };
                        format!("{helper}({left}, {right})")
                    } else if matches!(self.zir.architecture, zeus_core::arch::Architecture::Arm64)
                        && matches!(insn.op, Op::UDiv | Op::SDiv)
                        && insn
                            .inputs
                            .get(1)
                            .is_none_or(|v| v.space != Space::Constant || v.offset == 0)
                    {
                        format!("((({right}) != 0) ? (({left}) {sym} ({right})) : 0)")
                    } else {
                        format!("({left} {sym} {right})")
                    };
                    let mut scaled = scaled_operand(insn);
                    if scaled.is_none() && insn.inputs.len() >= 2 {
                        let exprs = self.expressions.borrow();
                        if insn.op == Op::Shl
                            && let Some(shift) = literal_copy(&exprs, inputs[1].expression)
                            && shift <= 12
                        {
                            let factor = 1u64 << shift;
                            if (2..=4096).contains(&factor) {
                                scaled = Some((0, factor));
                            }
                        } else if insn.op == Op::Mul {
                            if let Some(factor) = literal_copy(&exprs, inputs[1].expression)
                                && (2..=4096).contains(&factor)
                            {
                                scaled = Some((0, factor));
                            } else if let Some(factor) = literal_copy(&exprs, inputs[0].expression)
                                && (2..=4096).contains(&factor)
                            {
                                scaled = Some((1, factor));
                            }
                        }
                    }
                    if let Some((operand, factor)) = scaled
                        && insn.inputs[operand].size == insn.output.as_ref()?.size
                    {
                        if let FoldExpr::Scaled {
                            index, offset: 0, ..
                        } = &inputs[operand].display
                            && let Some(stride) = index.stride.checked_mul(factor)
                            && (2..=4096).contains(&stride)
                        {
                            return Some(FoldExpr::Scaled {
                                index: ScaledIndex {
                                    value: index.value.clone(),
                                    stride,
                                },
                                offset: 0,
                                raw,
                            });
                        }
                        let value = strip_outer_parens(&arg(operand)).to_owned();
                        return Some(FoldExpr::Scaled {
                            index: ScaledIndex {
                                value,
                                stride: factor,
                            },
                            offset: 0,
                            raw,
                        });
                    }
                    Some(FoldExpr::Text(raw))
                }
            }
            _ => None,
        }
    }

    pub(super) fn parameter_pointee(&self, name: &str) -> Option<&TypeKind> {
        if let Some(ty) = self.var_pointee_types.get(name) {
            return self.type_library.resolve_alias(ty);
        }
        let param = self
            .inferred_types
            .parameters
            .iter()
            .find(|p| p.name == name)?;
        let TypeFact::Concrete(TypeKind::Pointer(pointee)) = &param.ty else {
            return None;
        };
        self.type_library.resolve_alias(pointee)
    }

    pub(super) fn is_foldable_struct_or_global_addr(&self, expr: &FoldExpr) -> bool {
        match expr {
            FoldExpr::GlobalAddr { addr, .. } => {
                self.type_library.data_object_types.contains_key(addr)
            }
            FoldExpr::FieldBase {
                param,
                index: Some(sc),
                ..
            } if sc.stride > 0 => {
                if self
                    .array_structs
                    .get(param)
                    .is_some_and(|arr| arr.stride == sc.stride)
                {
                    return true;
                }
                let Some(mut pointee) = self.parameter_pointee(param) else {
                    return false;
                };
                while let TypeKind::Array { elem, .. } = pointee {
                    let Some(next) = self.type_library.resolve_alias(elem) else {
                        return false;
                    };
                    pointee = next;
                }
                if !matches!(pointee, TypeKind::Struct { .. } | TypeKind::Union { .. }) {
                    return false;
                }
                let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
                compute_layout(pointee, self.type_library, pointer_bytes)
                    .is_ok_and(|layout| layout.size == sc.stride)
            }
            _ => false,
        }
    }

    pub(super) fn address_bits(&self, expr: &FoldExpr) -> String {
        match expr {
            FoldExpr::FieldBase {
                param,
                offset: 0,
                index: None,
                raw,
            } => {
                if self
                    .var_c_types
                    .get(param)
                    .is_some_and(|ty| is_pointer_c_type(ty))
                    || self
                        .parameter_pointee(param)
                        .is_some_and(|ty| !matches!(ty, TypeKind::Void))
                {
                    return cast_ptr_to_uintptr_with_fields(
                        raw,
                        &self.var_c_types,
                        &self.struct_field_types,
                    );
                }
            }
            FoldExpr::GlobalAddr { raw, .. } | FoldExpr::Text(raw) => {
                return cast_ptr_to_uintptr_with_fields(
                    raw,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
            }
            FoldExpr::StackSlot { .. } => {
                let s = expr.as_value_str();
                return cast_ptr_to_uintptr_with_fields(
                    &s,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
            }
            _ => {
                let s = expr.as_value_str();
                return cast_ptr_to_uintptr_with_fields(
                    &s,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
            }
        }
        expr.as_value_str()
    }

    pub(super) fn call_field_address(
        &self,
        target: u64,
        slot: usize,
        expr: &FoldExpr,
    ) -> Option<String> {
        let FoldExpr::FieldBase {
            param,
            offset,
            index: None,
            ..
        } = expr
        else {
            return None;
        };
        let (_, TypeKind::Pointer(expected)) =
            self.call_signatures.get(&target)?.params.get(slot)?
        else {
            return None;
        };
        let parent = self.parameter_pointee(param)?;
        let expected = self.type_library.resolve_alias(expected)?;
        if parent == expected && *offset == 0 {
            return None;
        }
        let (TypeKind::Struct { fields, .. } | TypeKind::Union { fields }) = parent else {
            return None;
        };
        let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
        let layout = compute_layout(parent, self.type_library, pointer_bytes).ok()?;
        let mut choices = fields
            .iter()
            .zip(layout.fields)
            .filter_map(|(field, shape)| {
                (shape.offset == *offset && self.type_library.resolve_alias(&field.ty)? == expected)
                    .then_some(&field.name)
            });
        let name = choices.next()?;
        choices
            .next()
            .is_none()
            .then(|| format!("&{param}->{name}"))
    }

    pub(super) fn is_concretely_unsigned_for_cmp(
        &self,
        var: &VarNode,
        cmp_bytes: u16,
        rendered: &str,
    ) -> bool {
        let trimmed = rendered.trim();
        if trimmed.starts_with("*(uint")
            || trimmed.starts_with("(uint")
            || trimmed.starts_with("((uint")
        {
            return true;
        }
        let cmp_bits = cmp_bytes.saturating_mul(8);
        let atom = strip_outer_parens(trimmed).trim();
        if let Some(t) = self
            .var_c_types
            .get(atom)
            .or_else(|| self.var_c_types.get(trimmed))
            && let Some((b, signed)) = scalar_c_int_bits(t)
        {
            if signed {
                return false;
            }
            if b >= 32 && b == cmp_bits {
                return true;
            }
        }
        if matches!(
            self.inferred_types.for_value(var),
            TypeFact::Concrete(TypeKind::Int { signed: false, bits }) if bits <= cmp_bits
        ) {
            return true;
        }
        if self
            .inferred_types
            .pointer_elements
            .values()
            .any(|hint| hint.bytes <= 2 && trimmed.starts_with(&format!("{}[", hint.parameter)))
        {
            return true;
        }
        self.var_c_types.get(atom).is_some_and(|t| {
            let tt = t.trim();
            has_unsigned_decl_c_type(tt) || (cmp_bits >= 64 && matches!(tt, "uintptr_t" | "size_t"))
        }) || expr_c_type(trimmed, &self.var_c_types).is_some_and(|t| has_unsigned_decl_c_type(&t))
    }

    pub(super) fn format_simd_load(
        &self,
        insn: &ZirInsn,
        ptr: &FoldExpr,
        value: &VarNode,
    ) -> Option<String> {
        if value.size != 16
            || !matches!(
                self.zir.architecture,
                zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
            )
        {
            return None;
        }
        let helper = match insn.note.as_deref() {
            Some("unaligned_vector") => "_mm_loadu_si128",
            Some("aligned_vector" | "sse_aligned_vector") => "_mm_load_si128",
            _ => return None,
        };
        let raw = self.format_memory_target(ptr, value);
        for prefix in [
            "*(const unsigned __int128 *)(const void *)",
            "*(unsigned __int128 *)(void *)",
            "*(const unsigned __int128 *)",
            "*(unsigned __int128 *)",
            "*(__uint128_t *)",
        ] {
            if let Some(rest) = raw.strip_prefix(prefix) {
                return Some(format!("{helper}({})", wrap_cast_atom_ssa(rest)));
            }
        }
        Some(format!("{helper}(&({raw}))"))
    }

    pub(super) fn format_memory_target(&self, ptr: &FoldExpr, value: &VarNode) -> String {
        let bits = u32::from(value.size) * 8;
        let wrap_u128_field = |field_expr: String| -> String {
            if value.size == 16
                && expr_c_type_with_fields(&field_expr, &self.var_c_types, &self.struct_field_types)
                    .as_deref()
                    .map(normalize_c_type)
                    .as_deref()
                    != Some("unsigned __int128")
            {
                format!("*(unsigned __int128 *)(void *)&({field_expr})")
            } else {
                field_expr
            }
        };
        let fp = match (self.inferred_types.for_value(value), bits) {
            (TypeFact::Concrete(TypeKind::Float { bits: 32 }), 32) => Some("float"),
            (TypeFact::Concrete(TypeKind::Float { bits: 64 }), 64) => Some("double"),
            _ => None,
        };
        let dereference = |raw: &str| {
            let inner = strip_outer_parens(raw).trim();
            let simple = is_simple_c_atom_ssa(inner);
            if simple && let Some(ptr_ty) = self.var_c_types.get(inner) {
                let matches_ptr = match (fp, bits) {
                    (Some("float"), 32) => matches!(ptr_ty.trim(), "float *" | "const float *"),
                    (Some("double"), 64) => matches!(ptr_ty.trim(), "double *" | "const double *"),
                    (None, 8) => matches!(
                        ptr_ty.trim(),
                        "uint8_t *"
                            | "const uint8_t *"
                            | "int8_t *"
                            | "const int8_t *"
                            | "char *"
                            | "const char *"
                    ),
                    (None, 16) => matches!(
                        ptr_ty.trim(),
                        "uint16_t *" | "const uint16_t *" | "int16_t *" | "const int16_t *"
                    ),
                    (None, 32) => matches!(
                        ptr_ty.trim(),
                        "uint32_t *" | "const uint32_t *" | "int32_t *" | "const int32_t *"
                    ),
                    (None, 64) => matches!(
                        ptr_ty.trim(),
                        "uint64_t *"
                            | "const uint64_t *"
                            | "int64_t *"
                            | "const int64_t *"
                            | "size_t *"
                            | "const size_t *"
                            | "ssize_t *"
                            | "const ssize_t *"
                    ),
                    _ => false,
                };
                if matches_ptr {
                    return format!("*{inner}");
                }
            }
            match fp {
                Some(ty) if self.zir.architecture == zeus_core::arch::Architecture::Wasm => {
                    let inner_ty =
                        expr_c_type_with_fields(inner, &self.var_c_types, &self.struct_field_types);
                    if inner_ty.as_deref().is_some_and(is_pointer_c_type) {
                        format!("*({ty} *){}", wrap_cast_atom_ssa(raw))
                    } else {
                        format!("*({ty} *)(uintptr_t){}", wrap_cast_atom_ssa(raw))
                    }
                }
                Some(ty) => {
                    if is_narrow_int_expr_with_fields(
                        inner,
                        &self.var_c_types,
                        &self.struct_field_types,
                    ) {
                        format!("*({ty} *)(uintptr_t){}", wrap_cast_atom_ssa(raw))
                    } else {
                        format!("*({ty} *){}", wrap_cast_atom_ssa(raw))
                    }
                }
                None if self.zir.architecture == zeus_core::arch::Architecture::Wasm => {
                    let inner_ty =
                        expr_c_type_with_fields(inner, &self.var_c_types, &self.struct_field_types);
                    if inner_ty.as_deref().is_some_and(is_pointer_c_type) {
                        format_ptr_deref(raw, bits)
                    } else {
                        let ty = match bits {
                            8 => "uint8_t",
                            16 => "uint16_t",
                            32 => "uint32_t",
                            128 => "unsigned __int128",
                            _ => "uint64_t",
                        };
                        format!("*({ty} *)(uintptr_t){}", wrap_cast_atom_ssa(raw))
                    }
                }
                None => {
                    if is_narrow_int_expr_with_fields(
                        inner,
                        &self.var_c_types,
                        &self.struct_field_types,
                    ) {
                        let ty = match bits {
                            8 => "uint8_t",
                            16 => "uint16_t",
                            32 => "uint32_t",
                            128 => "unsigned __int128",
                            _ => "uint64_t",
                        };
                        format!("*({ty} *)(uintptr_t){}", wrap_cast_atom_ssa(raw))
                    } else {
                        format_ptr_deref(raw, bits)
                    }
                }
            }
        };
        match ptr {
            FoldExpr::FieldBase {
                param,
                offset,
                index,
                ..
            } => {
                let bias = self.var_pointer_bias.get(param).copied().unwrap_or(0);
                if bias > 0 {
                    let is_scalar_ptr = self.var_c_types.get(param).is_some_and(|t| {
                        let tr = t.trim();
                        if !tr.ends_with('*') {
                            return false;
                        }
                        let pointee = tr
                            .trim_end_matches([' ', '*'])
                            .trim_start_matches("const ")
                            .trim_start_matches("volatile ")
                            .trim();
                        scalar_c_int_bits(pointee).is_some()
                            || matches!(pointee, "float" | "double" | "bool" | "char")
                    });
                    if index.is_none() && *offset == bias {
                        return if is_scalar_ptr && fp.is_none() {
                            format!("*{param}")
                        } else {
                            dereference(param)
                        };
                    }
                    let rel = offset.wrapping_sub(bias) as i64;
                    let base_expr = if rel == 0 {
                        param.clone()
                    } else if rel > 0 {
                        format!("(uint8_t *){param} + 0x{rel:X}")
                    } else {
                        format!("(uint8_t *){param} - 0x{:X}", rel.unsigned_abs())
                    };
                    return dereference(&base_expr);
                }
                let pointee = self.parameter_pointee(param).filter(|pt| {
                    let Some(cty) = self.var_c_types.get(param) else {
                        return true;
                    };
                    let nt = normalize_c_type(cty);
                    if !nt.ends_with('*') {
                        return false;
                    }
                    if nt.ends_with("**") {
                        return matches!(
                            self.type_library.resolve_alias(pt),
                            Some(TypeKind::Pointer(_))
                        );
                    }
                    true
                });
                let stride = index.as_ref().map(|index| index.stride);
                let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
                let fmt_idx = |raw_idx: &str| -> String {
                    if expr_c_type_with_fields(raw_idx, &self.var_c_types, &self.struct_field_types)
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                    {
                        format!("(uintptr_t)({raw_idx})")
                    } else {
                        raw_idx.to_owned()
                    }
                };
                if let Some(pointee) = pointee {
                    if let Some(index) = index
                        && let Some(fname) = resolve_indexed_struct_member(
                            pointee,
                            *offset,
                            value.size,
                            index.stride,
                            self.type_library,
                            pointer_bytes,
                        )
                    {
                        return format!("{param}[{}].{fname}", fmt_idx(&index.value));
                    }
                    if let Some((name, _)) = resolve_member(
                        pointee,
                        *offset,
                        value.size,
                        stride,
                        self.type_library,
                        pointer_bytes,
                    ) {
                        return if let Some(index) = index {
                            format!("{param}->{name}[{}]", fmt_idx(&index.value))
                        } else {
                            format!("{param}->{name}")
                        };
                    }
                    if index.is_none()
                        && let Ok(elem_layout) =
                            compute_layout(pointee, self.type_library, pointer_bytes)
                        && elem_layout.size > 0
                        && *offset >= elem_layout.size
                        && let Some((name, _)) = resolve_member(
                            pointee,
                            *offset % elem_layout.size,
                            value.size,
                            None,
                            self.type_library,
                            pointer_bytes,
                        )
                    {
                        let elem_idx = *offset / elem_layout.size;
                        return format!("{param}[{elem_idx}].{name}");
                    }
                }
                if pointee.is_none_or(|ty| {
                    !matches!(
                        self.type_library.resolve_alias(ty),
                        Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
                    )
                }) && self.var_c_types.get(param).is_some_and(|ty| {
                    (ty.contains("struct ") || ty.contains("union ")) && ty.contains('*')
                }) {
                    if let Some(layout) = self.array_structs.get(param) {
                        if let Some(index) = index
                            && index.stride == layout.stride
                        {
                            let rel = *offset % layout.stride;
                            let fname = self
                                .struct_fields
                                .get(param)
                                .and_then(|fields| fields.get(&rel))
                                .cloned()
                                .unwrap_or_else(|| format!("field_{rel:x}"));
                            return format!("{param}[{}].{fname}", fmt_idx(&index.value));
                        } else if index.is_none() && layout.stride > 0 {
                            let elem_idx = *offset / layout.stride;
                            let rel = *offset % layout.stride;
                            if elem_idx > 0
                                && let Some(fname) = self
                                    .struct_fields
                                    .get(param)
                                    .and_then(|fields| fields.get(&rel))
                            {
                                return wrap_u128_field(format!("{param}[{elem_idx}].{fname}"));
                            }
                        }
                    }
                    if let Some(fixed_list) = self.fixed_struct_arrays.get(param) {
                        if let Some(index) = index {
                            if let Some((_, _, _, fname)) =
                                fixed_list.iter().find(|&&(off, stride, _, _)| {
                                    off == *offset
                                        && stride == index.stride
                                        && u64::from(value.size) == stride
                                })
                            {
                                return format!("{param}->{fname}[{}]", fmt_idx(&index.value));
                            }
                        } else if let Some(&(arr_off, stride, _count, ref fname)) =
                            fixed_list.iter().find(|&&(off, stride, count, _)| {
                                stride > 0
                                    && u64::from(value.size) == stride
                                    && *offset >= off
                                    && *offset
                                        < off.saturating_add(stride.saturating_mul(count as u64))
                                    && (*offset - off) % stride == 0
                            })
                        {
                            let idx = (*offset - arr_off) / stride;
                            return format!("{param}->{fname}[{idx}]");
                        }
                    }
                    if index.is_none() {
                        if let Some(unions) = self.union_fields.get(param)
                            && let Some(field_name) = unions.get(&(*offset, value.size))
                        {
                            return format!("{param}->{field_name}");
                        }
                        if let Some(fields) = self.struct_fields.get(param)
                            && let Some(field_name) = fields.get(offset)
                        {
                            return wrap_u128_field(format!("{param}->{field_name}"));
                        }
                    }
                }
                if let Some(&(elem_bytes, is_array)) = self.typed_pointer_elems.get(param)
                    && elem_bytes == value.size
                    && self
                        .var_c_types
                        .get(param)
                        .and_then(|t| pointer_elem_size(t))
                        .is_none_or(|decl_bytes| decl_bytes == u64::from(elem_bytes))
                {
                    if let Some(index) = index
                        && index.stride == u64::from(elem_bytes)
                    {
                        let idx_str = if expr_c_type(&index.value, &self.var_c_types)
                            .as_deref()
                            .is_some_and(is_pointer_c_type)
                        {
                            format!("(uintptr_t)({})", index.value)
                        } else {
                            index.value.clone()
                        };
                        if *offset == 0 {
                            return format!("{param}[{idx_str}]");
                        } else if *offset % u64::from(elem_bytes) == 0 {
                            return format!(
                                "{param}[{idx_str} + {}]",
                                *offset / u64::from(elem_bytes)
                            );
                        }
                    }
                    if index.is_none() && *offset % u64::from(elem_bytes) == 0 {
                        let elem_idx = *offset / u64::from(elem_bytes);
                        let is_void_ptr = self.var_c_types.get(param).is_some_and(|t| {
                            let nt = normalize_c_type(t);
                            nt == "void *" || nt == "const void *"
                        });
                        if !is_void_ptr && elem_idx == 0 && !is_array {
                            return format!("*{param}");
                        }
                        if !is_void_ptr && (is_array || elem_idx > 0) {
                            return format!("{param}[{elem_idx}]");
                        }
                    }
                }
                let raw_ptr = ptr.as_ptr_str();
                if let Some(indexed) =
                    try_format_typed_ptr_index(raw_ptr, bits, fp, &self.var_c_types)
                {
                    return indexed;
                }
                dereference(raw_ptr)
            }
            FoldExpr::StackSlot { name, is_array } => {
                if let Some((base_name, fname)) = self
                    .stack_slot_union_fields
                    .get(&(name.clone(), value.size))
                {
                    return wrap_u128_field(format!("{base_name}.{fname}"));
                }
                if let Some((base_name, fname)) = self.stack_slot_fields.get(name) {
                    if fname.starts_with("u_") {
                        let ty = fp.unwrap_or(match value.size {
                            1 => "uint8_t",
                            2 => "uint16_t",
                            4 => "uint32_t",
                            16 => "unsigned __int128",
                            _ => "uint64_t",
                        });
                        return format!("*({ty} *)&{base_name}.{fname}");
                    }
                    return wrap_u128_field(format!("{base_name}.{fname}"));
                }
                if *is_array {
                    if value.size == 1 {
                        format!("{name}[0]")
                    } else {
                        let ty = fp.unwrap_or(match value.size {
                            1 => "uint8_t",
                            2 => "uint16_t",
                            4 => "uint32_t",
                            _ => "uint64_t",
                        });
                        format!("*({ty} *){name}")
                    }
                } else {
                    name.clone()
                }
            }
            FoldExpr::GlobalAddr {
                addr,
                name,
                offset,
                index,
                raw,
            } => {
                if let Ok(off_u64) = u64::try_from(*offset)
                    && let Some(ty) = self.type_library.data_object_types.get(addr)
                {
                    let pointer_bytes = u64::from(self.zir.architecture.bits() / 8).max(4);
                    let resolved = self.type_library.resolve_alias(ty);
                    if let Some(index) = index {
                        if let Some(fname) = resolve_indexed_struct_member(
                            ty,
                            off_u64,
                            value.size,
                            index.stride,
                            self.type_library,
                            pointer_bytes,
                        ) {
                            return format!("{name}[{}].{fname}", index.value);
                        }
                        if let Some((fname, _)) = resolve_member(
                            ty,
                            off_u64,
                            value.size,
                            Some(index.stride),
                            self.type_library,
                            pointer_bytes,
                        ) {
                            return format!("{name}.{fname}[{}]", index.value);
                        }
                        if let Some(TypeKind::Array { elem, .. }) = resolved
                            && let Ok(elem_layout) =
                                compute_layout(elem, self.type_library, pointer_bytes)
                            && elem_layout.size == u64::from(value.size)
                            && index.stride == elem_layout.size
                            && off_u64 == 0
                        {
                            return format!("{name}[{}]", index.value);
                        }
                    } else {
                        let is_scalar = resolved.is_some_and(|t| {
                            compute_layout(t, self.type_library, pointer_bytes).is_ok_and(|l| {
                                l.size == u64::from(value.size) && l.fields.is_empty()
                            })
                        });
                        if off_u64 == 0 && is_scalar {
                            return fp.map_or_else(|| name.clone(), |t| format!("*({t} *)&{name}"));
                        }
                        if let Some((fname, _)) = resolve_member(
                            ty,
                            off_u64,
                            value.size,
                            None,
                            self.type_library,
                            pointer_bytes,
                        ) {
                            return format!("{name}.{fname}");
                        }
                        if let Some(TypeKind::Array { elem, .. }) = resolved
                            && let Ok(elem_layout) =
                                compute_layout(elem, self.type_library, pointer_bytes)
                            && elem_layout.size > 0
                        {
                            let idx = off_u64 / elem_layout.size;
                            let rem = off_u64 % elem_layout.size;
                            if let Some((fname, _)) = resolve_member(
                                elem,
                                rem,
                                value.size,
                                None,
                                self.type_library,
                                pointer_bytes,
                            ) {
                                return format!("{name}[{idx}].{fname}");
                            }
                            if rem == 0 && elem_layout.size == u64::from(value.size) {
                                return format!("{name}[{idx}]");
                            }
                        }
                    }
                }
                if let Ok(off_u64) = u64::try_from(*offset)
                    && off_u64 == 0
                    && index.is_none()
                    && self.global_fn_ptrs.contains_key(addr)
                {
                    return name.clone();
                }
                if let Ok(off_u64) = u64::try_from(*offset)
                    && let Some((_, _, fields)) = self.global_structs.get(addr)
                {
                    if let Some(index) = index
                        && let Some(arr) = self.global_array_structs.get(addr)
                        && index.stride == arr.stride
                    {
                        let rel = off_u64 % arr.stride;
                        let fname = fields
                            .get(&rel)
                            .cloned()
                            .unwrap_or_else(|| format!("field_{rel:x}"));
                        return format!("{name}[{}].{fname}", index.value);
                    }
                    if index.is_none() {
                        if let Some(fname) = fields.get(&off_u64) {
                            return wrap_u128_field(format!("{name}.{fname}"));
                        }
                        if let Some(unions) = self.global_union_fields.get(addr)
                            && let Some(ufield) = unions.get(&(off_u64, value.size))
                        {
                            return format!("{name}.{ufield}");
                        }
                    }
                }
                if *offset == 0 && index.is_none() {
                    if self.type_library.data_object_types.contains_key(addr)
                        || self.global_structs.contains_key(addr)
                    {
                        return fp.map_or_else(|| name.clone(), |ty| format!("*({ty} *)&{name}"));
                    }
                    if fp.is_none() && value.size == 1 {
                        return format!("{name}[0]");
                    }
                    return dereference(raw);
                }
                if let Some(indexed) = try_format_typed_ptr_index(raw, bits, fp, &self.var_c_types)
                {
                    return indexed;
                }
                if index.is_none() && *offset != 0 && self.global_structs.contains_key(addr) {
                    let byte_ptr = if *offset > 0 {
                        format!("((uint8_t *)&{name} + 0x{:X})", *offset)
                    } else {
                        format!("((uint8_t *)&{name} - 0x{:X})", offset.unsigned_abs())
                    };
                    return dereference(&byte_ptr);
                }
                dereference(raw)
            }
            FoldExpr::Text(raw) | FoldExpr::Scaled { raw, .. } => {
                if let Some(inner) = strip_outer_parens(raw).strip_prefix("(uint8_t *)&")
                    && let Some((name_raw, off_raw)) = inner.split_once(" + ")
                    && let Some(off) = parse_c_int(off_raw.trim())
                    && off >= 0
                {
                    let name = name_raw.trim();
                    let off_u = off as u64;
                    let dot_k = format!("&{name}");
                    if let Some(fname) = self
                        .struct_fields
                        .get(&dot_k)
                        .or_else(|| self.struct_fields.get(name))
                        .and_then(|m| m.get(&off_u))
                    {
                        return wrap_u128_field(format!("{name}.{fname}"));
                    }
                    if let Some(uf) = self
                        .union_fields
                        .get(&dot_k)
                        .or_else(|| self.union_fields.get(name))
                        .and_then(|m| m.get(&(off_u, value.size)))
                    {
                        return wrap_u128_field(format!("{name}.{uf}"));
                    }
                }
                if let Some(indexed) = try_format_typed_ptr_index(raw, bits, fp, &self.var_c_types)
                {
                    return indexed;
                }
                dereference(raw)
            }
        }
    }

    pub(super) fn extract_branch_condition(&self, bid: usize, negate: bool) -> Predicate {
        let block = &self.zir.blocks[bid];
        if let Some((idx, branch)) = block
            .insns
            .iter()
            .enumerate()
            .rev()
            .find(|(_, insn)| insn.op == Op::CBranch)
            && let Some(var) = branch.inputs.first()
        {
            let (inputs, _) = self.prepare_block_folding(bid);
            let value = inputs
                .get(&(idx, 0))
                .cloned()
                .unwrap_or_else(|| self.operand_value(branch.address, var));
            if let Some(test) = value.predicate.clone() {
                return if negate {
                    invert_predicate(&mut self.expressions.borrow_mut(), branch.address, test)
                } else {
                    test
                };
            }
            let comparison = match self.expressions.borrow()[value.expression].kind {
                ExpressionKind::Operation {
                    op: Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe,
                    ..
                } => block.insns[..idx]
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, insn)| insn.output.as_ref() == Some(var))
                    .and_then(|(def_index, def)| {
                        let signed = matches!(def.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                        let w = def.inputs.first()?.size;
                        let lhs_s =
                            strip_outer_parens(&inputs.get(&(def_index, 0))?.as_value_str())
                                .to_owned();
                        let rhs_s =
                            strip_outer_parens(&inputs.get(&(def_index, 1))?.as_value_str())
                                .to_owned();
                        let (left_unsigned, right_unsigned) = if signed {
                            (false, false)
                        } else {
                            (
                                self.is_concretely_unsigned_for_cmp(&def.inputs[0], w, &lhs_s),
                                self.is_concretely_unsigned_for_cmp(&def.inputs[1], w, &rhs_s),
                            )
                        };
                        Some(Comparison {
                            left: inputs.get(&(def_index, 0))?.expression,
                            right: inputs.get(&(def_index, 1))?.expression,
                            symbol: binop_sym(def.op),
                            signed,
                            width: w,
                            left_unsigned,
                            right_unsigned,
                        })
                    }),
                _ => None,
            };
            let test = Predicate {
                expression: value.expression,
                comparison,
                tree: None,
            };
            return if negate {
                invert_predicate(&mut self.expressions.borrow_mut(), branch.address, test)
            } else {
                test
            };
        }
        Predicate {
            expression: self.expression(
                block.start_address,
                TypeFact::Unknown,
                ExpressionKind::Unknown,
            ),
            comparison: None,
            tree: None,
        }
    }

    pub(super) fn emit_body(&mut self, bid: usize, indent: usize, skip_terminator: bool) {
        let (folded_inputs, inline_defs) = self.prepare_block_folding(bid);
        let block = &self.zir.blocks[bid];
        let insns = &block.insns;
        let inlined_keys: BTreeSet<SsaKey> = inline_defs
            .iter()
            .filter_map(|&i| {
                insns
                    .get(i)?
                    .output
                    .as_ref()
                    .map(|o| (o.space, o.offset, o.version))
            })
            .collect();
        let last_idx = insns.len().saturating_sub(1);
        let is_exit_block = insns.last().is_some_and(|i| i.op == Op::Return);

        let mut skip_until = 0usize;
        let mut block_ssa_defs = BTreeMap::<SsaKey, &ZirInsn>::new();
        let mut block_ssa_def_idx = BTreeMap::<SsaKey, usize>::new();
        for (idx, insn) in insns.iter().enumerate() {
            fn record_def<'b>(
                defs: &mut BTreeMap<SsaKey, &'b ZirInsn>,
                def_idxs: &mut BTreeMap<SsaKey, usize>,
                i: usize,
                ins: &'b ZirInsn,
            ) {
                if let Some(out) = &ins.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                {
                    let key = (out.space, out.offset, out.version);
                    defs.insert(key, ins);
                    def_idxs.insert(key, i);
                }
            }
            if idx < skip_until {
                record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                continue;
            }
            if insn.op == Op::Nop {
                continue;
            }
            if skip_terminator
                && (insn.op == Op::CBranch
                    || (idx == last_idx && matches!(insn.op, Op::Branch | Op::BranchInd)))
            {
                record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                continue;
            }
            if inline_defs.contains(&idx) {
                if insn.address != 0 {
                    self.inlined_addrs.borrow_mut().insert(insn.address);
                }
                record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                continue;
            }
            if self.is_boilerplate_insn(bid, is_exit_block, insn) {
                if insn.address != 0 {
                    self.boilerplate_addrs.borrow_mut().insert(insn.address);
                }
                record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                continue;
            }
            if insn.op == Op::Store
                && let Some((consumed, call_text)) =
                    self.try_fold_memory_idiom(insns, idx, &folded_inputs)
            {
                for eaten in &insns[idx + 1..idx + consumed] {
                    if eaten.address != 0 {
                        self.inlined_addrs.borrow_mut().insert(eaten.address);
                    }
                }
                let res = None;
                self.statement(
                    insn.address,
                    indent,
                    StatementKind::Instruction {
                        instruction: HirInstruction {
                            op: Op::Call,
                            note: Some("folded_memory_idiom".into()),
                            result: res,
                            operands: Vec::new(),
                            format_override: Some(call_text),
                            needs_review: false,
                            line_kind: LineKind::Statement,
                        },
                    },
                );
                skip_until = idx + consumed;
                record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                continue;
            }

            if insn.op == Op::Branch
                && let Some(target) = insn.inputs.first().map(|value| value.offset)
            {
                let block = self
                    .zir
                    .blocks
                    .iter()
                    .find(|block| block.start_address == target);
                if block.is_none()
                    && self.analysis.display_name(target).is_none()
                    && is_cold_trap_stub(self.analysis, target)
                {
                    self.statement(
                        insn.address,
                        indent,
                        StatementKind::Instruction {
                            instruction: HirInstruction {
                                op: Op::Return,
                                note: Some("cold_trap".into()),
                                result: None,
                                operands: Vec::new(),
                                format_override: Some("abort();".into()),
                                needs_review: false,
                                line_kind: LineKind::Control,
                            },
                        },
                    );
                    record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                    continue;
                }
                let is_known_fn = self.analysis.display_name(target).is_some()
                    || self.analysis.layout.function_starts.contains(&target)
                    || self.analysis.functions.iter().any(|f| f.start == target);
                let jump = block.map(|block| self.edge_jump(block.id)).or_else(|| {
                    (!is_known_fn || self.is_windows_frame_branch(insn.address, target))
                        .then_some(Jump::Address(target))
                });
                if let Some(jump) = jump {
                    self.statement(insn.address, indent, StatementKind::Jump { jump });
                    record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
                    continue;
                }
            }
            if let Some((text, line_kind)) = self.render_insn(
                idx,
                insn,
                &folded_inputs,
                &block_ssa_defs,
                &block_ssa_def_idx,
                &inlined_keys,
            ) {
                let result = insn
                    .output
                    .as_ref()
                    .map(|out| self.operand_expression(insn.address, out));
                let operands = insn
                    .inputs
                    .iter()
                    .enumerate()
                    .map(|(slot, var)| {
                        folded_inputs.get(&(idx, slot)).map_or_else(
                            || self.operand_expression(insn.address, var),
                            |value| value.expression,
                        )
                    })
                    .collect();
                let mut hir_insn = HirInstruction {
                    op: insn.op,
                    note: insn.note.clone(),
                    result,
                    operands,
                    format_override: None,
                    needs_review: line_kind == LineKind::Review,
                    line_kind,
                };
                let auto_text = render_instruction(&self.expressions.borrow(), &hir_insn);
                if auto_text != text {
                    hir_insn.format_override = Some(text);
                }
                self.statement(
                    insn.address,
                    indent,
                    StatementKind::Instruction {
                        instruction: hir_insn,
                    },
                );
            } else if insn.address != 0 {
                self.dce_elided_addrs.borrow_mut().insert(insn.address);
            }
            record_def(&mut block_ssa_defs, &mut block_ssa_def_idx, idx, insn);
        }
    }

    pub(super) fn pointer_bytes(&self) -> u64 {
        u64::from(self.zir.architecture.bits() / 8).max(4)
    }

    pub(super) fn try_fold_memory_idiom(
        &self,
        insns: &[ZirInsn],
        start: usize,
        folded: &FoldedInputs,
    ) -> Option<(usize, String)> {
        let extract_ptr = |idx: usize, slot: usize| -> Option<(String, i64)> {
            let var = insns.get(idx)?.inputs.get(slot)?;
            if var.space == Space::Stack {
                return Some(("__stack_frame".to_owned(), var.offset as i64));
            }
            if let Some(val) = folded.get(&(idx, slot)) {
                match &val.display {
                    FoldExpr::FieldBase {
                        param,
                        offset,
                        index: None,
                        ..
                    } => return Some((param.clone(), *offset as i64)),
                    FoldExpr::StackSlot { .. } => return None,
                    _ => {}
                }
            }
            let text = folded
                .get(&(idx, slot))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| self.var_to_fold_expr(var).as_value_str());
            parse_base_plus_offset(strip_outer_parens(&text))
        };

        let parse_fill_byte = |v: &VarNode| -> Option<u8> {
            if v.space != Space::Constant || !matches!(v.size, 1 | 2 | 4 | 8 | 16) {
                return None;
            }
            let b0 = (v.offset & 0xff) as u8;
            let bytes = v.size.min(8);
            for i in 1..bytes {
                if ((v.offset >> (i * 8)) & 0xff) as u8 != b0 {
                    return None;
                }
            }
            Some(b0)
        };

        let extract_load_src = |idx: usize| -> Option<(String, i64)> {
            let text = folded
                .get(&(idx, 1))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| {
                    insns
                        .get(idx)
                        .and_then(|i| i.inputs.get(1))
                        .map(|v| self.var_to_fold_expr(v).as_value_str())
                        .unwrap_or_default()
                });
            let inner = text.trim().strip_prefix('*')?;
            let inner = inner
                .trim()
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(inner)
                .trim();
            // Strip optional cast like `(uint64_t *)(...)` or `(int64_t *)...`
            let ptr_expr = if let Some(rest) = inner.strip_prefix('(')
                && let Some((_, after_cast)) = rest.split_once("*)")
            {
                strip_outer_parens(after_cast.trim())
            } else {
                strip_outer_parens(inner)
            };
            parse_base_plus_offset(ptr_expr)
        };

        let (dst_base, dst_start) = extract_ptr(start, 0)?;
        let first_val = insns[start].inputs.get(1)?;
        let first_size = i64::from(first_val.size);
        if !matches!(first_size, 4 | 8 | 16 | 32) {
            return None;
        }

        // 1. Try memset fold (consecutive stores of identical repeated byte >= 16 bytes)
        if let Some(fill_byte) = parse_fill_byte(first_val) {
            let mut end_off = dst_start + first_size;
            let mut count = 1usize;
            while let Some(next) = insns.get(start + count) {
                if next.op != Op::Store {
                    break;
                }
                let Some((nb, noff)) = extract_ptr(start + count, 0) else {
                    break;
                };
                let Some(nv) = next.inputs.get(1) else {
                    break;
                };
                if nb != dst_base || noff != end_off || parse_fill_byte(nv) != Some(fill_byte) {
                    break;
                }
                end_off += i64::from(nv.size);
                count += 1;
            }
            let total = end_off - dst_start;
            if count >= 2 && total >= 16 {
                let dst_expr = if dst_base == "__stack_frame" {
                    let sname =
                        self.resolve_stack_name(stack_node_name(insns[start].inputs.first()?));
                    format!("&{sname}")
                } else {
                    format_base_plus_offset(&dst_base, dst_start)
                };
                return Some((
                    count,
                    format!("memset({dst_expr}, 0x{fill_byte:02X}, {total});"),
                ));
            }
        }

        // 2. Try memcpy fold (consecutive stores from contiguous loads >= 16 bytes)
        if dst_base != "__stack_frame"
            && let Some((src_base, src_start)) = extract_load_src(start)
            && src_base != dst_base
        {
            let mut end_dst = dst_start + first_size;
            let mut end_src = src_start + first_size;
            let mut count = 1usize;
            while let Some(next) = insns.get(start + count) {
                if next.op != Op::Store {
                    break;
                }
                let Some((nb, noff)) = extract_ptr(start + count, 0) else {
                    break;
                };
                let Some((sb, soff)) = extract_load_src(start + count) else {
                    break;
                };
                let Some(nv) = next.inputs.get(1) else {
                    break;
                };
                if nb != dst_base || noff != end_dst || sb != src_base || soff != end_src {
                    break;
                }
                let sz = i64::from(nv.size);
                end_dst += sz;
                end_src += sz;
                count += 1;
            }
            let total = end_dst - dst_start;
            if count >= 2 && total >= 16 {
                let dst_expr = coerce_for_target_with_fields(
                    &format_base_plus_offset(&dst_base, dst_start),
                    "void *",
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                let src_expr = coerce_for_target_with_fields(
                    &format_base_plus_offset(&src_base, src_start),
                    "const void *",
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                return Some((count, format!("memcpy({dst_expr}, {src_expr}, {total});")));
            }
        }

        None
    }

    pub(super) fn is_boilerplate_insn(
        &self,
        bid: usize,
        is_exit_block: bool,
        insn: &ZirInsn,
    ) -> bool {
        if let Some(out) = &insn.output
            && let Some(name) = out.name.as_deref()
            && is_frame_or_sp_name(name)
            && out.version > 0
            && !self
                .sp_fp_regs_used
                .contains(&(out.space, out.offset, out.version))
        {
            return true;
        }
        // Suppress `&local_XX` address-materialization instructions once resolved by `stack_addrs`
        if let Some(out) = &insn.output
            && out.is_ssa_trackable()
            && out.version > 0
            && self
                .stack_addrs
                .contains_key(&(out.space, out.offset, out.version))
        {
            return true;
        }
        // Suppress entry & shrink-wrapped callee-saved register spills to negative stack slots
        let win64_abi = self.analysis.layout.format == "PE"
            && self.zir.architecture == zeus_core::arch::Architecture::X86_64;
        let conv_hint = if win64_abi {
            CallingConvention::Win64
        } else {
            CallingConvention::SysVAmd64
        };
        if insn.op == Op::Store
            && insn.inputs.len() >= 2
            && insn.inputs[0].space == Space::Stack
            && (insn.inputs[0].offset as i64) < 0
            && insn.inputs[1].space == Space::Register
            && insn.inputs[1].version == 0
            && is_callee_saved_reg_for_conv(insn.inputs[1].name.as_deref().unwrap_or(""), conv_hint)
            && (bid == self.zir.entry
                || self
                    .callee_save_slots
                    .contains(&stack_node_name(&insn.inputs[0])))
        {
            return true;
        }
        // Suppress exit callee-saved register restores in Return blocks
        if is_exit_block
            && insn.op == Op::Load
            && insn
                .inputs
                .first()
                .is_some_and(|v| v.space == Space::Stack && (v.offset as i64) < 0)
            && (insn
                .output
                .as_ref()
                .and_then(|v| v.name.as_deref())
                .is_some_and(|n| is_callee_saved_reg_for_conv(n, conv_hint))
                || self
                    .callee_save_slots
                    .contains(&stack_node_name(&insn.inputs[0])))
        {
            return true;
        }
        false
    }

    pub(super) fn render_insn(
        &self,
        idx: usize,
        insn: &ZirInsn,
        folded: &FoldedInputs,
        ssa_defs: &BTreeMap<SsaKey, &ZirInsn>,
        ssa_def_idx: &BTreeMap<SsaKey, usize>,
        inlined_keys: &BTreeSet<SsaKey>,
    ) -> Option<(String, LineKind)> {
        let out = insn.output.as_ref().map(|v| self.fmt_var(v));
        let arg = |slot: usize| -> String {
            let allow_global = is_address_context(insn.op, slot);
            folded
                .get(&(idx, slot))
                .map(FoldedValue::as_value_str)
                .unwrap_or_else(|| {
                    insn.inputs
                        .get(slot)
                        .map(|v| self.var_to_fold_expr_ctx(v, allow_global).as_value_str())
                        .unwrap_or_default()
                })
        };

        match insn.op {
            Op::Phi => {
                let dst = out?;
                let args: Vec<String> = insn.inputs.iter().map(|v| self.fmt_var(v)).collect();
                Some((
                    format!("{dst} = phi({});", args.join(", ")),
                    LineKind::Statement,
                ))
            }
            Op::Copy => {
                let dst = out?;
                if let Some(FoldedValue {
                    display:
                        FoldExpr::FieldBase {
                            param,
                            offset,
                            index: None,
                            ..
                        },
                    ..
                }) = folded.get(&(idx, 0))
                    && *offset > 0
                    && let Some(addr_stmt) = self.try_format_struct_field_addr(&dst, param, *offset)
                {
                    return Some((addr_stmt, LineKind::Statement));
                }
                let raw = arg(0);
                let src = strip_outer_parens(&raw);
                if dst == src {
                    if insn.address != 0 {
                        self.dce_elided_addrs.borrow_mut().insert(insn.address);
                    }
                    return None;
                }
                let final_src = self.var_c_types.get(&dst).map_or_else(
                    || src.to_owned(),
                    |ty| {
                        let nt = normalize_c_type(ty);
                        if matches!(nt.as_str(), "float" | "double") {
                            coerce_fp_bits_if_needed(
                                src,
                                &nt,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        } else if matches!(
                            nt.as_str(),
                            "uint64_t" | "int64_t" | "uintptr_t" | "intptr_t"
                        ) && expr_c_type_with_fields(
                            src,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                        .as_deref()
                        .is_some_and(|st| st.trim() == "double")
                        {
                            let bits =
                                format!("double_to_bits({})", strip_outer_parens(src).trim());
                            coerce_for_target_with_fields(
                                &bits,
                                ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        } else if matches!(nt.as_str(), "uint32_t" | "int32_t")
                            && expr_c_type_with_fields(
                                src,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                            .as_deref()
                            .is_some_and(|st| st.trim() == "float")
                        {
                            let bits = format!("float_to_bits({})", strip_outer_parens(src).trim());
                            coerce_for_target_with_fields(
                                &bits,
                                ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        } else {
                            coerce_for_target_with_fields(
                                src,
                                ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        }
                    },
                );
                Some((format!("{dst} = {final_src};"), LineKind::Statement))
            }
            Op::ZExt | Op::SExt | Op::Trunc => {
                let dst = out?;
                if insn.op == Op::ZExt
                    && matches!(
                        self.zir.architecture,
                        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
                    )
                {
                    if insn.note.as_deref() == Some("cvtsi32_si128") {
                        return Some((
                            format!("{dst} = _mm_cvtsi32_si128({});", arg(0)),
                            LineKind::Statement,
                        ));
                    }
                    if insn.note.as_deref() == Some("loadl_epi64") {
                        let a0 = arg(0);
                        let trimmed = a0.trim();
                        for pfx in ["*(const uint64_t *)", "*(uint64_t *)"] {
                            if let Some(rest) = trimmed.strip_prefix(pfx) {
                                return Some((
                                    format!(
                                        "{dst} = _mm_loadl_epi64({});",
                                        wrap_cast_atom_ssa(rest)
                                    ),
                                    LineKind::Statement,
                                ));
                            }
                        }
                        let is_plain_lvalue = !trimmed.is_empty()
                            && trimmed
                                .bytes()
                                .next()
                                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                            && !trimmed.contains([
                                '(', ')', '+', '-', '*', '/', '%', '&', '|', '^', '<', '>', '?',
                                ':', ' ',
                            ]);
                        if is_plain_lvalue {
                            return Some((
                                format!("{dst} = _mm_loadl_epi64(&({trimmed}));"),
                                LineKind::Statement,
                            ));
                        }
                        return Some((
                            format!("{dst} = (unsigned __int128)(uint64_t)({trimmed});"),
                            LineKind::Statement,
                        ));
                    }
                }
                let rendered = self.format_zext_clean(insn, &arg(0));
                if matches!(insn.op, Op::ZExt | Op::Trunc)
                    && let Some(in_var) = insn.inputs.first()
                    && let Some(out_var) = &insn.output
                    && in_var.size <= 2
                    && out_var.size <= 4
                    && strip_outer_parens(&arg(0)) == dst
                    && (matches!(
                        self.inferred_types.for_value(in_var),
                        TypeFact::Concrete(TypeKind::Int { signed: false, bits }) if bits <= 16
                    ) || (in_var.size == 2 && matches!(dst.as_str(), "lo" | "hi")))
                {
                    if insn.address != 0 {
                        self.dce_elided_addrs.borrow_mut().insert(insn.address);
                    }
                    return None;
                }
                let final_rhs = self.var_c_types.get(&dst).map_or(rendered.clone(), |ty| {
                    let nt = normalize_c_type(ty);
                    if matches!(nt.as_str(), "float" | "double") {
                        coerce_fp_bits_if_needed(
                            &arg(0),
                            &nt,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                    } else {
                        coerce_for_target_with_fields(
                            &rendered,
                            ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                    }
                });
                Some((format!("{dst} = {final_rhs};"), LineKind::Statement))
            }
            Op::IntToFloat => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| u32::from(v.size) * 8);
                let ty = if bits <= 32 { "float" } else { "double" };
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                if self.zir.architecture == zeus_core::arch::Architecture::Wasm {
                    let in_bits = insn.inputs.first().map_or(32, |v| v.size * 8);
                    let int_ty = c_int_type(insn.note.as_deref() != Some("unsigned"), in_bits);
                    Some((
                        format!("{dst} = ({ty})({int_ty})({operand});"),
                        LineKind::Statement,
                    ))
                } else {
                    Some((format!("{dst} = ({ty})({operand});"), LineKind::Statement))
                }
            }
            Op::FloatToInt => {
                let dst = out?;
                let bits = insn.output.as_ref().map_or(64, |v| v.size * 8);
                let ty = c_int_type(insn.note.as_deref() != Some("unsigned"), bits);
                let src = if self.zir.architecture == zeus_core::arch::Architecture::Wasm {
                    let fp_ty = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                        "float"
                    } else {
                        "double"
                    };
                    coerce_fp_bits_if_needed(
                        &arg(0),
                        fp_ty,
                        &self.var_c_types,
                        &self.struct_field_types,
                    )
                } else {
                    arg(0)
                };
                Some((format!("{dst} = ({ty})({src});"), LineKind::Statement))
            }
            Op::Load => {
                let dst = out?;
                let value = insn.output.as_ref()?;
                let rhs = if let Some(ptr) = folded.get(&(idx, 0)) {
                    self.format_simd_load(insn, &ptr.display, value)
                        .unwrap_or_else(|| self.format_memory_target(&ptr.display, value))
                } else {
                    let ptr_expr = self.var_to_fold_expr(insn.inputs.first()?);
                    self.format_simd_load(insn, &ptr_expr, value)
                        .unwrap_or_else(|| self.format_memory_target(&ptr_expr, value))
                };
                let coerced = self.var_c_types.get(&dst).map_or_else(
                    || rhs.clone(),
                    |ty| {
                        coerce_for_target_with_fields(
                            &rhs,
                            ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                    },
                );
                Some((format!("{dst} = {coerced};"), LineKind::Statement))
            }
            Op::Store => {
                let raw = arg(1);
                let val = strip_outer_parens(&raw);
                let value = insn.inputs.get(1)?;
                let lhs = if let Some(ptr) = folded.get(&(idx, 0)) {
                    self.format_memory_target(&ptr.display, value)
                } else {
                    self.format_memory_target(&self.var_to_fold_expr(insn.inputs.first()?), value)
                };
                if value.size == 16
                    && let Some(dst_ptr) = lhs.strip_prefix("*(unsigned __int128 *)(void *)")
                {
                    if val == "0" {
                        self.record_called_extern("memset", "void *");
                        return Some((format!("memset({dst_ptr}, 0, 16);"), LineKind::Statement));
                    }
                    if let Some(src_ptr) = val
                        .strip_prefix("_mm_loadu_si128(")
                        .or_else(|| val.strip_prefix("_mm_load_si128("))
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        let src_clean = src_ptr
                            .trim()
                            .strip_prefix("(const void *)")
                            .map(str::trim)
                            .unwrap_or(src_ptr.trim());
                        self.record_called_extern("memcpy", "void *");
                        return Some((
                            format!("memcpy({dst_ptr}, {src_clean}, 16);"),
                            LineKind::Statement,
                        ));
                    }
                }
                if insn.note.as_deref() == Some("storel_ps")
                    && matches!(
                        self.zir.architecture,
                        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
                    )
                {
                    let ptr_arg = lhs
                        .strip_prefix("*(const uint64_t *)")
                        .or_else(|| lhs.strip_prefix("*(uint64_t *)"))
                        .map_or_else(
                            || format!("(void *)&({lhs})"),
                            |rest| format!("(void *){}", wrap_cast_atom_ssa(rest)),
                        );
                    self.record_called_extern("_mm_storel_ps", "void");
                    return Some((
                        format!("_mm_storel_ps({ptr_arg}, {val});"),
                        LineKind::Statement,
                    ));
                }
                if value.is_ssa_trackable()
                    && value.version > 0
                    && let Some(def) = ssa_defs.get(&(value.space, value.offset, value.version))
                    && matches!(def.op, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor)
                    && def.inputs.len() >= 2
                {
                    // Check if def.inputs[0] renders identically to `lhs`, or `rhs_str` does (commutative)
                    let block_def_idx = ssa_def_idx
                        .get(&(value.space, value.offset, value.version))
                        .copied();
                    if let Some(d_idx) = block_def_idx {
                        let d_arg = |s: usize| {
                            folded
                                .get(&(d_idx, s))
                                .map(FoldedValue::as_value_str)
                                .unwrap_or_else(|| {
                                    def.inputs
                                        .get(s)
                                        .map(|v| self.var_to_fold_expr(v).as_value_str())
                                        .unwrap_or_default()
                                })
                        };
                        let d0 = d_arg(0);
                        let d1 = d_arg(1);
                        let c1 = (def.inputs[1].space == Space::Constant)
                            .then_some(def.inputs[1].offset);
                        if let Some(compound) = crate::idioms::try_format_store_compound(
                            &lhs, def.op, &d0, &d1, c1, value.size,
                        ) {
                            return Some((compound, LineKind::Statement));
                        }
                        if matches!(def.op, Op::Add | Op::And | Op::Or | Op::Xor) {
                            let c0 = (def.inputs[0].space == Space::Constant)
                                .then_some(def.inputs[0].offset);
                            if let Some(compound) = crate::idioms::try_format_store_compound(
                                &lhs, def.op, &d1, &d0, c0, value.size,
                            ) {
                                return Some((compound, LineKind::Statement));
                            }
                        }
                    }
                }
                let coerced_val = if let Some(ptr) = insn.inputs.first()
                    && ptr.space == Space::Constant
                    && let Some((kind, _)) = self.uefi_ctx.global_name(ptr.offset)
                {
                    let cty = kind.c_type_name();
                    if val.trim_start().starts_with(&format!("({cty})")) {
                        val.to_owned()
                    } else {
                        format!("({cty}){}", wrap_cast_atom_ssa(val))
                    }
                } else {
                    expr_c_type(&lhs, &self.var_c_types).map_or_else(
                        || val.to_owned(),
                        |lhs_ty| {
                            coerce_for_target_with_fields(
                                val,
                                &lhs_ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        },
                    )
                };
                Some((format!("{lhs} = {coerced_val};"), LineKind::Statement))
            }
            Op::Select => {
                let dst = out?;
                if let Some(cmp_def) = insn.inputs.first().and_then(|c| {
                    c.is_ssa_trackable()
                        .then(|| ssa_defs.get(&(c.space, c.offset, c.version)).copied())
                        .flatten()
                }) && cmp_def.inputs.len() >= 2
                    && let Some(pred) = folded.get(&(idx, 0)).and_then(|v| v.predicate.as_ref())
                    && let Some(cmp) = &pred.comparison
                    && let Some(lifted) = {
                        let exprs = self.expressions.borrow();
                        let cmp_l = render_expr(&exprs, cmp.left);
                        let cmp_r = render_expr(&exprs, cmp.right);
                        crate::idioms::try_lift_select_idiom(
                            cmp_def.op,
                            &cmp_l,
                            &cmp_r,
                            &arg(1),
                            &arg(2),
                        )
                    }
                    .filter(|s| !s.starts_with("min(") && !s.starts_with("max("))
                {
                    if lifted.starts_with("abs(") {
                        self.record_called_extern("abs", "int");
                    }
                    return Some((format!("{dst} = {lifted};"), LineKind::Statement));
                }
                let a1 = arg(1);
                let a2 = arg(2);
                let dst_fp_ty = self
                    .var_c_types
                    .get(&dst)
                    .map(|t| normalize_c_type(t))
                    .filter(|t| matches!(t.as_str(), "float" | "double"))
                    .or_else(|| {
                        match insn
                            .output
                            .as_ref()
                            .map(|v| self.inferred_types.for_value(v))
                        {
                            Some(TypeFact::Concrete(TypeKind::Float { bits: 32 })) => {
                                Some("float".to_owned())
                            }
                            Some(TypeFact::Concrete(TypeKind::Float { bits: 64 })) => {
                                Some("double".to_owned())
                            }
                            _ => None,
                        }
                    });
                let (mut t_co, mut e_co) = if let Some(fp_ty) = dst_fp_ty {
                    (
                        coerce_fp_bits_if_needed(
                            &a1,
                            &fp_ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        ),
                        coerce_fp_bits_if_needed(
                            &a2,
                            &fp_ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        ),
                    )
                } else if let Some(dst_ty) = self.var_c_types.get(&dst) {
                    (
                        coerce_for_target_with_fields(
                            &a1,
                            dst_ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        ),
                        coerce_for_target_with_fields(
                            &a2,
                            dst_ty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        ),
                    )
                } else {
                    (a1, a2)
                };
                let t1 =
                    expr_c_type_with_fields(&t_co, &self.var_c_types, &self.struct_field_types);
                let t2 =
                    expr_c_type_with_fields(&e_co, &self.var_c_types, &self.struct_field_types);
                let p1 = t1.as_deref().is_some_and(is_pointer_c_type);
                let p2 = t2.as_deref().is_some_and(is_pointer_c_type);
                if (p1 != p2 && !(p1 && is_zero_literal(&e_co)) && !(p2 && is_zero_literal(&t_co)))
                    || (p1 && p2 && t1 != t2)
                {
                    if let Some(dst_ty) =
                        self.var_c_types.get(&dst).filter(|t| is_pointer_c_type(t))
                    {
                        let norm = normalize_c_type(dst_ty);
                        if !is_zero_literal(&t_co) && t1.as_deref() != Some(norm.as_str()) {
                            t_co = format!("({norm}){}", wrap_cast_atom_ssa(&t_co));
                        }
                        if !is_zero_literal(&e_co) && t2.as_deref() != Some(norm.as_str()) {
                            e_co = format!("({norm}){}", wrap_cast_atom_ssa(&e_co));
                        }
                    } else {
                        t_co = cast_ptr_to_uintptr_with_fields(
                            &t_co,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                        e_co = cast_ptr_to_uintptr_with_fields(
                            &e_co,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                    }
                }
                Some((
                    format!("{dst} = {} ? {t_co} : {e_co};", arg(0)),
                    LineKind::Statement,
                ))
            }
            Op::FCmp => {
                let dst = out?;
                let fp_ty = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                    "float"
                } else {
                    "double"
                };
                let lhs = coerce_fp_bits_if_needed(
                    strip_outer_parens(&arg(0)),
                    fp_ty,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                let rhs = coerce_fp_bits_if_needed(
                    strip_outer_parens(&arg(1)),
                    fp_ty,
                    &self.var_c_types,
                    &self.struct_field_types,
                );
                let cmp = format_float_comparison(insn, &lhs, &rhs);
                Some((format!("{dst} = {cmp};"), LineKind::Statement))
            }
            Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::X86Divide { .. }
            | Op::UMulH
            | Op::SMulH
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_) => {
                let dst = out?;
                let expr = format_ir_intrinsic(
                    self.zir.architecture,
                    insn,
                    (0..insn.inputs.len()).map(arg),
                );
                Some((format!("{dst} = {expr};"), LineKind::Statement))
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe => {
                let dst = out?;
                let sym = binop_sym(insn.op);
                if matches!(
                    insn.op,
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe
                ) {
                    let signed = matches!(insn.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                    let w = insn
                        .inputs
                        .iter()
                        .take(2)
                        .map(|v| v.size)
                        .filter(|&s| s > 0)
                        .min()
                        .unwrap_or(8);
                    let lhs_s = strip_outer_parens(&arg(0)).to_owned();
                    let rhs_s = strip_outer_parens(&arg(1)).to_owned();
                    if matches!(insn.op, Op::ULt | Op::ULe) {
                        if insn.inputs[1].space == Space::Constant
                            && let Some(rc) = crate::idioms::try_lift_range_check_structured(
                                &lhs_s,
                                sym,
                                insn.inputs[1].offset,
                                w.saturating_mul(8),
                                self.inferred_types.is_signed(&insn.inputs[0]),
                            )
                        {
                            return Some((
                                format!("{dst} = {};", rc.format()),
                                LineKind::Statement,
                            ));
                        }
                        if insn.inputs[0].space == Space::Constant
                            && let Some(rc) = crate::idioms::try_lift_range_check_structured(
                                &rhs_s,
                                flip_cmp_sym(sym),
                                insn.inputs[0].offset,
                                w.saturating_mul(8),
                                self.inferred_types.is_signed(&insn.inputs[1]),
                            )
                        {
                            return Some((
                                format!("{dst} = {};", rc.format()),
                                LineKind::Statement,
                            ));
                        }
                    }
                    let (l_un, r_un) = if signed {
                        (false, false)
                    } else {
                        (
                            self.is_concretely_unsigned_for_cmp(&insn.inputs[0], w, &lhs_s),
                            self.is_concretely_unsigned_for_cmp(&insn.inputs[1], w, &rhs_s),
                        )
                    };
                    let is_signed_order = matches!(insn.op, Op::SLt | Op::SLe);
                    let (l_co, r_co) = maybe_coerce_cmp_with_signed(
                        &lhs_s,
                        &rhs_s,
                        is_signed_order,
                        w,
                        &self.var_c_types,
                    );
                    let cmp = normalize_cmp_typed(&l_co, sym, &r_co, signed, w, l_un, r_un);
                    Some((format!("{dst} = {cmp};"), LineKind::Statement))
                } else if matches!(insn.op, Op::And | Op::Or)
                    && insn.output.as_ref().is_some_and(|o| o.size == 1)
                    && let (Some(c0), Some(c1)) = (folded.get(&(idx, 0)), folded.get(&(idx, 1)))
                    && {
                        let exprs = self.expressions.borrow();
                        is_boolean_folded_value(&exprs, c0) && is_boolean_folded_value(&exprs, c1)
                    }
                {
                    let is_or = insn.op == Op::Or;
                    let sep = if is_or { "||" } else { "&&" };
                    let mut parts = Vec::new();
                    for child in [c0, c1] {
                        if let Some(pred) = &child.predicate {
                            let exprs = self.expressions.borrow();
                            match &pred.tree {
                                Some(PredicateTree::Or(sub)) if is_or => {
                                    parts.extend(
                                        sub.iter()
                                            .map(|p| format!("({})", render_predicate(&exprs, p))),
                                    );
                                }
                                Some(PredicateTree::And(sub)) if !is_or => {
                                    parts.extend(
                                        sub.iter()
                                            .map(|p| format!("({})", render_predicate(&exprs, p))),
                                    );
                                }
                                _ => parts.push(format!("({})", render_predicate(&exprs, pred))),
                            }
                        } else {
                            parts.push(format!("({})", strip_outer_parens(&child.as_value_str())));
                        }
                    }
                    Some((
                        format!("{dst} = {};", parts.join(&format!(" {sep} "))),
                        LineKind::Statement,
                    ))
                } else {
                    if matches!(insn.op, Op::Add)
                        && let Some((param, offset, delta)) = match (
                            folded.get(&(idx, 0)),
                            insn.inputs.get(1).and_then(|v| constant_offset(Op::Add, v)),
                            folded.get(&(idx, 1)),
                            insn.inputs
                                .first()
                                .and_then(|v| constant_offset(Op::Add, v)),
                        ) {
                            (
                                Some(FoldedValue {
                                    display:
                                        FoldExpr::FieldBase {
                                            param,
                                            offset,
                                            index: None,
                                            ..
                                        },
                                    ..
                                }),
                                Some(delta),
                                _,
                                _,
                            ) => Some((param.clone(), *offset, delta)),
                            (
                                _,
                                _,
                                Some(FoldedValue {
                                    display:
                                        FoldExpr::FieldBase {
                                            param,
                                            offset,
                                            index: None,
                                            ..
                                        },
                                    ..
                                }),
                                Some(delta),
                            ) => Some((param.clone(), *offset, delta)),
                            (_, Some(delta), _, _) => insn.inputs.first().and_then(|v| {
                                let name = self.fmt_var(v);
                                (self.struct_fields.contains_key(&name)
                                    || self.union_fields.contains_key(&name))
                                .then_some((name, 0u64, delta))
                            }),
                            (_, _, _, Some(delta)) => insn.inputs.get(1).and_then(|v| {
                                let name = self.fmt_var(v);
                                (self.struct_fields.contains_key(&name)
                                    || self.union_fields.contains_key(&name))
                                .then_some((name, 0u64, delta))
                            }),
                            _ => None,
                        }
                        && let Some(total_off) = offset.checked_add_signed(delta)
                        && total_off > 0
                        && let Some(addr_stmt) =
                            self.try_format_struct_field_addr(&dst, &param, total_off)
                    {
                        return Some((addr_stmt, LineKind::Statement));
                    }
                    if matches!(insn.op, Op::Sub | Op::Or)
                        && !has_inlined_bitwise_dep(insn, ssa_defs, inlined_keys)
                        && let Some(bw) =
                            crate::idioms::try_lift_bitwise_idiom(insn, ssa_defs, &|v| {
                                self.fmt_var(v)
                            })
                    {
                        if bw.starts_with("abs(") {
                            self.record_called_extern("abs", "int");
                        }
                        return Some((format!("{dst} = {bw};"), LineKind::Statement));
                    }
                    let rhs_str = if insn.op == Op::And
                        && insn
                            .inputs
                            .get(1)
                            .is_some_and(|c| c.space == Space::Constant)
                    {
                        crate::idioms::format_bitclear_mask(
                            insn.inputs[1].offset,
                            insn.inputs[1].size,
                        )
                        .unwrap_or_else(|| arg(1))
                    } else {
                        arg(1)
                    };
                    let dst_is_ptr = self
                        .var_c_types
                        .get(&dst)
                        .is_some_and(|ty| is_pointer_c_type(ty));
                    let decl_elem = self
                        .var_c_types
                        .get(&dst)
                        .and_then(|ty| pointer_elem_size(ty))
                        .and_then(|b| u16::try_from(b).ok());
                    let elem_bytes =
                        decl_elem.or_else(|| self.typed_pointer_elems.get(&dst).map(|(b, _)| *b));
                    let allow_compound = !(matches!(insn.op, Op::Add | Op::Sub)
                        && dst_is_ptr
                        && decl_elem.is_none());
                    if allow_compound
                        && let Some(compound) = crate::idioms::try_format_compound_assign(
                            &dst,
                            insn.op,
                            &arg(0),
                            &rhs_str,
                            elem_bytes,
                        )
                    {
                        return Some((compound, LineKind::Statement));
                    }
                    let arg0_s = arg(0);
                    let lhs_is_safe_byte_ptr = dst_is_ptr
                        && matches!(insn.op, Op::Add | Op::Sub)
                        && expr_c_type_with_fields(
                            &arg0_s,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                        .as_deref()
                        .is_some_and(is_byte_pointer_c_type)
                        && !expr_c_type_with_fields(
                            &rhs_str,
                            &self.var_c_types,
                            &self.struct_field_types,
                        )
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                        && insn.inputs.get(1).is_none_or(|off_n| {
                            off_n.space != Space::Constant
                                || (insn.op == Op::Sub && off_n.offset < 0x1_0000_0000)
                                || (insn.op == Op::Add
                                    && (off_n.offset as i64) >= 0
                                    && off_n.offset < 0x1_0000_0000)
                        });
                    let (left, right) = if lhs_is_safe_byte_ptr {
                        let r_trim = rhs_str.trim();
                        let r_fmt = if strip_outer_parens(r_trim).contains(' ') {
                            if r_trim.starts_with('(') && r_trim.ends_with(')') {
                                r_trim.to_owned()
                            } else {
                                format!("({r_trim})")
                            }
                        } else {
                            strip_outer_parens(r_trim).to_owned()
                        };
                        (strip_outer_parens(&arg0_s).to_owned(), r_fmt)
                    } else if matches!(
                        insn.op,
                        Op::Add
                            | Op::Sub
                            | Op::Mul
                            | Op::UDiv
                            | Op::SDiv
                            | Op::URem
                            | Op::SRem
                            | Op::And
                            | Op::Or
                            | Op::Xor
                            | Op::Shl
                            | Op::LShr
                            | Op::AShr
                    ) {
                        format_binary_operands_c11(
                            insn,
                            cast_ptr_to_uintptr_with_fields(
                                &arg0_s,
                                &self.var_c_types,
                                &self.struct_field_types,
                            ),
                            cast_ptr_to_uintptr_with_fields(
                                &rhs_str,
                                &self.var_c_types,
                                &self.struct_field_types,
                            ),
                            &self.var_c_types,
                        )
                    } else {
                        format_binary_operands_c11(insn, arg0_s, rhs_str, &self.var_c_types)
                    };
                    let expr_rhs = if self.zir.architecture == zeus_core::arch::Architecture::Wasm
                        && matches!(insn.op, Op::SDiv | Op::SRem | Op::UDiv | Op::URem)
                    {
                        let bits = match insn
                            .output
                            .as_ref()
                            .or(insn.inputs.first())
                            .map_or(4, |v| v.size)
                        {
                            8 => 64,
                            _ => 32,
                        };
                        let helper = match (insn.op, bits) {
                            (Op::SDiv, 64) => "wasm_div_s64",
                            (Op::SRem, 64) => "wasm_rem_s64",
                            (Op::UDiv, 64) => "wasm_div_u64",
                            (Op::URem, 64) => "wasm_rem_u64",
                            (Op::SDiv, _) => "wasm_div_s32",
                            (Op::SRem, _) => "wasm_rem_s32",
                            (Op::UDiv, _) => "wasm_div_u32",
                            _ => "wasm_rem_u32",
                        };
                        format!("{helper}({left}, {right})")
                    } else if matches!(self.zir.architecture, zeus_core::arch::Architecture::Arm64)
                        && matches!(insn.op, Op::UDiv | Op::SDiv)
                        && insn
                            .inputs
                            .get(1)
                            .is_none_or(|v| v.space != Space::Constant || v.offset == 0)
                    {
                        format!("((({right}) != 0) ? (({left}) {sym} ({right})) : 0)")
                    } else {
                        format!("{left} {sym} {right}")
                    };
                    let final_rhs = self
                        .var_c_types
                        .get(&dst)
                        .map_or(expr_rhs.clone(), |dst_ty| {
                            coerce_for_target_with_fields(
                                &expr_rhs,
                                dst_ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        });
                    Some((format!("{dst} = {final_rhs};"), LineKind::Statement))
                }
            }
            Op::Neg => {
                let dst = out?;
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                Some((format!("{dst} = -({operand});"), LineKind::Statement))
            }
            Op::Not => {
                let dst = out?;
                let operand = cast_ptr_to_uintptr(&arg(0), &self.var_c_types);
                Some((format!("{dst} = ~({operand});"), LineKind::Statement))
            }
            Op::Call => {
                let target_addr = insn.inputs.first()?.offset;
                let raw_name = self.analysis.display_name(target_addr);
                let callee = self.call_target_name(target_addr);
                let mut args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| {
                        let expr = folded.get(&(idx, slot)).map_or_else(
                            || self.var_to_fold_expr(&insn.inputs[slot]),
                            |value| value.display.clone(),
                        );
                        self.call_field_address(target_addr, slot - 1, &expr)
                            .unwrap_or_else(|| strip_outer_parens(&expr.as_value_str()).to_owned())
                    })
                    .collect();
                for i in 0..args.len().saturating_sub(1) {
                    let trimmed = args[i].trim();
                    let rodata_addr = trimmed
                        .strip_prefix("&g_")
                        .or_else(|| trimmed.strip_prefix("g_"))
                        .and_then(|hex| u64::from_str_radix(hex, 16).ok());
                    let slice_len = parse_const_len_arg(&args[i + 1]);
                    if let (Some(addr), Some(len)) = (rodata_addr, slice_len)
                        && let Some(text) = try_read_rodata_utf8_slice(self.analysis, addr, len)
                    {
                        args[i] = format_c_string_literal(&text);
                    }
                }
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                if self.fold_arc
                    && let Some(action) = raw_name.and_then(apple_runtime::classify_arc_call)
                {
                    self.arc_folded_calls.set(self.arc_folded_calls.get() + 1);
                    let rendered = apple_runtime::render_arc_folded_call(
                        action,
                        &args,
                        out.as_deref(),
                        keep_lhs,
                    );
                    if rendered.is_none() && insn.address != 0 {
                        self.dce_elided_addrs.borrow_mut().insert(insn.address);
                    }
                    return rendered;
                }
                if let Some(rendered) = raw_name.and_then(|n| {
                    apple_runtime::try_render_swift_runtime_call(n, &args, out.as_deref(), keep_lhs)
                }) {
                    return Some(rendered);
                }
                let call_sig = self.call_signatures.get(&target_addr).copied();
                let call_ret_ty = call_sig
                    .and_then(|s| render_type_name(&s.return_type))
                    .map(|s| normalize_c_type(&s))
                    .unwrap_or_else(|| "uintptr_t".into());
                let self_fn_ident = identifier(&self.zir.name);
                let is_self_call = callee == self_fn_ident;
                if is_self_call && !self.self_param_tys.is_empty() {
                    if args.len() < self.self_param_tys.len() {
                        args.resize(self.self_param_tys.len(), "0".to_owned());
                    } else if args.len() > self.self_param_tys.len() {
                        args.truncate(self.self_param_tys.len());
                    }
                }
                let is_std_call = is_c_preamble_std_func(&callee);
                for (slot_idx, arg_s) in args.iter_mut().enumerate() {
                    let std_param = c_std_param_type(&callee, slot_idx);
                    let target_pty = if is_self_call {
                        self.self_param_tys.get(slot_idx).cloned()
                    } else if let Some(sp) = std_param {
                        Some(sp.to_owned())
                    } else if is_std_call
                        || self.zir.architecture == zeus_core::arch::Architecture::Wasm
                    {
                        call_sig
                            .and_then(|s| s.params.get(slot_idx))
                            .and_then(|(_, param_ty)| render_type_name(param_ty))
                            .filter(|p| {
                                let np = normalize_c_type(p);
                                if is_std_call {
                                    np != "void"
                                } else {
                                    matches!(np.as_str(), "float" | "double")
                                }
                            })
                            .or_else(|| {
                                if self.zir.architecture != zeus_core::arch::Architecture::Wasm {
                                    return None;
                                }
                                let wasm = self.analysis.layout.wasm.as_deref()?;
                                let type_idx =
                                    wasm.func_by_va(target_addr).map(|f| f.type_idx).or_else(
                                        || wasm.import_by_va(target_addr).map(|imp| imp.type_idx),
                                    )?;
                                match wasm.func_type(type_idx)?.params.get(slot_idx)? {
                                    zeus_core::arch::WasmValType::F32 => Some("float".to_owned()),
                                    zeus_core::arch::WasmValType::F64 => Some("double".to_owned()),
                                    _ => None,
                                }
                            })
                    } else {
                        None
                    };
                    if let Some(pty) = target_pty {
                        let norm_p = normalize_c_type(&pty);
                        if matches!(norm_p.as_str(), "float" | "double") {
                            *arg_s = coerce_fp_bits_if_needed(
                                arg_s,
                                &norm_p,
                                &self.var_c_types,
                                &self.struct_field_types,
                            );
                            continue;
                        }
                        let effective_pty = if (is_std_call || std_param.is_some())
                            && arg_s.trim().starts_with('"')
                            && matches!(pty.trim(), "int8_t *" | "const int8_t *")
                        {
                            if pty.trim().starts_with("const ") {
                                "const char *".to_owned()
                            } else {
                                "char *".to_owned()
                            }
                        } else {
                            pty
                        };
                        *arg_s = coerce_for_target_with_fields(
                            arg_s,
                            &effective_pty,
                            &self.var_c_types,
                            &self.struct_field_types,
                        );
                    }
                }
                let abi_order = if self.unresolved_call_orders.contains(&target_addr) {
                    " /* ABI register order */"
                } else {
                    ""
                };
                let call_expr = if insn.note.as_deref() == Some("resolved virtual call")
                    && let Some(vc) = self
                        .virtual_calls
                        .iter()
                        .find(|vc| vc.address == insn.address)
                {
                    if vc.class.contains("::") {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                        format!(
                            "{}({}) /* witness +0x{:X} */",
                            vc.class,
                            args.join(", "),
                            vc.slot
                        )
                    } else if let Some(recv) = args.first() {
                        let method = raw_name.map(identifier).unwrap_or_else(|| {
                            format!("slot_{}", vc.slot / self.pointer_bytes().max(1))
                        });
                        let ret_fp_ty = if keep_lhs {
                            out.as_deref()
                                .and_then(|d| self.var_c_types.get(d))
                                .map(String::as_str)
                                .unwrap_or("uintptr_t")
                        } else {
                            "void"
                        };
                        let slot_idx = vc.slot / self.pointer_bytes().max(1);
                        if matches!(ret_fp_ty, "float" | "double") {
                            format!(
                                "(({ret_fp_ty} (*)())(*(uintptr_t *)(*(uintptr_t *)({recv}) + 0x{:X})))({}) /* {}::{method} */",
                                vc.slot,
                                args.join(", "),
                                vc.class
                            )
                        } else {
                            let raw_vcall = format!(
                                "((fn_ptr_t *)(*(uintptr_t *)({recv})))[{slot_idx}]({})",
                                args.join(", ")
                            );
                            if keep_lhs && is_pointer_c_type(ret_fp_ty) && ret_fp_ty != "fn_ptr_t" {
                                format!("({ret_fp_ty})({raw_vcall}) /* {}::{method} */", vc.class)
                            } else {
                                format!("{raw_vcall} /* {}::{method} */", vc.class)
                            }
                        }
                    } else {
                        self.record_called_extern(&callee, &call_ret_ty);
                        format!("{callee}({}){abi_order}", args.join(", "))
                    }
                } else {
                    self.record_called_extern(&callee, &call_ret_ty);
                    format!("{callee}({}){abi_order}", args.join(", "))
                };
                let final_call = if keep_lhs
                    && let Some(dst) = out.as_deref()
                    && let Some(dst_ty) = self.var_c_types.get(dst)
                {
                    if is_pointer_c_type(dst_ty) && !is_pointer_c_type(&call_ret_ty) {
                        if is_narrow_int_expr(&call_expr, &self.var_c_types) {
                            format!("({dst_ty})(uintptr_t)({call_expr})")
                        } else {
                            format!("({dst_ty})({call_expr})")
                        }
                    } else if !is_pointer_c_type(dst_ty) && is_pointer_c_type(&call_ret_ty) {
                        format!("(uintptr_t)({call_expr})")
                    } else {
                        call_expr
                    }
                } else {
                    call_expr
                };
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {final_call};"),
                    _ => format!("{final_call};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::CallInd => {
                let target = arg(0);
                let args: Vec<String> = (1..insn.inputs.len())
                    .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                    .collect();
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                if let Some(sym) = self.resolve_indirect_symbol(&insn.inputs[0], ssa_defs) {
                    let sig = self.type_library.get_function_with_builtins(&sym);
                    let ret_ty = sig
                        .and_then(|s| render_type_name(&s.return_type))
                        .map(|s| normalize_c_type(&s))
                        .unwrap_or_else(|| {
                            if keep_lhs {
                                "uintptr_t".into()
                            } else {
                                "void".into()
                            }
                        });
                    self.record_called_extern(&sym, &ret_ty);
                    let is_std_call = is_c_preamble_std_func(&sym);
                    let mut coerced_args = args;
                    for (slot_idx, arg_s) in coerced_args.iter_mut().enumerate() {
                        let std_param = c_std_param_type(&sym, slot_idx);
                        let target_pty = if let Some(sp) = std_param {
                            Some(sp.to_owned())
                        } else if is_std_call {
                            sig.and_then(|s| s.params.get(slot_idx))
                                .and_then(|(_, param_ty)| render_type_name(param_ty))
                                .filter(|p| p.trim() != "void")
                        } else {
                            None
                        };
                        if let Some(pty) = target_pty {
                            let effective_pty = if (is_std_call || std_param.is_some())
                                && arg_s.trim().starts_with('"')
                                && matches!(pty.trim(), "int8_t *" | "const int8_t *")
                            {
                                if pty.trim().starts_with("const ") {
                                    "const char *".to_owned()
                                } else {
                                    "char *".to_owned()
                                }
                            } else {
                                pty
                            };
                            *arg_s = coerce_for_target_with_fields(
                                arg_s,
                                &effective_pty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            );
                        }
                    }
                    let call_expr = format!("{sym}({})", coerced_args.join(", "));
                    let final_call = if keep_lhs
                        && let Some(dst) = out.as_deref()
                        && let Some(dst_ty) = self.var_c_types.get(dst)
                    {
                        if is_pointer_c_type(dst_ty) && !is_pointer_c_type(&ret_ty) {
                            format!("({dst_ty})({call_expr})")
                        } else if !is_pointer_c_type(dst_ty) && is_pointer_c_type(&ret_ty) {
                            format!("(uintptr_t)({call_expr})")
                        } else {
                            call_expr
                        }
                    } else {
                        call_expr
                    };
                    let line = match (keep_lhs, out) {
                        (true, Some(dst)) => format!("{dst} = {final_call};"),
                        _ => format!("{final_call};"),
                    };
                    return Some((line, LineKind::Statement));
                }
                if let Some(resolved) = self.uefi_calls.get(&insn.address) {
                    self.used_uefi.borrow_mut().record_method(resolved);
                    let mut uefi_args = Vec::with_capacity(args.len());
                    for (slot_idx, arg_s) in args.iter().enumerate() {
                        let hint = resolved
                            .method
                            .param_hints
                            .get(slot_idx)
                            .copied()
                            .unwrap_or(zeus_types::uefi::UefiParamHint::Normal);
                        let inp_node = insn.inputs.get(1 + slot_idx);
                        let const_va =
                            inp_node.and_then(|v| self.resolve_const_expr_addr(v, ssa_defs, 4));
                        let formatted = match (hint, const_va) {
                            (zeus_types::uefi::UefiParamHint::GuidPtr, Some(va))
                                if va >= 0x1000 || self.is_mapped_low_data_addr(va) =>
                            {
                                if let Some((gname, gbytes)) = self.uefi_ctx.known_guid_at(va) {
                                    self.used_uefi.borrow_mut().record_guid(
                                        va,
                                        gname.to_owned(),
                                        gbytes,
                                        true,
                                    );
                                    format!("&{gname}")
                                } else if let Some(gbytes) =
                                    crate::uefi::read_guid_bytes_at(self.analysis, va)
                                {
                                    let ident =
                                        zeus_types::uefi::format_unknown_guid_ident(&gbytes);
                                    self.used_uefi.borrow_mut().record_guid(
                                        va,
                                        ident.clone(),
                                        gbytes,
                                        false,
                                    );
                                    format!("&{ident}")
                                } else {
                                    arg_s.clone()
                                }
                            }
                            (zeus_types::uefi::UefiParamHint::WideStr, Some(va))
                                if va >= 0x1000 || self.is_mapped_low_data_addr(va) =>
                            {
                                if let Some((text, true)) =
                                    self.analysis.string_or_rodata_with_encoding_at(va)
                                {
                                    crate::hir::printer::format_c_wide_string_literal(&text)
                                } else {
                                    arg_s.clone()
                                }
                            }
                            _ => arg_s.clone(),
                        };
                        uefi_args.push(formatted);
                    }
                    let call_expr = format!(
                        "{}->{}({})",
                        resolved.base_expr,
                        resolved.method.name,
                        uefi_args.join(", ")
                    );
                    let final_call = if keep_lhs
                        && let Some(dst) = out.as_deref()
                        && let Some(dst_ty) = self.var_c_types.get(dst)
                        && is_pointer_c_type(dst_ty)
                    {
                        format!("({dst_ty})({call_expr})")
                    } else {
                        call_expr
                    };
                    let line = match (keep_lhs, out) {
                        (true, Some(dst)) => format!("{dst} = {final_call};"),
                        _ => format!("{final_call};"),
                    };
                    return Some((line, LineKind::Statement));
                }
                if let Some((line, kind, resolved_witness)) =
                    apple_runtime::try_render_apple_indirect_call(
                        self.analysis,
                        &target,
                        &args,
                        out.as_deref(),
                        keep_lhs,
                        self.pointer_bytes(),
                    )
                {
                    if resolved_witness {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                    }
                    return Some((line, kind));
                }
                if let Some((recv, slot)) = detect_vtable_call_expr(
                    &target,
                    args.first().map(String::as_str),
                    self.pointer_bytes(),
                ) {
                    let ret_fp_ty = if keep_lhs {
                        out.as_deref()
                            .and_then(|d| self.var_c_types.get(d))
                            .map(String::as_str)
                            .unwrap_or("uintptr_t")
                    } else {
                        "void"
                    };
                    let call_expr = if matches!(ret_fp_ty, "float" | "double") {
                        let slot_off = slot * self.pointer_bytes();
                        format!(
                            "(({ret_fp_ty} (*)())(*(uintptr_t *)(*(uintptr_t *)({recv}) + 0x{slot_off:X})))({}) /* vtable slot_{slot} */",
                            args.join(", ")
                        )
                    } else {
                        let raw_vcall = format!(
                            "((fn_ptr_t *)(*(uintptr_t *)({recv})))[{slot}]({})",
                            args.join(", ")
                        );
                        if keep_lhs && is_pointer_c_type(ret_fp_ty) && ret_fp_ty != "fn_ptr_t" {
                            format!("({ret_fp_ty})({raw_vcall}) /* vtable slot_{slot} */")
                        } else {
                            format!("{raw_vcall} /* vtable slot_{slot} */")
                        }
                    };
                    let line = match (keep_lhs, out) {
                        (true, Some(dst)) => format!("{dst} = {call_expr};"),
                        _ => format!("{call_expr};"),
                    };
                    return Some((line, LineKind::Statement));
                }
                let cand_comment = insn
                    .note
                    .as_deref()
                    .and_then(|n| {
                        n.strip_prefix("wasm_call_indirect:")
                            .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                    })
                    .and_then(|rest| {
                        let mut parts = rest.split(':');
                        let tbl = parts.next()?.parse::<u32>().ok()?;
                        let ty = parts.next()?.parse::<u32>().ok()?;
                        let wasm = self.analysis.layout.wasm.as_deref()?;
                        let names: Vec<String> = wasm
                            .call_indirect_candidates(tbl, ty)
                            .into_iter()
                            .filter_map(|(_, va)| self.analysis.display_name(va).map(identifier))
                            .collect();
                        (!names.is_empty())
                            .then(|| format!(" /* candidates: {} */", names.join(", ")))
                    })
                    .unwrap_or_default();
                let ret_fp_ty = if keep_lhs {
                    out.as_deref()
                        .and_then(|d| self.var_c_types.get(d))
                        .map(String::as_str)
                        .unwrap_or("uintptr_t")
                } else {
                    "void"
                };
                let call_expr = if self.is_callable_fp_target(&target) {
                    let clean_target = strip_outer_parens(target.trim());
                    let raw_call = format!("{clean_target}({})", args.join(", "));
                    if keep_lhs
                        && let Some(dst) = out.as_deref()
                        && let Some(dst_ty) = self.var_c_types.get(dst)
                        && is_pointer_c_type(dst_ty)
                    {
                        format!("({dst_ty})({raw_call})")
                    } else {
                        raw_call
                    }
                } else {
                    let target_cast = if is_narrow_int_expr_with_fields(
                        &target,
                        &self.var_c_types,
                        &self.struct_field_types,
                    ) {
                        format!("(uintptr_t)({})", strip_outer_parens(target.trim()))
                    } else {
                        target.clone()
                    };
                    if !matches!(ret_fp_ty, "float" | "double") {
                        let trimmed = target_cast.trim();
                        let raw_call = if trimmed.starts_with("(uintptr_t)") {
                            format!("((fn_ptr_t){trimmed})({})", args.join(", "))
                        } else if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
                            format!("((fn_ptr_t)(uintptr_t){trimmed})({})", args.join(", "))
                        } else {
                            format!("((fn_ptr_t)({trimmed}))({})", args.join(", "))
                        };
                        if keep_lhs && is_pointer_c_type(ret_fp_ty) && ret_fp_ty != "fn_ptr_t" {
                            format!("({ret_fp_ty})({raw_call})")
                        } else {
                            raw_call
                        }
                    } else {
                        format!("(({ret_fp_ty} (*)())({target_cast}))({})", args.join(", "))
                    }
                };
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {call_expr};{cand_comment}"),
                    _ => format!("{call_expr};{cand_comment}"),
                };
                Some((line, LineKind::Statement))
            }
            Op::Branch => {
                let target = insn.inputs.first()?.offset;
                let ident = self.call_target_name(target);
                self.record_called_extern(&ident, &self.ret_c_type);
                let line = if self.ret_c_type == "void" {
                    format!("{ident}(); return;")
                } else {
                    format!("return {ident}();")
                };
                Some((line, LineKind::Control))
            }
            Op::BranchInd => {
                let target = arg(0);
                if let Some(sym) = self.resolve_indirect_symbol(&insn.inputs[0], ssa_defs) {
                    self.record_called_extern(&sym, &self.ret_c_type);
                    let line = if self.ret_c_type == "void" {
                        format!("{sym}(); return;")
                    } else {
                        format!("return {sym}();")
                    };
                    return Some((line, LineKind::Control));
                }
                if let Some((line, kind, resolved_witness)) =
                    apple_runtime::try_render_apple_indirect_tail_call(
                        self.analysis,
                        &target,
                        self.pointer_bytes(),
                    )
                {
                    if resolved_witness {
                        self.resolved_witness_calls
                            .set(self.resolved_witness_calls.get() + 1);
                    }
                    return Some((line, kind));
                }
                if self.is_callable_fp_target(&target) {
                    let clean_target = strip_outer_parens(target.trim());
                    let line = if self.ret_c_type == "void" {
                        format!("{clean_target}(); return;")
                    } else {
                        format!("return {clean_target}();")
                    };
                    return Some((line, LineKind::Control));
                }
                let fptr = if is_narrow_int_expr_with_fields(
                    &target,
                    &self.var_c_types,
                    &self.struct_field_types,
                ) {
                    format!("(uintptr_t)({})", strip_outer_parens(target.trim()))
                } else {
                    cast_ptr_to_uintptr(&target, &self.var_c_types)
                };
                let line = if self.ret_c_type == "void" {
                    format!("((void (*)(void))({fptr}))(); return;")
                } else {
                    let rty = normalize_c_type(&self.ret_c_type);
                    format!("return (({rty} (*)(void))({fptr}))();")
                };
                Some((line, LineKind::Control))
            }
            Op::Return => {
                if insn.inputs.is_empty() {
                    let text = if self.ret_c_type != "void" {
                        match normalize_c_type(&self.ret_c_type).as_str() {
                            "float" => "return 0.0f;",
                            "double" => "return 0.0;",
                            _ => "return 0;",
                        }
                    } else if self.discarded_return {
                        "return; // integer result unused by recovered direct callers"
                    } else if insn.note.as_deref() == Some(crate::thumb_abi::CALLER_STORAGE) {
                        "return; // result written to caller storage"
                    } else {
                        "return;"
                    };
                    return Some((text.into(), LineKind::Control));
                }
                if matches!(
                    insn.note.as_deref(),
                    Some(
                        crate::thumb_abi::CORE_PAIR
                            | crate::automotive_abi::CORE_PAIR
                            | crate::native_abi::X86_PAIR_RESULT
                    )
                ) {
                    let low = arg(0);
                    let high = arg(1);
                    return Some((
                        format!("return ((uint64_t)(uint32_t)({high}) << 32) | (uint32_t)({low});"),
                        LineKind::Control,
                    ));
                }
                if let Some(note) = insn.note.as_deref()
                    && let Some(bits) = note.strip_prefix(crate::thumb_abi::FLOAT_RESULT)
                {
                    let values = if bits == ":64" {
                        (0..insn.inputs.len()).step_by(2).map(|index| {
                            let low = arg(index);
                            let high = arg(index + 1);
                            format!("bit_cast<double>(((uint64_t)(uint32_t)({high}) << 32) | (uint32_t)({low}))")
                        }).collect::<Vec<_>>()
                    } else {
                        (0..insn.inputs.len()).map(arg).collect::<Vec<_>>()
                    };
                    let text = if values.len() == 1 {
                        values[0].clone()
                    } else {
                        format!("{{{}}}", values.join(", "))
                    };
                    return Some((format!("return {text};"), LineKind::Control));
                }
                if insn.note.as_deref() == Some("wasm_returns:2")
                    && self.ret_c_type.starts_with("wasm_ret_")
                {
                    let r0 = arg(0);
                    let r1 = if insn.inputs.len() > 1 {
                        arg(1)
                    } else {
                        "0".into()
                    };
                    return Some((
                        format!(
                            "return ({}){{ {}, {} }};",
                            self.ret_c_type,
                            strip_outer_parens(&r0),
                            strip_outer_parens(&r1)
                        ),
                        LineKind::Control,
                    ));
                }
                let raw = arg(0);
                let val = strip_outer_parens(&raw);
                let ret_is_64 = matches!(
                    self.ret_c_type.as_str(),
                    "uint64_t" | "int64_t" | "uintptr_t" | "intptr_t"
                );
                let formatted =
                    if val == "0xFFFFFFFFFFFFFFFF" || (val == "0xFFFFFFFF" && !ret_is_64) {
                        "-1"
                    } else {
                        val
                    };
                let note = if self.unresolved_return {
                    " // return value unresolved"
                } else {
                    ""
                };
                let extra = if insn.note.as_deref() == Some(crate::thumb_abi::EXIT_VALUES) {
                    let values = insn
                        .inputs
                        .iter()
                        .enumerate()
                        .skip(1)
                        .map(|(index, value)| {
                            format!(
                                "{} = {}",
                                value.name.as_deref().unwrap_or("value"),
                                arg(index)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" /* VFP registers at return {values} */")
                } else {
                    String::new()
                };
                let mut coerced_ret = if self.ret_c_type != "void" {
                    coerce_for_target(formatted, &self.ret_c_type, &self.var_c_types)
                } else {
                    formatted.to_owned()
                };
                if self.ret_c_type != "void"
                    && !is_pointer_c_type(&normalize_c_type(&self.ret_c_type))
                    && coerced_ret == formatted
                    && !self.var_c_types.contains_key(formatted)
                    && formatted
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !formatted.is_empty()
                    && !formatted.starts_with(|c: char| c.is_ascii_digit())
                    && !self
                        .global_structs
                        .values()
                        .any(|(_, gn, _)| gn == formatted)
                    && self.analysis.layout.symbols.iter().any(|s| {
                        s.kind == zeus_core::arch::SymbolKind::Data
                            && identifier(&s.name) == formatted
                    })
                {
                    coerced_ret = format!("(uintptr_t){formatted}");
                }
                Some((
                    format!("return {coerced_ret};{extra}{note}"),
                    LineKind::Control,
                ))
            }
            Op::X86InvalidOpcode => Some(("__builtin_trap();".into(), LineKind::Control)),
            Op::X86Breakpoint => Some(("__debugbreak();".into(), LineKind::Control)),
            Op::X86Direction(set) => Some((
                if set {
                    "std();".into()
                } else {
                    "cld();".into()
                },
                LineKind::Statement,
            )),
            Op::X86String {
                op,
                repeat,
                elem_bytes,
            } => {
                let format_ptr_arg = |raw: &str, is_const: bool| -> String {
                    let s = strip_outer_parens(raw);
                    if s.starts_with('&')
                        || expr_c_type_with_fields(s, &self.var_c_types, &self.struct_field_types)
                            .as_deref()
                            .is_some_and(is_pointer_c_type)
                    {
                        s.to_owned()
                    } else if is_const {
                        format!("(const void *)(uintptr_t)({s})")
                    } else {
                        format!("(void *)(uintptr_t)({s})")
                    }
                };
                let parse_u64_lit = |text: &str| -> Option<u64> {
                    let t = text.trim().trim_end_matches(['u', 'U', 'l', 'L']);
                    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                        u64::from_str_radix(hex, 16).ok()
                    } else {
                        t.parse::<u64>().ok()
                    }
                };
                let format_fill_arg = |slot: usize| -> String {
                    let raw = arg(slot);
                    let s = strip_outer_parens(&raw);
                    let const_val = if insn.inputs[slot].space == Space::Constant {
                        Some(insn.inputs[slot].offset)
                    } else {
                        parse_u64_lit(s)
                    };
                    if let Some(c) = const_val {
                        if c == 0 {
                            return "0".to_owned();
                        }
                        let b = (c & 0xFF) as u8;
                        let all_same = (0..elem_bytes).all(|i| ((c >> (i * 8)) & 0xFF) as u8 == b);
                        if elem_bytes == 1 || all_same {
                            return format!("0x{b:02X}");
                        }
                        return format!("(int)({s} & 0xFF)");
                    }
                    if elem_bytes == 1 {
                        format!("(int){s}")
                    } else {
                        format!("(int)({s} & 0xFF)")
                    }
                };
                let format_count_arg = |slot: usize| -> String {
                    let raw = arg(slot);
                    let s = strip_outer_parens(&raw);
                    let const_val = if insn.inputs[slot].space == Space::Constant {
                        Some(insn.inputs[slot].offset)
                    } else {
                        parse_u64_lit(s)
                    };
                    if let Some(c) = const_val {
                        let total = c.saturating_mul(u64::from(elem_bytes));
                        if total < 16 {
                            total.to_string()
                        } else {
                            format!("0x{total:X}")
                        }
                    } else if elem_bytes == 1 {
                        s.to_owned()
                    } else if s.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                        format!("{s} * {elem_bytes}")
                    } else {
                        format!("({s}) * {elem_bytes}")
                    }
                };
                let rendered = match (op, repeat, insn.inputs.len()) {
                    (zeus_ir::X86StringOp::Stos, zeus_ir::X86Repeat::Rep, 3..) => {
                        self.record_called_extern("memset", "void *");
                        format!(
                            "memset({}, {}, {});",
                            format_ptr_arg(&arg(0), false),
                            format_fill_arg(1),
                            format_count_arg(2)
                        )
                    }
                    (zeus_ir::X86StringOp::Movs, zeus_ir::X86Repeat::Rep, 3..) => {
                        self.record_called_extern("memcpy", "void *");
                        format!(
                            "memcpy({}, {}, {});",
                            format_ptr_arg(&arg(0), false),
                            format_ptr_arg(&arg(1), true),
                            format_count_arg(2)
                        )
                    }
                    (
                        zeus_ir::X86StringOp::Cmps,
                        zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne,
                        3..,
                    ) => {
                        self.record_called_extern("memcmp", "int");
                        format!(
                            "memcmp({}, {}, {});",
                            format_ptr_arg(&arg(0), true),
                            format_ptr_arg(&arg(1), true),
                            format_count_arg(2)
                        )
                    }
                    (
                        zeus_ir::X86StringOp::Scas,
                        zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne,
                        3..,
                    ) => {
                        self.record_called_extern("memchr", "void *");
                        format!(
                            "memchr({}, {}, {});",
                            format_ptr_arg(&arg(0), true),
                            format_fill_arg(1),
                            format_count_arg(2)
                        )
                    }
                    (zeus_ir::X86StringOp::Stos, zeus_ir::X86Repeat::None, 2..) => {
                        self.record_called_extern("memset", "void *");
                        format!(
                            "memset({}, {}, {elem_bytes});",
                            format_ptr_arg(&arg(0), false),
                            format_fill_arg(1)
                        )
                    }
                    (zeus_ir::X86StringOp::Movs, zeus_ir::X86Repeat::None, 2..) => {
                        self.record_called_extern("memcpy", "void *");
                        format!(
                            "memcpy({}, {}, {elem_bytes});",
                            format_ptr_arg(&arg(0), false),
                            format_ptr_arg(&arg(1), true)
                        )
                    }
                    _ => format_x86_string(op, repeat, elem_bytes),
                };
                Some((rendered, LineKind::Statement))
            }
            Op::Unimplemented | Op::Opaque => {
                let note = insn.note.clone().unwrap_or_else(|| "op".into());
                let tag = if insn.op == Op::Opaque {
                    "opaque"
                } else {
                    "unlifted"
                };
                if insn.op == Op::Opaque
                    && let Some(dst) = out
                {
                    Some((format!("{dst} = {tag}({note:?});"), LineKind::Review))
                } else {
                    Some((format!("{tag}({note:?});"), LineKind::Review))
                }
            }
            Op::Clobber => {
                let dst = out?;
                let raw = insn.note.as_deref().unwrap_or("0");
                let value = if raw == "unknown_abi_value()" {
                    "0 /* clobbered */"
                } else {
                    raw
                };
                Some((format!("{dst} = {value};"), LineKind::Statement))
            }
            Op::CallOther => {
                let raw_name = insn
                    .note
                    .as_deref()
                    .and_then(|n| n.strip_prefix("pcodeop:"))
                    .or(insn.note.as_deref())
                    .unwrap_or("pcodeop");
                if raw_name == "wasm_unreachable" {
                    return Some((
                        "__builtin_trap(); // wasm unreachable".into(),
                        LineKind::Control,
                    ));
                }
                if raw_name == "wasm_throw" || raw_name == "wasm_throw_ref" {
                    let args: Vec<String> = (0..insn.inputs.len())
                        .map(|slot| strip_outer_parens(&arg(slot)).to_owned())
                        .collect();
                    return Some((
                        format!("__builtin_{raw_name}({});", args.join(", ")),
                        LineKind::Control,
                    ));
                }
                if raw_name == "float2float" && insn.inputs.len() == 1 {
                    let cast_ty = if insn.output.as_ref().is_some_and(|v| v.size == 4) {
                        "float"
                    } else {
                        "double"
                    };
                    let coerced = coerce_for_target(&arg(0), cast_ty, &self.var_c_types);
                    let expr = if coerced.trim_start().starts_with(&format!("({cast_ty})")) {
                        coerced
                    } else {
                        format!("({cast_ty}){}", wrap_cast_atom_ssa(&coerced))
                    };
                    let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                        v.is_ssa_trackable()
                            && v.version > 0
                            && self
                                .use_counts
                                .get(&(v.space, v.offset, v.version))
                                .copied()
                                .unwrap_or(0)
                                > 0
                    });
                    let line = match (keep_lhs, out) {
                        (true, Some(dst)) => format!("{dst} = {expr};"),
                        _ => format!("{expr};"),
                    };
                    return Some((line, LineKind::Statement));
                }
                let mapped_name_owned: String;
                let mapped_name = match raw_name {
                    "wasm_memory_copy" => "memcpy",
                    "wasm_memory_fill" => "memset",
                    "x86_inbyte" => "__inbyte",
                    "x86_inword" => "__inword",
                    "x86_indword" => "__indword",
                    "x86_outbyte" => "__outbyte",
                    "x86_outword" => "__outword",
                    "x86_outdword" => "__outdword",
                    "x86_rdtsc" | "x86_rdtscp" => "__rdtsc",
                    "xtensa_rsr" => "__xtensa_rsr",
                    "xtensa_wsr" => "__xtensa_wsr",
                    "xtensa_xsr" => "__xtensa_xsr",
                    "xtensa_rur" => "__xtensa_rur",
                    "xtensa_wur" => "__xtensa_wur",
                    "xtensa_rsil" => "__xtensa_rsil",
                    "xtensa_waiti" => "__xtensa_waiti",
                    "xtensa_break" => "__xtensa_break",
                    "xtensa_syscall" => "__xtensa_syscall",
                    "xtensa_rfi" => "__xtensa_rfi",
                    "xtensa_rotw" => "__xtensa_rotw",
                    "xtensa_nsau" => "__xtensa_nsau",
                    "xtensa_clamps" => "__xtensa_clamps",
                    "xtensa_s32c1i" => "__xtensa_s32c1i",
                    "xtensa_ill" => "__builtin_trap",
                    "bswap32" => "__builtin_bswap32",
                    "arm_rev16" | "bswap16" => "__builtin_bswap16",
                    "bswap64" => "__builtin_bswap64",
                    "arm_rev" | "bswap" => match insn
                        .output
                        .as_ref()
                        .or(insn.inputs.first())
                        .map_or(4, |v| v.size)
                    {
                        2 => "__builtin_bswap16",
                        8 => "__builtin_bswap64",
                        _ => "__builtin_bswap32",
                    },
                    other
                        if other.starts_with("wasm_v128_")
                            || other.starts_with("wasm_i8x16_")
                            || other.starts_with("wasm_i16x8_")
                            || other.starts_with("wasm_i32x4_")
                            || other.starts_with("wasm_i64x2_")
                            || other.starts_with("wasm_f32x4_")
                            || other.starts_with("wasm_f64x2_")
                            || other == "wasm_mem_load"
                            || other == "wasm_mem_store" =>
                    {
                        mapped_name_owned = other.strip_prefix("wasm_").unwrap_or(other).to_owned();
                        mapped_name_owned.as_str()
                    }
                    other => other,
                };
                let wasm_fp_input_ty = if (mapped_name.starts_with("wasm_f32_")
                    && mapped_name != "wasm_f32_demote_f64")
                    || mapped_name == "wasm_f64_promote_f32"
                    || mapped_name == "float_to_bits"
                    || mapped_name.contains("_trunc_sat_f32_")
                {
                    Some("float")
                } else if (mapped_name.starts_with("wasm_f64_")
                    && mapped_name != "wasm_f64_promote_f32")
                    || mapped_name == "wasm_f32_demote_f64"
                    || mapped_name == "double_to_bits"
                    || mapped_name.contains("_trunc_sat_f64_")
                {
                    Some("double")
                } else {
                    None
                };
                let syscall_sig = linux_syscall_signature(mapped_name);
                let args: Vec<String> = (0..insn.inputs.len())
                    .map(|slot| {
                        let a = strip_outer_parens(&arg(slot)).to_owned();
                        if let Some((_, param_tys)) = syscall_sig
                            && let Some(&pty) = param_tys.get(slot)
                        {
                            let expr_ty = expr_c_type_with_fields(
                                &a,
                                &self.var_c_types,
                                &self.struct_field_types,
                            );
                            let is_ptr = a.starts_with('&')
                                || expr_ty.as_deref().is_some_and(is_pointer_c_type);
                            if pty.ends_with('*') {
                                if a == "0" {
                                    "NULL".to_owned()
                                } else if is_ptr {
                                    if matches!(pty, "void *" | "const void *")
                                        || expr_ty.as_deref() == Some(pty)
                                    {
                                        a
                                    } else {
                                        format!("({pty})({a})")
                                    }
                                } else {
                                    format!("({pty})(uintptr_t)({a})")
                                }
                            } else if is_ptr {
                                format!("({pty})(uintptr_t)({a})")
                            } else {
                                a
                            }
                        } else if mapped_name.starts_with("__builtin_bswap") {
                            cast_ptr_to_uintptr(&a, &self.var_c_types)
                        } else if mapped_name == "memset" && slot == 0 {
                            if expr_c_type_with_fields(
                                &a,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                            .as_deref()
                            .is_some_and(is_pointer_c_type)
                            {
                                a
                            } else {
                                format!("(void *)(uintptr_t)({a})")
                            }
                        } else if matches!(mapped_name, "memcpy" | "memmove")
                            && (slot == 0 || slot == 1)
                        {
                            if expr_c_type_with_fields(
                                &a,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                            .as_deref()
                            .is_some_and(is_pointer_c_type)
                            {
                                a
                            } else if slot == 0 {
                                format!("(void *)(uintptr_t)({a})")
                            } else {
                                format!("(const void *)(uintptr_t)({a})")
                            }
                        } else if let Some(fp_ty) = wasm_fp_input_ty {
                            coerce_fp_bits_if_needed(
                                &a,
                                fp_ty,
                                &self.var_c_types,
                                &self.struct_field_types,
                            )
                        } else {
                            a
                        }
                    })
                    .collect();
                if syscall_sig.is_some() {
                    self.record_called_extern(mapped_name, "int64_t");
                } else if let Some(ret_ty) = match mapped_name {
                    "abs" => Some("int"),
                    "labs" => Some("long"),
                    "llabs" => Some("long long"),
                    _ => None,
                } {
                    self.record_called_extern(mapped_name, ret_ty);
                }
                let call_expr = format!("{}({})", identifier(mapped_name), args.join(", "));
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                let line = match (keep_lhs, out) {
                    (true, Some(dst)) => format!("{dst} = {call_expr};"),
                    _ => format!("{call_expr};"),
                };
                Some((line, LineKind::Statement))
            }
            Op::Atomic(aop) => {
                use zeus_ir::AtomicOp;
                if aop == AtomicOp::Fence {
                    return Some((
                        "__atomic_thread_fence(__ATOMIC_SEQ_CST);".to_owned(),
                        LineKind::Statement,
                    ));
                }
                let ptr_raw = arg(0);
                let ptr = strip_outer_parens(&ptr_raw);
                let bytes = match aop {
                    AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => {
                        insn.output.as_ref().map_or(8, |d| d.size)
                    }
                    _ => insn
                        .inputs
                        .get(1)
                        .map(|v| v.size)
                        .or_else(|| insn.output.as_ref().map(|d| d.size))
                        .unwrap_or(8),
                };
                let bits = match bytes {
                    1 => 8,
                    2 => 16,
                    4 => 32,
                    _ => 64,
                };
                let ty = match aop {
                    AtomicOp::FetchMin | AtomicOp::FetchMax => format!("int{bits}_t"),
                    _ => format!("uint{bits}_t"),
                };
                let keep_lhs = insn.output.as_ref().is_some_and(|v| {
                    v.is_ssa_trackable()
                        && v.version > 0
                        && self
                            .use_counts
                            .get(&(v.space, v.offset, v.version))
                            .copied()
                            .unwrap_or(0)
                            > 0
                });
                let lhs_assign = |expr: String| -> String {
                    match (keep_lhs, &out) {
                        (true, Some(dst)) => format!("{dst} = {expr};"),
                        _ => format!("{expr};"),
                    }
                };
                match aop {
                    AtomicOp::Fence => unreachable!(),
                    AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => Some((
                        lhs_assign(format!(
                            "__atomic_load_n((volatile {ty} *)({ptr}), __ATOMIC_ACQUIRE)"
                        )),
                        LineKind::Statement,
                    )),
                    AtomicOp::StoreRelease => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        Some((
                            format!(
                                "__atomic_store_n((volatile {ty} *)({ptr}), ({ty})({val}), __ATOMIC_RELEASE);"
                            ),
                            LineKind::Statement,
                        ))
                    }
                    AtomicOp::StoreExclusive => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        let st = format!(
                            "__atomic_store_n((volatile {ty} *)({ptr}), ({ty})({val}), __ATOMIC_RELEASE);"
                        );
                        let line = match (keep_lhs, &out) {
                            (true, Some(dst)) => format!("{st} {dst} = 0;"),
                            _ => st,
                        };
                        Some((line, LineKind::Statement))
                    }
                    AtomicOp::Exchange => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        Some((
                            lhs_assign(format!(
                                "__atomic_exchange_n((volatile {ty} *)({ptr}), ({ty})({val}), __ATOMIC_ACQ_REL)"
                            )),
                            LineKind::Statement,
                        ))
                    }
                    AtomicOp::FetchAdd => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        if matches!(
                            self.zir.architecture,
                            zeus_core::arch::Architecture::X86
                                | zeus_core::arch::Architecture::X86_64
                        ) && matches!(bits, 32 | 64)
                        {
                            let signed_ty = format!("int{bits}_t");
                            self.record_called_extern("_InterlockedExchangeAdd", &signed_ty);
                            Some((
                                lhs_assign(format!(
                                    "_InterlockedExchangeAdd((volatile {signed_ty} *)({ptr}), ({signed_ty})({val}))"
                                )),
                                LineKind::Statement,
                            ))
                        } else {
                            Some((
                                lhs_assign(format!(
                                    "__atomic_fetch_add((volatile {ty} *)({ptr}), ({ty})({val}), __ATOMIC_ACQ_REL)"
                                )),
                                LineKind::Statement,
                            ))
                        }
                    }
                    AtomicOp::FetchSub
                    | AtomicOp::FetchAnd
                    | AtomicOp::FetchOr
                    | AtomicOp::FetchXor => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        let op_name = match aop {
                            AtomicOp::FetchSub => "sub",
                            AtomicOp::FetchAnd => "and",
                            AtomicOp::FetchOr => "or",
                            AtomicOp::FetchXor => "xor",
                            _ => unreachable!(),
                        };
                        Some((
                            lhs_assign(format!(
                                "__atomic_fetch_{op_name}((volatile {ty} *)({ptr}), ({ty})({val}), __ATOMIC_ACQ_REL)"
                            )),
                            LineKind::Statement,
                        ))
                    }
                    AtomicOp::FetchMin
                    | AtomicOp::FetchMax
                    | AtomicOp::FetchUMin
                    | AtomicOp::FetchUMax => {
                        let val_raw = arg(1);
                        let val = strip_outer_parens(&val_raw);
                        let cmp = if matches!(aop, AtomicOp::FetchMin | AtomicOp::FetchUMin) {
                            "<"
                        } else {
                            ">"
                        };
                        let write_back = match (keep_lhs, &out) {
                            (true, Some(dst)) => format!("{dst} = _old;"),
                            _ => String::new(),
                        };
                        Some((
                            format!(
                                "{{ {ty} _old = __atomic_load_n((volatile {ty} *)({ptr}), __ATOMIC_RELAXED); {ty} _rhs = ({ty})({val}); __atomic_store_n((volatile {ty} *)({ptr}), (_old {cmp} _rhs) ? _old : _rhs, __ATOMIC_RELEASE); {write_back} }}"
                            ),
                            LineKind::Statement,
                        ))
                    }
                    AtomicOp::CompareExchange => {
                        let exp_raw = arg(1);
                        let exp = strip_outer_parens(&exp_raw);
                        let des_raw = arg(2);
                        let des = strip_outer_parens(&des_raw);
                        let write_back = match (keep_lhs, &out) {
                            (true, Some(dst)) => format!("{dst} = _exp;"),
                            _ => String::new(),
                        };
                        Some((
                            format!(
                                "{{ {ty} _exp = ({ty})({exp}); __atomic_compare_exchange_n((volatile {ty} *)({ptr}), &_exp, ({ty})({des}), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); {write_back} }}"
                            ),
                            LineKind::Statement,
                        ))
                    }
                }
            }
            Op::CBranch | Op::Nop => None,
        }
    }

    pub(super) fn fmt_var(&self, var: &VarNode) -> String {
        self.fmt_var_ctx(var, true)
    }

    pub(super) fn allow_global_for_operand(&self, insn: &ZirInsn, slot: usize) -> bool {
        if !is_address_context(insn.op, slot) {
            return false;
        }
        if insn.op == Op::Add && slot == 1 && insn.inputs.len() >= 2 {
            let base = &insn.inputs[0];
            let off = &insn.inputs[1];
            if off.space == Space::Constant && off.offset < 0x10000 && base.space != Space::Constant
            {
                if base.space == Space::Stack
                    || matches!(
                        self.inferred_types.for_value(base),
                        TypeFact::Concrete(TypeKind::Pointer(_))
                    )
                {
                    return false;
                }
                if base.is_ssa_trackable() || base.space == Space::Register {
                    let bname = self.fmt_var(base);
                    if self
                        .var_c_types
                        .get(&bname)
                        .is_some_and(|t| is_pointer_c_type(t))
                        || self.struct_fields.contains_key(&bname)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub(super) fn fmt_var_ctx(&self, var: &VarNode, allow_global: bool) -> String {
        if var.space == Space::Stack {
            let sname = self.resolve_stack_name(stack_node_name(var));
            if self.stack_buffer_names.contains(&sname) {
                return sname;
            }
            return format!("&{sname}");
        }
        if var.space == Space::Constant {
            let ptr_bytes = (self.analysis.layout.bits / 8).max(4) as u16;
            if allow_global && var.size >= ptr_bytes {
                if let Some((base, gname, off)) = self.resolve_global_at(var.offset) {
                    let is_struct_or_typed = self.global_structs.contains_key(&base)
                        || self.type_library.data_object_types.contains_key(&base);
                    let res = if is_struct_or_typed {
                        if off == 0 {
                            format!("&{gname}")
                        } else {
                            format!("((uintptr_t)&{gname} + 0x{off:X})")
                        }
                    } else if off == 0 {
                        gname
                    } else {
                        format!("({gname} + 0x{off:X})")
                    };
                    return res;
                }
                if var.offset >= 0x1000 || self.is_mapped_low_data_addr(var.offset) {
                    if let Some((gname, gbytes)) = self.uefi_ctx.known_guid_at(var.offset) {
                        self.used_uefi.borrow_mut().record_guid(
                            var.offset,
                            gname.to_owned(),
                            gbytes,
                            true,
                        );
                        return format!("&{gname}");
                    }
                    if let Some((text, is_wide)) =
                        self.analysis.string_or_rodata_with_encoding_at(var.offset)
                    {
                        return if is_wide {
                            crate::hir::printer::format_c_wide_string_literal(&text)
                        } else {
                            format_c_string_literal(&text)
                        };
                    }
                }
                if var.offset >= 0x1000 {
                    if let Some(sym) = self.analysis.display_name(var.offset) {
                        let ident = identifier(sym);
                        if self
                            .analysis
                            .layout
                            .section(var.offset)
                            .is_some_and(|s| s.executable)
                        {
                            self.record_called_extern(&ident, "uintptr_t");
                        }
                        return format!("&{ident}");
                    }
                    if let Some(func) = self
                        .analysis
                        .function(var.offset)
                        .filter(|f| f.start == var.offset)
                    {
                        let ident = identifier(&func.name);
                        self.record_called_extern(&ident, "uintptr_t");
                        return format!("&{ident}");
                    }
                }
            }
            return format!("{var}");
        }
        if var.is_ssa_trackable() && var.version > 0 {
            let key = (var.space, var.offset, var.version);
            if let Some((_, sname)) = self.stack_addrs.get(&key) {
                let resolved = self.resolve_stack_name(sname.clone());
                if self.stack_buffer_names.contains(&resolved) {
                    return resolved;
                }
                return format!("&{resolved}");
            }
            if let Some(clean) = self.ssa_names.get(&key) {
                return clean.clone();
            }
        }
        if var.space == Space::Register
            && var.version == 0
            && let Some(name) = &var.name
            && let Some(param) = self.param_map.get(name)
        {
            return param.clone();
        }
        if self.zir.architecture == zeus_core::arch::Architecture::Arm64
            && var.space == Space::Register
            && let Some(index) = var.name.as_deref().and_then(|name| name.strip_prefix('v'))
            && index.parse::<u8>().is_ok_and(|index| index <= 31)
        {
            let prefix = match var.size {
                1 => 'b',
                2 => 'h',
                4 => 's',
                8 => 'd',
                _ => 'q',
            };
            return if var.version == 0 {
                format!("{prefix}{index}")
            } else {
                format!("{prefix}{index}_{}", var.version)
            };
        }
        if var.space == Space::Register
            && let Some(name) = var.name.as_deref()
            && let Some(stripped) = name.strip_prefix('$')
        {
            return if var.version == 0 {
                stripped.to_owned()
            } else {
                format!("{stripped}_{}", var.version)
            };
        }
        format!("{var}")
    }
}

pub(super) fn is_cold_trap_stub(analysis: &Analysis, target: u64) -> bool {
    if !analysis
        .layout
        .section(target)
        .is_some_and(|s| s.executable)
    {
        return false;
    }
    let bytes = analysis.bytes_at(target, 24);
    if bytes.is_empty() {
        return false;
    }
    let arch = analysis.layout.architecture_at(target);
    let Ok(mut decoder) = zeus_arch::Decoder::for_layout(&analysis.layout, arch) else {
        return false;
    };
    let mut off = 0usize;
    let mut va = target;
    for _ in 0..3 {
        let Some(slice) = bytes.get(off..) else {
            return false;
        };
        if slice.is_empty() {
            return false;
        }
        let Some(insn) = decoder.decode_one(slice, va) else {
            return false;
        };
        if matches!(insn.mnemonic.as_str(), "ud2" | "int3" | "hlt" | "brk") {
            return true;
        }
        if insn.flow != zeus_arch::Flow::Linear || insn.size == 0 {
            return false;
        }
        off += usize::from(insn.size);
        va = va.saturating_add(u64::from(insn.size));
    }
    false
}
