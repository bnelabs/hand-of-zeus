use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn emit_region(
        &mut self,
        start: usize,
        stop_at: Option<usize>,
        guard_dom: Option<usize>,
        indent: usize,
    ) {
        let mut current = Some(start);
        while let Some(bid) = current {
            if Some(bid) == stop_at {
                break;
            }
            if bid != start && self.loop_header_stack.contains(&bid) {
                self.push_edge_jump(bid, indent);
                break;
            }
            if bid != start && self.current_loop_exit() == Some(bid) {
                self.push_edge_jump(bid, indent);
                break;
            }
            if bid != start
                && let Some(body) = self.current_loop_body()
                && !body.contains(&bid)
            {
                self.push_edge_jump(bid, indent);
                break;
            }
            if let Some(g) = guard_dom
                && bid != start
                && !self.dom.dominates(g, bid)
            {
                self.push_edge_jump(bid, indent);
                break;
            }
            if self.emitted.contains(&bid) {
                if bid != start {
                    self.push_edge_jump(bid, indent);
                }
                break;
            }
            if bid != start
                && !self.loops.contains_key(&bid)
                && self.zir.blocks[bid].predecessors.len() >= 2
            {
                let bid_pos = self.rpo_pos.get(bid).copied().unwrap_or(usize::MAX);
                let has_unemitted_forward_pred =
                    self.zir.blocks[bid].predecessors.iter().any(|&p| {
                        p != bid
                            && !self.is_effectively_emitted(p)
                            && self.current_loop_body().is_none_or(|b| b.contains(&p))
                            && self.rpo_pos.get(p).copied().unwrap_or(usize::MAX) < bid_pos
                    });
                if has_unemitted_forward_pred {
                    self.push_edge_jump(bid, indent);
                    break;
                }
            }
            current = self.emit_structured_block(bid, stop_at, indent);
        }
    }

    pub(super) fn emit_structured_block(
        &mut self,
        bid: usize,
        stop_at: Option<usize>,
        indent: usize,
    ) -> Option<usize> {
        // Multi-block natural loops (both header-tested and bottom/mid-tested loops)
        if let Some(lp) = self.loops.get(&bid).cloned()
            && !self.emitted.contains(&bid)
            && !self.loop_header_stack.contains(&lp.header)
        {
            self.loop_header_stack.push(lp.header);
            if let Some(exit) = lp.exit
                && self.zir.blocks[bid].successors.len() == 2
                && self.zir.blocks[bid].successors.contains(&exit)
                && self.zir.blocks[bid]
                    .insns
                    .last()
                    .is_some_and(|insn| insn.op == Op::CBranch)
            {
                self.emitted.insert(bid);
                self.push_block_label(bid);
                let fallthrough = self.zir.blocks[bid].successors[0];
                let taken = self.zir.blocks[bid].successors[1];
                let negate = taken == exit;
                let inside = if negate { fallthrough } else { taken };
                let header_addr = self.zir.blocks[bid].start_address;
                let branch_address = self.zir.blocks[bid]
                    .insns
                    .last()
                    .map_or(header_addr, |insn| insn.address);
                let cond = self.extract_branch_condition(bid, negate);

                if inside == bid
                    || (self.zir.blocks[inside].successors == [bid]
                        && self.zir.blocks[inside].predecessors == [bid]
                        && self.zir.blocks[inside].insns.iter().all(|insn| {
                            match (insn.op, insn.inputs.as_slice(), insn.output.as_ref()) {
                                (Op::Nop | Op::Branch, _, _) => true,
                                (Op::Copy, [source], Some(destination)) => {
                                    source.size == destination.size
                                        && self.fmt_var(source) == self.fmt_var(destination)
                                }
                                _ => false,
                            }
                        }))
                {
                    self.emitted.insert(inside);
                    self.record_elided_block_addrs(inside);
                    self.open(header_addr, indent, Region::DoWhile);
                    self.emit_body(bid, indent + 1, true);
                    self.emit(branch_address, indent, EventKind::Close(Some(cond)));
                    self.loop_header_stack.pop();
                    return Some(exit);
                }

                let header_start = self.events.len();
                self.emit_body(bid, indent, true);
                if self.events.len() == header_start {
                    self.open(header_addr, indent, Region::While { test: cond });
                } else {
                    let header = self.events.split_off(header_start);
                    let test = Predicate {
                        expression: self.expression(
                            header_addr,
                            TypeFact::Concrete(TypeKind::Bool),
                            ExpressionKind::Constant { value: 1 },
                        ),
                        comparison: None,
                        tree: None,
                    };
                    self.open(header_addr, indent, Region::While { test });
                    self.events.extend(header.into_iter().map(|mut event| {
                        event.indent += 1;
                        event
                    }));
                    let exit_test =
                        invert_predicate(&mut self.expressions.borrow_mut(), branch_address, cond);
                    self.statement(
                        branch_address,
                        indent + 1,
                        StatementKind::ConditionalJump {
                            test: exit_test,
                            jump: Jump::Break,
                        },
                    );
                }
                self.loop_exit_stack.push(Some(exit));
                self.loop_body_stack.push(lp.body.clone());
                if inside != bid {
                    self.emit_region(inside, Some(bid), Some(bid), indent + 1);
                }
                let rem: Vec<usize> = self
                    .rpo_order
                    .iter()
                    .copied()
                    .filter(|&u| lp.body.contains(&u) && !self.emitted.contains(&u))
                    .collect();
                for u in rem {
                    if !self.emitted.contains(&u) {
                        self.emit_region(u, Some(bid), Some(bid), indent + 1);
                    }
                }
                self.loop_body_stack.pop();
                self.loop_exit_stack.pop();
                self.close(header_addr, indent);
                self.loop_header_stack.pop();
                return Some(exit);
            }

            // General natural loop whose exit (if any) is in a latch/body block rather than header.
            let header_addr = self.zir.blocks[bid].start_address;
            self.push_block_label(bid);
            let test = Predicate {
                expression: self.expression(
                    header_addr,
                    TypeFact::Concrete(TypeKind::Bool),
                    ExpressionKind::Constant { value: 1 },
                ),
                comparison: None,
                tree: None,
            };
            self.open(header_addr, indent, Region::While { test });
            self.loop_exit_stack.push(lp.exit);
            self.loop_body_stack.push(lp.body.clone());
            self.emit_region(bid, None, Some(bid), indent + 1);
            let rem: Vec<usize> = self
                .rpo_order
                .iter()
                .copied()
                .filter(|&u| lp.body.contains(&u) && !self.emitted.contains(&u))
                .collect();
            for u in rem {
                if !self.emitted.contains(&u) {
                    self.emit_region(u, Some(bid), Some(bid), indent + 1);
                }
            }
            self.loop_body_stack.pop();
            self.loop_exit_stack.pop();
            self.close(header_addr, indent);
            self.loop_header_stack.pop();
            return lp.exit;
        }

        if !self.emitted.insert(bid) {
            return None;
        }
        if !self.loop_header_stack.contains(&bid) {
            self.push_block_label(bid);
        }
        let block = &self.zir.blocks[bid];
        if let Some((address, edge)) = self.protected_block(bid)
            && let [normal, handler_blocks @ ..] = block.successors.as_slice()
        {
            let scope = &self.catch_scopes[edge.scope];
            if matches!(
                scope.handlers[0].mechanism,
                ExceptionMechanism::WindowsExcept { .. }
            ) && self.loop_header_stack.is_empty()
                && handler_blocks
                    .iter()
                    .copied()
                    .eq(edge.transfer..edge.transfer + scope.handlers.len())
                && let Some(paths) = if scope.handlers.len() == 1 {
                    self.windows_catch_paths(bid, *normal, edge, stop_at)
                } else {
                    self.nested_windows_catch_paths(bid, *normal, handler_blocks, stop_at)
                }
                && let Some(regions) = scope
                    .handlers
                    .iter()
                    .map(|site| exceptions::regions(site, scope.span.end))
                    .collect::<Option<Vec<_>>>()
            {
                let first = self.events.len();
                self.emit_body(bid, indent, false);
                if let Some(start) = self.events[first..].iter().position(|event| {
                    event.address == address
                        && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction }) if
                            matches!(instruction.op, Op::Call|Op::CallInd))
                }) {
                    let at = first + start;
                    let start = at - self.events[first..at].iter().rev().take_while(|event| {
                        scope.span.contains(&event.address)
                            && matches!(event.kind, EventKind::Statement(StatementKind::Instruction { .. }))
                    }).count();
                    let mut protected = self.events.split_off(start);
                    for event in &mut protected {
                        event.indent += regions.len();
                    }
                    let count = regions.len();
                    for (depth, (try_region, _)) in regions.iter().rev().enumerate() {
                        self.open(scope.span.start, indent + depth, try_region.clone());
                    }
                    self.events.extend(protected);
                    let mut from = 0;
                    for (index, (handler, ((_, catch_region), site))) in paths.handlers.into_iter()
                        .zip(regions.into_iter().zip(&scope.handlers)).enumerate()
                    {
                        let level = indent + count - index - 1;
                        for &block in &paths.normal[from..handler.normal_through] {
                            self.emitted.insert(block);
                            self.emit_body(block, level + 1, true);
                        }
                        from = handler.normal_through;
                        self.close(scope.span.end, level);
                        self.open(site.landing_pad, level, catch_region);
                        for block in handler.blocks {
                            self.emitted.insert(block);
                            self.emit_body(block, level + 1, true);
                        }
                        self.close(site.landing_pad, level);
                    }
                    self.inlined_exception_scopes.insert(edge.scope);
                    return paths.continuation;
                }
                return Some(*normal);
            }
            self.emit_body(bid, indent, false);
            return Some(*normal);
        }

        // Case 1: Self-loop or single copy-edge back-loop (`do { ... } while (cond);`)
        if block.successors.len() == 2
            && block
                .insns
                .last()
                .is_some_and(|insn| insn.op == Op::CBranch)
        {
            if block.successors.contains(&bid) {
                let exit = block.successors.iter().copied().find(|&s| s != bid);
                let cond = self.extract_branch_condition(bid, false);
                self.open(block.start_address, indent, Region::DoWhile);
                self.loop_exit_stack.push(exit);
                self.emit_body(bid, indent + 1, true);
                self.loop_exit_stack.pop();
                let end_addr = block
                    .insns
                    .last()
                    .map_or(block.start_address, |i| i.address);
                self.emit(end_addr, indent, EventKind::Close(Some(cond)));
                return exit;
            }
            if let Some(back) = block.successors.iter().copied().find(|&s| {
                s >= self.native_block_count
                    && !self.emitted.contains(&s)
                    && self.zir.blocks[s].successors == [bid]
                    && self.zir.blocks[s].predecessors == [bid]
                    && self.zir.blocks[s]
                        .insns
                        .iter()
                        .all(|i| matches!(i.op, Op::Copy | Op::Branch | Op::Nop))
            }) {
                let exit = block.successors.iter().copied().find(|&s| s != back);
                let cond = self.extract_branch_condition(bid, block.successors[1] != back);
                let cond_text = render_predicate(&self.expressions.borrow(), &cond);
                let safe_phi = self.zir.blocks[back].insns.iter().all(|i| {
                    i.op != Op::Copy
                        || i.output.as_ref().is_none_or(|out| {
                            let name = self.fmt_var(out);
                            i.inputs
                                .first()
                                .is_some_and(|src| self.fmt_var(src) == name)
                                || !line_uses_ident(&cond_text, &name)
                        })
                });
                if safe_phi {
                    self.open(block.start_address, indent, Region::DoWhile);
                    self.loop_exit_stack.push(exit);
                    self.emit_body(bid, indent + 1, true);
                    self.emitted.insert(back);
                    self.emit_body(back, indent + 1, true);
                    self.loop_exit_stack.pop();
                    let end_addr = block
                        .insns
                        .last()
                        .map_or(block.start_address, |i| i.address);
                    self.emit(end_addr, indent, EventKind::Close(Some(cond)));
                    return exit;
                }
            }
        }

        if let Some(branch_ind) = block.insns.last().filter(|i| i.op == Op::BranchInd) {
            let Some(table) = self.switches.get(&branch_ind.address) else {
                self.emit_body(bid, indent, false);
                return None;
            };
            let (folded_inputs, _) = self.prepare_block_folding(bid);
            let branch_idx = block.insns.len() - 1;
            let selector = if let Some(folded) = folded_inputs.get(&(branch_idx, 0)) {
                folded.expression
            } else {
                branch_ind.inputs.first().map_or_else(
                    || {
                        self.expression(
                            branch_ind.address,
                            TypeFact::Unknown,
                            ExpressionKind::Unknown,
                        )
                    },
                    |var| self.operand_expression(branch_ind.address, var),
                )
            };
            let succs = &block.successors;
            let merge = self
                .find_multi_merge(bid, succs, stop_at)
                .or_else(|| {
                    table
                        .has_default
                        .then(|| self.find_linear_switch_exit(bid, succs, stop_at))
                        .flatten()
                })
                .or_else(|| {
                    stop_at.filter(|&s| {
                        succs
                            .iter()
                            .any(|&a| self.reachable_within(a, stop_at).contains(&s))
                    })
                });
            let mut arms = Vec::new();
            for &succ in succs {
                // Phi elimination may place incoming copies on an artificial edge block.
                let native_case = if succ >= self.native_block_count {
                    self.zir.blocks[succ].successors[0]
                } else {
                    succ
                };
                let case_addr = self.zir.blocks[native_case].start_address;
                let is_default = table.has_default && case_addr == table.bounds.out_of_range_target;
                let values = table.targets.get(&case_addr).map_or(&[][..], Vec::as_slice);
                if is_default || !values.is_empty() {
                    arms.push((succ, case_addr, values, is_default));
                }
            }
            arms.sort_by_key(|(_, _, values, is_default)| (*is_default, values.first().copied()));
            self.emit_body(bid, indent, true);
            self.open(
                branch_ind.address,
                indent,
                Region::Switch {
                    selector,
                    bounds: table.bounds.clone(),
                },
            );
            let outer_switch = self.switch_loop_depth.replace(self.loop_exit_stack.len());
            for (succ, case_addr, values, is_default) in arms {
                self.open(
                    case_addr,
                    indent + 1,
                    Region::Case {
                        values: values.to_vec(),
                        target: case_addr,
                        is_default,
                    },
                );
                let arm_start = self.events.len();
                if Some(succ) == merge {
                    // The break emitted below transfers control to the common successor.
                } else if self.loop_header_stack.contains(&succ)
                    || self.current_loop_exit() == Some(succ)
                {
                    self.push_edge_jump(succ, indent + 2);
                } else if self.emitted.contains(&succ) || !self.dom.dominates(bid, succ) {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump {
                            jump: Jump::Block(succ),
                        },
                    );
                } else {
                    self.emit_region(succ, merge, Some(succ), indent + 2);
                }
                let ends_with_jump = self.events.len() > arm_start
                    && self.events.last().is_some_and(Event::terminates);
                if !ends_with_jump {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump { jump: Jump::Break },
                    );
                }
                self.close(case_addr, indent + 1);
            }
            self.switch_loop_depth = outer_switch;
            self.close(branch_ind.address, indent);
            return merge;
        }

        if let Some(dtree) = self.decision_switches.get(&bid) {
            for &ib in &dtree.interior_blocks {
                self.record_consumed_block_addrs(ib);
            }
            self.emitted.extend(dtree.interior_blocks.iter().copied());
            let selector = self.operand_expression(block.start_address, &dtree.selector);
            let mut targets: Vec<usize> = dtree.cases.keys().copied().collect();
            if let Some(def) = dtree.default {
                targets.push(def);
            }
            let merge = self
                .find_multi_merge(bid, &targets, stop_at)
                .or_else(|| self.find_linear_switch_exit(bid, &targets, stop_at))
                .or_else(|| {
                    stop_at.filter(|&s| {
                        targets
                            .iter()
                            .any(|&a| self.reachable_within(a, stop_at).contains(&s))
                    })
                });

            let mut arms: Vec<(usize, u64, &[i64], bool)> = dtree
                .cases
                .iter()
                .map(|(&succ, vals)| {
                    (
                        succ,
                        self.zir.blocks[succ].start_address,
                        vals.as_slice(),
                        false,
                    )
                })
                .collect();
            if let Some(def) = dtree.default {
                arms.push((def, self.zir.blocks[def].start_address, &[], true));
            }
            arms.sort_by_key(|(_, _, vals, is_def)| (*is_def, vals.first().copied()));

            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            self.emit_body(bid, indent, true);
            self.open(
                term_addr,
                indent,
                Region::Switch {
                    selector,
                    bounds: dtree.bounds.clone(),
                },
            );
            let outer_switch = self.switch_loop_depth.replace(self.loop_exit_stack.len());
            for (succ, case_addr, values, is_default) in arms {
                self.open(
                    case_addr,
                    indent + 1,
                    Region::Case {
                        values: values.to_vec(),
                        target: case_addr,
                        is_default,
                    },
                );
                let arm_start = self.events.len();
                if Some(succ) == merge {
                    // Break transfers control to common merge point.
                } else if self.loop_header_stack.contains(&succ)
                    || self.current_loop_exit() == Some(succ)
                {
                    self.push_edge_jump(succ, indent + 2);
                } else if self.emitted.contains(&succ) || !self.dom.dominates(bid, succ) {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump {
                            jump: Jump::Block(succ),
                        },
                    );
                } else {
                    self.emit_region(succ, merge, Some(succ), indent + 2);
                }
                let ends_with_jump = self.events.len() > arm_start
                    && self.events.last().is_some_and(Event::terminates);
                if !ends_with_jump {
                    self.statement(
                        case_addr,
                        indent + 2,
                        StatementKind::Jump { jump: Jump::Break },
                    );
                }
                self.close(case_addr, indent + 1);
            }
            self.switch_loop_depth = outer_switch;
            self.close(term_addr, indent);
            return merge;
        }

        // Case 3: Two-way conditional branch (`if` / `if-else` / early-exit guard)
        if block.successors.len() == 2 {
            let guard = self.guard_chain(bid, stop_at);
            let (fallthrough, taken) = if let Some(chain) = &guard {
                for &cid in &chain.consumed {
                    self.record_consumed_block_addrs(cid);
                }
                self.emitted.extend(&chain.consumed);
                (chain.early, chain.continued)
            } else {
                (block.successors[0], block.successors[1])
            };
            let condition = |emitter: &Self, negate| match &guard {
                Some(chain) if negate => chain.inverse.clone(),
                Some(chain) => chain.test.clone(),
                None => emitter.extract_branch_condition(bid, negate),
            };
            let term_addr = block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address);
            let merge = self.find_merge(bid, fallthrough, taken, stop_at);

            self.emit_body(bid, indent, true);

            if (Some(taken) == merge || Some(taken) == stop_at)
                && fallthrough != taken
                && !self.emitted.contains(&fallthrough)
            {
                let cond = condition(self, true);
                let out = Some(taken);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(fallthrough, out, Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return out;
            }

            if (Some(fallthrough) == merge || Some(fallthrough) == stop_at)
                && taken != fallthrough
                && !self.emitted.contains(&taken)
            {
                let cond = condition(self, false);
                let out = Some(fallthrough);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, out, Some(taken), indent + 1);
                self.close(term_addr, indent);
                return out;
            }

            if let Some(m) = merge
                && m != taken
                && m != fallthrough
                && !self.emitted.contains(&taken)
                && !self.emitted.contains(&fallthrough)
            {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, Some(m), Some(taken), indent + 1);
                self.emit(term_addr, indent, EventKind::Else);
                self.emit_region(fallthrough, Some(m), Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return Some(m);
            }

            // Loop break/continue guards (`if (cond) { break; }` / `continue;`)
            // When one arm continues the loop and the other exits it, prefer `if (!cond) { break; }`
            // so bottom-tested normalization can turn `while (1)` directly into `do { ... } while (cond);`.
            if taken != fallthrough
                && !self.switch_inside_current_loop()
                && self.is_active_loop_target(taken)
                && self.is_loop_exit_target(fallthrough)
            {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.statement(
                    term_addr,
                    indent + 1,
                    StatementKind::Jump { jump: Jump::Break },
                );
                self.close(term_addr, indent);
                return None;
            }
            if taken != fallthrough
                && !self.emitted.contains(&fallthrough)
                && (self.is_loop_exit_target(taken) || self.is_active_loop_target(taken))
            {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.push_edge_jump(taken, indent + 1);
                self.close(term_addr, indent);
                return Some(fallthrough);
            }
            if taken != fallthrough
                && !self.emitted.contains(&taken)
                && (self.is_loop_exit_target(fallthrough)
                    || self.is_active_loop_target(fallthrough))
            {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.push_edge_jump(fallthrough, indent + 1);
                self.close(term_addr, indent);
                return Some(taken);
            }

            // Dominated isolated early-exit arm (`return` / `noreturn` sink)
            if self.is_isolated_exit(taken, bid, fallthrough, stop_at) {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, None, Some(taken), indent + 1);
                self.close(term_addr, indent);
                return Some(fallthrough);
            }
            if self.is_isolated_exit(fallthrough, bid, taken, stop_at) {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(fallthrough, None, Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return Some(taken);
            }

            // Rule 3a: Both arms dominated by branch header — emit structured if/else directly.
            if taken != fallthrough
                && self.can_emit_dominated_arm(bid, taken, stop_at)
                && self.can_emit_dominated_arm(bid, fallthrough, stop_at)
            {
                if let Some(s) = stop_at
                    && self.is_empty_edge_to(fallthrough, s)
                {
                    if self.zir.blocks[fallthrough].predecessors.len() <= 1 {
                        self.record_elided_block_addrs(fallthrough);
                        self.emitted.insert(fallthrough);
                    }
                    let cond = condition(self, false);
                    self.open(term_addr, indent, Region::If { test: cond });
                    self.emit_region(taken, stop_at, Some(taken), indent + 1);
                    self.close(term_addr, indent);
                    return stop_at;
                }
                if let Some(s) = stop_at
                    && self.is_empty_edge_to(taken, s)
                {
                    if self.zir.blocks[taken].predecessors.len() <= 1 {
                        self.record_elided_block_addrs(taken);
                        self.emitted.insert(taken);
                    }
                    let cond = condition(self, true);
                    self.open(term_addr, indent, Region::If { test: cond });
                    self.emit_region(fallthrough, stop_at, Some(fallthrough), indent + 1);
                    self.close(term_addr, indent);
                    return stop_at;
                }
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, stop_at, Some(taken), indent + 1);
                self.emit(term_addr, indent, EventKind::Else);
                self.emit_region(fallthrough, stop_at, Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return stop_at;
            }

            // Rule 3b: One arm dominated by branch header — emit single-arm `if` inline.
            if taken != fallthrough && self.can_emit_dominated_arm(bid, taken, stop_at) {
                let cond = condition(self, false);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(taken, Some(fallthrough), Some(taken), indent + 1);
                self.close(term_addr, indent);
                return Some(fallthrough);
            }
            if taken != fallthrough && self.can_emit_dominated_arm(bid, fallthrough, stop_at) {
                let cond = condition(self, true);
                self.open(term_addr, indent, Region::If { test: cond });
                self.emit_region(fallthrough, Some(taken), Some(fallthrough), indent + 1);
                self.close(term_addr, indent);
                return Some(taken);
            }

            // If fallthrough is already emitted (or equals stop_at) while taken isn't, flip to keep taken inline
            if !self.emitted.contains(&taken)
                && (self.emitted.contains(&fallthrough) || Some(fallthrough) == stop_at)
            {
                let cond = condition(self, true);
                self.statement(
                    term_addr,
                    indent,
                    StatementKind::ConditionalJump {
                        test: cond,
                        jump: self.edge_jump(fallthrough),
                    },
                );
                return Some(taken);
            }

            let cond = condition(self, false);
            self.statement(
                term_addr,
                indent,
                StatementKind::ConditionalJump {
                    test: cond,
                    jump: self.edge_jump(taken),
                },
            );
            return Some(fallthrough);
        }

        // Case 4: Single successor or terminal block
        let has_succ = block.successors.len() == 1;
        self.emit_body(bid, indent, has_succ);
        if let Some(branch) = block.insns.last().filter(|insn| insn.op == Op::CBranch)
            && let [_, target] = branch.inputs.as_slice()
            && target.space == Space::Constant
            && self.is_windows_frame_branch(branch.address, target.offset)
            && block
                .successors
                .iter()
                .all(|&next| self.zir.blocks[next].start_address != target.offset)
        {
            self.statement(
                branch.address,
                indent,
                StatementKind::ConditionalJump {
                    test: self.extract_branch_condition(bid, false),
                    jump: Jump::Address(target.offset),
                },
            );
        }
        let next = block.successors.first().copied();
        if let Some(nxt) = next
            && (self.is_active_loop_target(nxt) || self.is_loop_exit_target(nxt))
        {
            self.push_edge_jump(nxt, indent);
            return None;
        }
        next
    }

    pub(super) fn record_consumed_block_addrs(&self, bid: usize) {
        if let Some(block) = self.zir.blocks.get(bid) {
            let mut inlined = self.inlined_addrs.borrow_mut();
            for insn in &block.insns {
                if insn.op != Op::Nop && insn.address != 0 {
                    inlined.insert(insn.address);
                }
            }
        }
    }

    pub(super) fn record_elided_block_addrs(&self, bid: usize) {
        if let Some(block) = self.zir.blocks.get(bid) {
            let mut elided = self.dce_elided_addrs.borrow_mut();
            for insn in &block.insns {
                if insn.op != Op::Nop && insn.address != 0 {
                    elided.insert(insn.address);
                }
            }
        }
    }

    pub(super) fn is_windows_frame_branch(&self, source: u64, target: u64) -> bool {
        self.analysis.layout.format == "PE"
            && pe_shared_runtime_frame(&self.analysis.bytes, &self.analysis.layout, source, target)
    }

    pub(super) fn guard_chain(&self, bid: usize, stop_at: Option<usize>) -> Option<GuardChain> {
        let block = &self.zir.blocks[bid];
        if block.insns.last()?.op != Op::CBranch {
            return None;
        }
        for (&first, &early) in block.successors.iter().zip(block.successors.iter().rev()) {
            let mut continued = first;
            let mut consumed = Vec::new();
            let mut tests = vec![(bid, block.successors[1] != first)];
            let mut predecessor = bid;
            while continued != bid && continued != early && Some(continued) != stop_at {
                let child = &self.zir.blocks[continued];
                if child.predecessors != [predecessor]
                    || self.emitted.contains(&continued)
                    || self.loops.contains_key(&continued)
                    || child.insns.last().is_none_or(|insn| insn.op != Op::CBranch)
                {
                    break;
                }
                let [fallthrough, taken] = child.successors.as_slice() else {
                    break;
                };
                let (next, alternate_early) = if self.same_guard_edge(early, *taken) {
                    (*fallthrough, *taken)
                } else if self.same_guard_edge(early, *fallthrough) {
                    (*taken, *fallthrough)
                } else {
                    break;
                };
                let (_, inlined) = self.prepare_block_folding(continued);
                if child.insns[..child.insns.len() - 1]
                    .iter()
                    .enumerate()
                    .any(|(index, insn)| insn.op != Op::Nop && !inlined.contains(&index))
                {
                    break;
                }
                if next == bid || next == early || consumed.contains(&next) {
                    break;
                }
                tests.push((continued, *taken != next));
                consumed.push(continued);
                if alternate_early != early {
                    consumed.push(alternate_early);
                }
                predecessor = continued;
                continued = next;
            }
            if !consumed.is_empty() {
                return Some(GuardChain {
                    early,
                    continued,
                    consumed,
                    test: self.combine_guard_tests(&tests, false),
                    inverse: self.combine_guard_tests(&tests, true),
                });
            }
        }
        None
    }

    pub(super) fn same_guard_edge(&self, left: usize, right: usize) -> bool {
        if left == right {
            return true;
        }
        let a = &self.zir.blocks[left];
        let b = &self.zir.blocks[right];
        if a.predecessors.len() != 1
            || b.predecessors.len() != 1
            || a.successors != b.successors
            || self.loops.contains_key(&left)
            || self.loops.contains_key(&right)
            || self.emitted.contains(&left)
            || self.emitted.contains(&right)
        {
            return false;
        }
        if a.successors.is_empty() {
            return a.insns.len() == 1
                && b.insns.len() == 1
                && a.insns[0].op == Op::Return
                && b.insns[0].op == Op::Return
                && a.insns[0].inputs == b.insns[0].inputs;
        }
        if a.successors.len() != 1 {
            return false;
        }
        // Phi lowering can split two edges to the same block. They can share a guard arm
        // when both edge blocks perform exactly the same copies to the same SSA storage.
        let transfers_only = |insn: &ZirInsn| matches!(insn.op, Op::Copy | Op::Branch | Op::Nop);
        let non_self_copy = |insn: &&ZirInsn| {
            insn.op == Op::Copy
                && insn.output.as_ref().is_none_or(|out| {
                    insn.inputs
                        .first()
                        .is_none_or(|src| self.fmt_var(out) != self.fmt_var(src))
                })
        };
        a.insns.iter().all(transfers_only)
            && b.insns.iter().all(transfers_only)
            && a.insns
                .iter()
                .filter(non_self_copy)
                .map(|insn| (&insn.output, &insn.inputs, &insn.note))
                .eq(b
                    .insns
                    .iter()
                    .filter(non_self_copy)
                    .map(|insn| (&insn.output, &insn.inputs, &insn.note)))
    }

    pub(super) fn combine_guard_tests(&self, tests: &[(usize, bool)], inverse: bool) -> Predicate {
        let mut predicates = tests
            .iter()
            .map(|&(bid, negate)| (bid, self.extract_branch_condition(bid, negate ^ inverse)))
            .collect::<Vec<_>>();
        let mut flat_children: Vec<Predicate> = Vec::new();
        for (_, p) in &predicates {
            match &p.tree {
                Some(PredicateTree::Or(items)) if inverse => {
                    flat_children.extend(items.iter().cloned())
                }
                Some(PredicateTree::And(items)) if !inverse => {
                    flat_children.extend(items.iter().cloned())
                }
                _ => flat_children.push(p.clone()),
            }
        }
        let (_, first) = predicates.remove(0);
        let mut expr = first.expression;
        for (bid, right) in predicates {
            let kind = if inverse {
                ExpressionKind::LogicalOr {
                    left: expr,
                    right: right.expression,
                }
            } else {
                ExpressionKind::LogicalAnd {
                    left: expr,
                    right: right.expression,
                }
            };
            let branch = self.zir.blocks[bid]
                .insns
                .last()
                .expect("conditional branch");
            expr = self.expression(branch.address, TypeFact::Concrete(TypeKind::Bool), kind);
        }
        Predicate {
            expression: expr,
            comparison: None,
            tree: Some(if inverse {
                PredicateTree::Or(flat_children)
            } else {
                PredicateTree::And(flat_children)
            }),
        }
    }

    pub(super) fn is_isolated_exit(
        &self,
        arm: usize,
        header: usize,
        other: usize,
        stop_at: Option<usize>,
    ) -> bool {
        if arm == other
            || Some(arm) == stop_at
            || self.emitted.contains(&arm)
            || !self.dom.dominates(header, arm)
        {
            return false;
        }
        let reach = self.reachable_bounded(arm, None, 25);
        if reach.len() > 24
            || reach.contains(&other)
            || reach.contains(&header)
            || stop_at.is_some_and(|s| reach.contains(&s))
        {
            return false;
        }
        // Check no block reachable from `arm` exits `arm`'s dominance subgraph or jumps to an emitted block
        for &u in &reach {
            if self.emitted.contains(&u) || !self.dom.dominates(arm, u) {
                return false;
            }
            if let Some(blk) = self.zir.blocks.get(u) {
                for &succ in &blk.successors {
                    if !reach.contains(&succ) || self.emitted.contains(&succ) {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub(super) fn is_empty_edge_to(&self, arm: usize, target: usize) -> bool {
        self.zir.blocks.get(arm).is_some_and(|blk| {
            blk.successors == [target]
                && blk
                    .insns
                    .iter()
                    .all(|i| matches!(i.op, Op::Nop | Op::Branch))
        })
    }

    pub(super) fn can_emit_dominated_arm(
        &self,
        header: usize,
        arm: usize,
        stop_at: Option<usize>,
    ) -> bool {
        !self.emitted.contains(&arm)
            && Some(arm) != stop_at
            && !self.loop_header_stack.contains(&arm)
            && !self.is_active_loop_target(arm)
            && !self.is_loop_exit_target(arm)
            && self.current_loop_body().is_none_or(|b| b.contains(&arm))
            && self.dom.dominates(header, arm)
    }

    pub(super) fn ipdom_chain(
        &self,
        start: usize,
        stop_at: Option<usize>,
        max_steps: usize,
    ) -> Vec<usize> {
        let mut chain = Vec::with_capacity(16);
        let mut cur = Some(start);
        let loop_exit = self.current_loop_exit();
        let loop_body = self.current_loop_body();
        while let Some(u) = cur {
            if chain.len() >= max_steps || Some(u) == stop_at || loop_exit == Some(u) {
                break;
            }
            if loop_body.is_some_and(|b| !b.contains(&u)) {
                break;
            }
            if chain.contains(&u) {
                break;
            }
            chain.push(u);
            cur = self.ipdom.get(u).copied().flatten();
        }
        chain
    }

    pub(super) fn find_merge(
        &self,
        header: usize,
        left: usize,
        right: usize,
        stop_at: Option<usize>,
    ) -> Option<usize> {
        let header_pos = self.rpo_pos.get(header).copied().unwrap_or(0);
        let valid_merge = |cand: usize| -> bool {
            cand != header
                && Some(cand) != stop_at
                && !self.emitted.contains(&cand)
                && !self.loop_header_stack.contains(&cand)
                && self.current_loop_exit() != Some(cand)
                && self.current_loop_body().is_none_or(|b| b.contains(&cand))
                && (self.dom.dominates(header, cand)
                    || self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX) > header_pos)
        };

        // O(depth) post-dominator intersection before any CFG BFS.
        let left_chain = self.ipdom_chain(left, stop_at, 128);
        let right_chain = self.ipdom_chain(right, stop_at, 128);
        if let Some(Some(ip)) = self.ipdom.get(header).copied()
            && !self.loops.contains_key(&ip)
            && valid_merge(ip)
            && left_chain.contains(&ip)
            && right_chain.contains(&ip)
        {
            return Some(ip);
        }
        for &cand in &right_chain {
            if !self.loops.contains_key(&cand) && valid_merge(cand) && left_chain.contains(&cand) {
                return Some(cand);
            }
        }

        // Bounded BFS fallback for partial/unbalanced paths (e.g., one arm returns early).
        let left_reach = self.reachable_bounded(left, stop_at, 128);
        let right_reach: HashSet<usize> = self
            .reachable_bounded(right, stop_at, 128)
            .into_iter()
            .collect();
        if let Some(Some(ip)) = self.ipdom.get(header).copied()
            && !self.loops.contains_key(&ip)
            && left_reach.contains(&ip)
            && right_reach.contains(&ip)
            && valid_merge(ip)
        {
            return Some(ip);
        }
        if let Some(cand) = left_reach
            .iter()
            .copied()
            .filter(|&cand| {
                right_reach.contains(&cand) && self.dom.dominates(header, cand) && valid_merge(cand)
            })
            .min_by_key(|&cand| self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX))
        {
            return Some(cand);
        }
        left_reach
            .into_iter()
            .filter(|&cand| right_reach.contains(&cand) && valid_merge(cand))
            .min_by_key(|&cand| self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX))
    }

    pub(super) fn protected_block(&self, block: usize) -> Option<(u64, exceptions::CatchEdge)> {
        self.zir.blocks[block].insns.iter().find_map(|insn| {
            if matches!(insn.op, Op::Call | Op::CallInd) {
                self.protected_calls
                    .get(&insn.address)
                    .map(|&edge| (insn.address, edge))
            } else {
                None
            }
        })
    }

    pub(super) fn windows_catch_paths(
        &self,
        header: usize,
        first_normal: usize,
        edge: exceptions::CatchEdge,
        stop_at: Option<usize>,
    ) -> Option<ExceptionPaths> {
        let mut protected = BTreeSet::from([header]);
        let mut normal = Vec::new();
        let mut predecessor = header;
        let mut next = Some(first_normal);
        while let Some(block) = next {
            if normal.len() >= 64 || block == header || self.emitted.contains(&block) {
                return None;
            }
            let row = &self.zir.blocks[block];
            if Some(block) == stop_at || row.predecessors != [predecessor] {
                break;
            }
            let scoped_call = self
                .protected_block(block)
                .is_some_and(|(_, other)| other.scope == edge.scope);
            if row.insns.iter().any(|insn| match insn.op {
                Op::Call | Op::CallInd => !scoped_call,
                Op::Unimplemented | Op::Opaque | Op::BranchInd | Op::CBranch => true,
                Op::Load | Op::Store => !insn
                    .inputs
                    .first()
                    .is_some_and(|address| address.space == Space::Stack),
                _ => false,
            }) {
                return None;
            }
            next = match row.successors.as_slice() {
                [normal, transfer] if scoped_call && *transfer == edge.transfer => {
                    protected.insert(block);
                    Some(*normal)
                }
                [normal] if !scoped_call => Some(*normal),
                [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => None,
                _ => return None,
            };
            normal.push(block);
            predecessor = block;
        }
        let continuation = next;
        if continuation
            .is_some_and(|block| Some(block) != stop_at && !self.dom.dominates(header, block))
        {
            return None;
        }
        let handler_entry = &self.zir.blocks[edge.transfer];
        if handler_entry.predecessors.len() != protected.len()
            || handler_entry
                .predecessors
                .iter()
                .any(|pred| !protected.contains(pred))
        {
            return None;
        }
        let mut handler = Vec::new();
        let mut next = Some(edge.transfer);
        let mut predecessor = None;
        while next != continuation {
            let block = next?;
            if handler.len() >= 64 || self.emitted.contains(&block) || normal.contains(&block) {
                return None;
            }
            let row = &self.zir.blocks[block];
            if predecessor.is_some_and(|pred| row.predecessors != [pred]) {
                return None;
            }
            next = match row.successors.as_slice() {
                [successor]
                    if row
                        .insns
                        .last()
                        .is_none_or(|insn| !matches!(insn.op, Op::CBranch | Op::BranchInd)) =>
                {
                    Some(*successor)
                }
                [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => None,
                _ => return None,
            };
            handler.push(block);
            predecessor = Some(block);
        }
        Some(ExceptionPaths {
            handlers: vec![ExceptionHandlerPath {
                blocks: handler,
                normal_through: normal.len(),
            }],
            normal,
            continuation,
        })
    }

    pub(super) fn nested_windows_catch_paths(
        &self,
        header: usize,
        first_normal: usize,
        transfers: &[usize],
        stop_at: Option<usize>,
    ) -> Option<ExceptionPaths> {
        let linear = |mut block| {
            let mut path = Vec::new();
            loop {
                if path.len() == 64 || self.emitted.contains(&block) || path.contains(&block) {
                    return None;
                }
                path.push(block);
                if Some(block) == stop_at {
                    return Some(path);
                }
                let row: &zeus_ir::ZirBlock = &self.zir.blocks[block];
                match row.successors.as_slice() {
                    [next]
                        if row
                            .insns
                            .last()
                            .is_none_or(|insn| !matches!(insn.op, Op::CBranch | Op::BranchInd)) =>
                    {
                        block = *next
                    }
                    [] if row.insns.last().is_some_and(|insn| insn.op == Op::Return) => {
                        return Some(path);
                    }
                    _ => return None,
                }
            }
        };
        let frame_safe = |block| {
            let row: &zeus_ir::ZirBlock = &self.zir.blocks[block];
            row.insns.iter().all(|insn| match insn.op {
                Op::Unimplemented
                | Op::Opaque
                | Op::Call
                | Op::CallInd
                | Op::CBranch
                | Op::BranchInd => false,
                Op::Load | Op::Store => insn
                    .inputs
                    .first()
                    .is_some_and(|pointer| pointer.space == Space::Stack),
                _ => true,
            })
        };
        let mut normal = linear(first_normal)?;
        let mut handlers = Vec::new();
        let mut join_edges = BTreeMap::<usize, Vec<usize>>::new();
        let mut aligned_join = 0;
        for (index, &transfer) in transfers.iter().enumerate() {
            let mut path = linear(transfer)?;
            let (prefix, join) = path.iter().enumerate().find_map(|(prefix, handler)| {
                normal
                    .iter()
                    .position(|block| block == handler)
                    .map(|join| (prefix, join))
            })?;
            let continuation = normal[join];
            if prefix == 0
                || join < aligned_join
                || (Some(continuation) != stop_at && !self.dom.dominates(header, continuation))
            {
                return None;
            }
            path.truncate(prefix);
            let mut predecessor = header;
            for &block in &path {
                if self.zir.blocks[block].predecessors != [predecessor]
                    || (index + 1 < transfers.len() && !frame_safe(block))
                {
                    // An inner handler with another raising instruction needs
                    // the enclosing filter's range at that later instruction.
                    return None;
                }
                predecessor = block;
            }
            join_edges
                .entry(continuation)
                .or_default()
                .push(predecessor);
            aligned_join = join;
            handlers.push(ExceptionHandlerPath {
                blocks: path,
                normal_through: join,
            });
        }
        let continuation = normal[aligned_join];
        normal.truncate(aligned_join);
        let mut predecessor = header;
        for &block in &normal {
            let mut expected = join_edges.remove(&block).unwrap_or_default();
            expected.push(predecessor);
            if !frame_safe(block)
                || self.zir.blocks[block].predecessors.len() != expected.len()
                || self.zir.blocks[block]
                    .predecessors
                    .iter()
                    .any(|incoming| !expected.contains(incoming))
            {
                return None;
            }
            predecessor = block;
        }
        Some(ExceptionPaths {
            normal,
            handlers,
            continuation: Some(continuation),
        })
    }

    pub(super) fn find_multi_merge(
        &self,
        header: usize,
        arms: &[usize],
        stop_at: Option<usize>,
    ) -> Option<usize> {
        if arms.len() < 2 {
            return None;
        }
        let header_pos = self.rpo_pos.get(header).copied().unwrap_or(0);
        let valid_multi = |cand: usize, count: usize| -> bool {
            count >= 2
                && cand != header
                && Some(cand) != stop_at
                && !self.emitted.contains(&cand)
                && !self.loop_header_stack.contains(&cand)
                && self.current_loop_exit() != Some(cand)
                && self.current_loop_body().is_none_or(|b| b.contains(&cand))
                && (self.dom.dominates(header, cand)
                    || self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX) > header_pos)
        };

        // Fast O(arms * depth) ipdom-chain aggregation first.
        let mut ip_counts: HashMap<usize, usize> = HashMap::new();
        for &arm in arms {
            for node in self.ipdom_chain(arm, stop_at, 128) {
                *ip_counts.entry(node).or_insert(0) += 1;
            }
        }
        if let Some(Some(ip)) = self.ipdom.get(header).copied()
            && !self.loops.contains_key(&ip)
            && ip_counts
                .get(&ip)
                .copied()
                .is_some_and(|c| valid_multi(ip, c))
        {
            return Some(ip);
        }
        if let Some((cand, _)) = ip_counts
            .iter()
            .filter(|&(&cand, &c)| valid_multi(cand, c))
            .max_by_key(|&(&cand, &c)| {
                (
                    c,
                    self.dom.dominates(header, cand),
                    std::cmp::Reverse(self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX)),
                )
            })
        {
            return Some(*cand);
        }

        let mut counts: HashMap<usize, usize> = HashMap::new();
        for &arm in arms {
            for node in self.reachable_bounded(arm, stop_at, 96) {
                *counts.entry(node).or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|&(cand, c)| valid_multi(cand, c))
            .max_by_key(|&(cand, c)| {
                (
                    c,
                    self.dom.dominates(header, cand),
                    std::cmp::Reverse(self.rpo_pos.get(cand).copied().unwrap_or(usize::MAX)),
                )
            })
            .map(|(cand, _)| cand)
    }

    /// A switch may have several returning arms and one shared linear suffix.
    /// Hoist the suffix only when every arm terminates or reaches that suffix.
    pub(super) fn find_linear_switch_exit(
        &self,
        header: usize,
        arms: &[usize],
        stop_at: Option<usize>,
    ) -> Option<usize> {
        let mut visits = BTreeMap::<usize, usize>::new();
        for &arm in arms {
            let mut seen = BTreeSet::new();
            let mut block = arm;
            loop {
                if block == header
                    || self.emitted.contains(&block)
                    || self.current_loop_exit() == Some(block)
                    || self.loop_header_stack.contains(&block)
                    || !self.dom.dominates(header, block)
                    || !seen.insert(block)
                {
                    return None;
                }
                let row = &self.zir.blocks[block];
                *visits.entry(block).or_default() += 1;
                if Some(block) == stop_at
                    || row.insns.last().is_some_and(|insn| insn.op == Op::Return)
                {
                    break;
                }
                let [next] = row.successors.as_slice() else {
                    return None;
                };
                if row
                    .insns
                    .last()
                    .is_some_and(|insn| matches!(insn.op, Op::BranchInd | Op::CBranch))
                {
                    return None;
                }
                block = *next;
            }
        }
        let mut roots = visits.iter().filter(|&(&id, &count)| {
            count > 1
                && self.zir.blocks[id]
                    .predecessors
                    .iter()
                    .all(|block| visits.get(block).is_none_or(|&visits| visits < 2))
        });
        let (&exit, _) = roots.next()?;
        roots.next().is_none().then_some(exit)
    }

    pub(super) fn reachable_within(&self, start: usize, stop_at: Option<usize>) -> Vec<usize> {
        self.reachable_bounded(start, stop_at, usize::MAX)
    }

    pub(super) fn reachable_bounded(
        &self,
        start: usize,
        stop_at: Option<usize>,
        max_nodes: usize,
    ) -> Vec<usize> {
        let mut seen = HashSet::new();
        let mut order = Vec::new();
        let mut queue = VecDeque::from([start]);
        while let Some(u) = queue.pop_front() {
            if !seen.insert(u) {
                continue;
            }
            order.push(u);
            if order.len() >= max_nodes {
                break;
            }
            if Some(u) == stop_at {
                continue;
            }
            if let Some(block) = self.zir.blocks.get(u) {
                for &v in &block.successors {
                    if !seen.contains(&v) {
                        queue.push_back(v);
                    }
                }
            }
        }
        order
    }
}
