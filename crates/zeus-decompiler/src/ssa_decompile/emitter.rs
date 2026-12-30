use super::*;

pub(super) struct Emitter<'a> {
    pub(super) analysis: &'a Analysis,
    pub(super) zir: &'a ZirFunction,
    pub(super) dom: &'a DomTree,
    pub(super) rpo_order: Vec<usize>,
    pub(super) rpo_pos: Vec<usize>,
    pub(super) ipdom: Vec<Option<usize>>,
    pub(super) native_block_count: usize,
    pub(super) protected_calls: &'a BTreeMap<u64, exceptions::CatchEdge>,
    pub(super) catch_scopes: &'a [exceptions::CatchScope<'a>],
    pub(super) inlined_exception_scopes: BTreeSet<usize>,
    pub(super) switches: &'a BTreeMap<u64, switches::Switch>,
    pub(super) decision_switches: &'a BTreeMap<usize, switches::DecisionTreeSwitch>,
    pub(super) virtual_calls: &'a [VirtualCall],
    pub(super) param_map: BTreeMap<String, String>,
    pub(super) struct_fields: BTreeMap<String, BTreeMap<u64, String>>,
    pub(super) union_fields: BTreeMap<String, BTreeMap<(u64, u16), String>>,
    pub(super) array_structs: BTreeMap<String, crate::aggregates::ArrayStructLayout>,
    pub(super) fixed_struct_arrays: BTreeMap<String, Vec<(u64, u64, usize, String)>>,
    pub(super) stack_slot_fields: BTreeMap<String, (String, String)>,
    pub(super) stack_slot_union_fields: BTreeMap<(String, u16), (String, String)>,
    pub(super) global_structs: BTreeMap<u64, (u64, String, BTreeMap<u64, String>)>,
    pub(super) global_union_fields: BTreeMap<u64, BTreeMap<(u64, u16), String>>,
    pub(super) global_array_structs: BTreeMap<u64, crate::aggregates::ArrayStructLayout>,
    pub(super) global_fn_ptrs: BTreeMap<u64, String>,
    pub(super) struct_field_types: BTreeMap<(String, String), String>,
    pub(super) packed_struct_fields: BTreeSet<(String, String)>,
    pub(super) var_pointee_types: BTreeMap<String, TypeKind>,
    pub(super) var_pointer_bias: BTreeMap<String, u64>,
    pub(super) typed_pointer_elems: BTreeMap<String, (u16, bool)>,
    pub(super) var_c_types: BTreeMap<String, String>,
    pub(super) self_param_tys: Vec<String>,
    pub(super) ret_c_type: String,
    pub(super) ssa_names: BTreeMap<SsaKey, String>,
    pub(super) use_counts: BTreeMap<SsaKey, usize>,
    pub(super) sp_fp_regs_used: BTreeSet<SsaKey>,
    pub(super) stack_addrs: BTreeMap<SsaKey, (i64, String)>,
    pub(super) stack_buffer_offsets: BTreeMap<i64, usize>,
    pub(super) stack_buffer_names: BTreeSet<String>,
    pub(super) callee_save_slots: BTreeSet<String>,
    pub(super) stack_renames: BTreeMap<String, String>,
    pub(super) word_writes: BTreeSet<SsaKey>,
    pub(super) loops: BTreeMap<usize, NaturalLoop>,
    pub(super) loop_header_stack: Vec<usize>,
    pub(super) loop_body_stack: Vec<BTreeSet<usize>>,
    pub(super) loop_exit_stack: Vec<Option<usize>>,
    pub(super) switch_loop_depth: Option<usize>,
    pub(super) emitted: BTreeSet<usize>,
    pub(super) events: Vec<Event>,
    pub(super) expressions: RefCell<Vec<HirExpression>>,
    pub(super) inferred_types: &'a FunctionTypes,
    pub(super) type_library: &'a TypeLibrary,
    pub(super) call_signatures: &'a BTreeMap<u64, &'a FunctionSignature>,
    pub(super) unresolved_call_orders: &'a BTreeSet<u64>,
    pub(super) unresolved_return: bool,
    pub(super) discarded_return: bool,
    pub(super) fold_arc: bool,
    pub(super) arc_folded_calls: std::cell::Cell<usize>,
    pub(super) resolved_witness_calls: std::cell::Cell<usize>,
    pub(super) boilerplate_addrs: RefCell<BTreeSet<u64>>,
    pub(super) inlined_addrs: RefCell<BTreeSet<u64>>,
    pub(super) dce_elided_addrs: RefCell<BTreeSet<u64>>,
    pub(super) called_externs: RefCell<BTreeMap<String, String>>,
    pub(super) uefi_ctx: &'a crate::uefi::UefiModuleContext,
    pub(super) uefi_calls: &'a BTreeMap<u64, crate::uefi::UefiResolvedCall>,
    pub(super) used_uefi: RefCell<crate::uefi::UsedUefiDecls>,
}

impl<'a> Emitter<'a> {
    pub(super) fn structure_windows_cleanup(
        &mut self,
        site: &ExceptionSite,
        cleanup: &exceptions::cleanup::Cleanup,
    ) {
        let Some(call) = self.events.iter().position(|event| {
            event.address == cleanup.protected_call
                && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction })
                    if matches!(instruction.op, Op::Call | Op::CallInd))
        }) else { return };
        let indent = self.events[call].indent;
        let flat = |event: &Event| {
            event.indent == indent
                && matches!(
                    event.kind,
                    EventKind::Statement(StatementKind::Instruction { .. })
                )
        };
        let start = call
            - self.events[..call]
                .iter()
                .rev()
                .take_while(|event| flat(event) && site.range.contains(&event.address))
                .count();
        let Some(cleanup_start) = self.events[call + 1..]
            .iter()
            .position(|event| cleanup.range.contains(&event.address))
            .map(|position| position + call + 1)
        else {
            return;
        };
        let flat_end = cleanup_start
            + self.events[cleanup_start..]
                .iter()
                .take_while(|event| flat(event) && cleanup.range.contains(&event.address))
                .count();
        use exceptions::cleanup::CleanupBody;
        let effect = match cleanup.body {
            CleanupBody::Inline => Op::Store,
            CleanupBody::Helper | CleanupBody::HelperWithFlag => Op::Call,
        };
        // Copies inserted on the ordinary edge can share the final instruction's
        // address. They execute after the native cleanup, even on that address.
        let Some(last_effect) = self.events[cleanup_start..flat_end].iter().rposition(|event| {
            event.address == *cleanup.range.end()
                && matches!(&event.kind, EventKind::Statement(StatementKind::Instruction { instruction }) if instruction.op == effect)
        }) else { return };
        let cleanup_end = cleanup_start + last_effect + 1;
        if !self.events[start..cleanup_start].iter().all(flat) {
            return;
        }
        if cleanup.body == CleanupBody::HelperWithFlag {
            let [event] = &self.events[cleanup_start..cleanup_end] else {
                return;
            };
            let EventKind::Statement(StatementKind::Instruction { instruction }) = &event.kind
            else {
                return;
            };
            if instruction.op != Op::Call || instruction.operands.len() != 3 {
                return;
            }
            let Some(argument) = instruction
                .format_override
                .as_deref()
                .and_then(first_call_argument)
            else {
                return;
            };
            let flag = self.expression(
                event.address,
                TypeFact::Concrete(TypeKind::Bool),
                ExpressionKind::WindowsAbnormalTermination,
            );
            let EventKind::Statement(StatementKind::Instruction { instruction }) =
                &mut self.events[cleanup_start].kind
            else {
                unreachable!("outlined cleanup was validated")
            };
            instruction.operands[1] = flag;
            if let Some(ref mut text) = instruction.format_override {
                text.replace_range(argument, "abnormal_termination()");
            }
        }
        let mut arm = self.events[start..cleanup_end].to_vec();
        for event in &mut arm {
            event.indent += 1;
        }
        let cleanup_arm = arm.split_off(cleanup_start - start);
        self.events.splice(
            start..cleanup_end,
            std::iter::once(Event::new(
                site.range.start,
                indent,
                EventKind::Open(Region::WindowsTry {
                    exclusive_end: site.range.end,
                }),
            ))
            .chain(arm)
            .chain([
                Event::new(site.range.end, indent, EventKind::Close(None)),
                Event::new(
                    site.landing_pad,
                    indent,
                    EventKind::Open(Region::WindowsFinally {
                        landing_pad: site.landing_pad,
                        normal_start: *cleanup.range.start(),
                    }),
                ),
            ])
            .chain(cleanup_arm)
            .chain(std::iter::once(Event::new(
                site.landing_pad,
                indent,
                EventKind::Close(None),
            ))),
        );
    }

    pub(super) fn emit(&mut self, address: u64, indent: usize, kind: EventKind) {
        self.events.push(Event::new(address, indent, kind));
    }

    pub(super) fn statement(&mut self, address: u64, indent: usize, kind: StatementKind) {
        self.emit(address, indent, EventKind::Statement(kind));
    }

    pub(super) fn open(&mut self, address: u64, indent: usize, header: Region) {
        self.emit(address, indent, EventKind::Open(header));
    }

    pub(super) fn close(&mut self, address: u64, indent: usize) {
        self.emit(address, indent, EventKind::Close(None));
    }

    pub(super) fn expression(&self, address: u64, ty: TypeFact, kind: ExpressionKind) -> ExprId {
        push_expression(&self.expressions, address, ty, kind)
    }

    pub(super) fn operand_expression(&self, address: u64, var: &VarNode) -> ExprId {
        self.operand_expression_ctx(address, var, true)
    }

    pub(super) fn operand_expression_ctx(
        &self,
        address: u64,
        var: &VarNode,
        allow_global: bool,
    ) -> ExprId {
        let bits = var.size.saturating_mul(8);
        let (kind, format_override) = if var.space == Space::Constant {
            let ptr_bytes = (self.analysis.layout.bits / 8).max(4) as u16;
            let ov = (allow_global && (var.offset >= 0x1000 || var.size >= ptr_bytes))
                .then(|| self.resolve_global_at(var.offset))
                .flatten()
                .map(|(_, gname, off)| {
                    if off == 0 {
                        format!("&{gname}")
                    } else {
                        format!("((uintptr_t)&{gname} + 0x{off:X})")
                    }
                });
            (ExpressionKind::Constant { value: var.offset }, ov)
        } else {
            (
                ExpressionKind::Variable {
                    name: self.fmt_var(var),
                    space: var.space,
                    offset: var.offset,
                    version: var.version,
                    bits,
                },
                None,
            )
        };
        let id = self.expression(address, self.inferred_types.for_value(var), kind);
        if format_override.is_some() {
            self.expressions.borrow_mut()[id].format_override = format_override;
        }
        id
    }

    pub(super) fn operand_value(&self, address: u64, var: &VarNode) -> FoldedValue {
        self.operand_value_ctx(address, var, true)
    }

    pub(super) fn operand_value_ctx(
        &self,
        address: u64,
        var: &VarNode,
        allow_global: bool,
    ) -> FoldedValue {
        FoldedValue {
            display: self.var_to_fold_expr_ctx(var, allow_global),
            expression: self.operand_expression_ctx(address, var, allow_global),
            predicate: None,
        }
    }

    pub(super) fn current_loop_header(&self) -> Option<usize> {
        self.loop_header_stack.last().copied()
    }

    pub(super) fn current_loop_body(&self) -> Option<&BTreeSet<usize>> {
        self.loop_body_stack.last()
    }

    pub(super) fn current_loop_exit(&self) -> Option<usize> {
        self.loop_exit_stack.last().copied().flatten()
    }

    pub(super) fn switch_inside_current_loop(&self) -> bool {
        self.switch_loop_depth == Some(self.loop_exit_stack.len())
    }

    pub(super) fn push_block_label(&mut self, bid: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        self.statement(addr, 0, StatementKind::Label { block: bid });
    }

    pub(super) fn push_edge_jump(&mut self, bid: usize, indent: usize) {
        let addr = self.zir.blocks.get(bid).map_or(0, |b| b.start_address);
        self.statement(
            addr,
            indent,
            StatementKind::Jump {
                jump: self.edge_jump(bid),
            },
        );
    }

    pub(super) fn edge_jump(&self, mut bid: usize) -> Jump {
        for _ in 0..2 {
            if self.current_loop_header() == Some(bid) {
                return Jump::Continue;
            }
            if self.current_loop_exit() == Some(bid) && !self.switch_inside_current_loop() {
                return Jump::Break;
            }
            let Some(blk) = self.zir.blocks.get(bid) else {
                break;
            };
            if blk.successors.len() == 1
                && blk
                    .insns
                    .iter()
                    .all(|i| matches!(i.op, Op::Nop | Op::Branch))
            {
                bid = blk.successors[0];
            } else {
                break;
            }
        }
        Jump::Block(bid)
    }

    pub(super) fn is_active_loop_target(&self, mut bid: usize) -> bool {
        for _ in 0..2 {
            if self.current_loop_header() == Some(bid) {
                return true;
            }
            let Some(blk) = self.zir.blocks.get(bid) else {
                break;
            };
            if blk.successors.len() == 1
                && blk
                    .insns
                    .iter()
                    .all(|i| matches!(i.op, Op::Nop | Op::Branch))
            {
                bid = blk.successors[0];
            } else {
                break;
            }
        }
        false
    }

    pub(super) fn is_loop_exit_target(&self, mut bid: usize) -> bool {
        let Some(exit) = self.current_loop_exit() else {
            return false;
        };
        for _ in 0..2 {
            if bid == exit {
                return true;
            }
            let Some(blk) = self.zir.blocks.get(bid) else {
                break;
            };
            if blk.successors.len() == 1
                && blk
                    .insns
                    .iter()
                    .all(|i| matches!(i.op, Op::Nop | Op::Branch))
            {
                bid = blk.successors[0];
            } else {
                break;
            }
        }
        false
    }

    pub(super) fn is_effectively_emitted(&self, p: usize) -> bool {
        self.emitted.contains(&p)
            || self.zir.blocks.get(p).is_some_and(|blk| {
                blk.successors.len() == 1
                    && !blk.predecessors.is_empty()
                    && blk
                        .insns
                        .iter()
                        .all(|i| matches!(i.op, Op::Nop | Op::Branch))
                    && blk
                        .predecessors
                        .iter()
                        .all(|&pp| self.emitted.contains(&pp))
            })
    }
}
