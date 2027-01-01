#![forbid(unsafe_code)]

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_function_c(
    analysis: &Analysis,
    prep: &PreparedSsaFunction,
    meta: &ExportedFuncMeta,
    func_metas: &BTreeMap<u64, ExportedFuncMeta>,
    arenas: &[DataArena],
    is_wasm: bool,
    ptr_bytes: u64,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "{} {{ /* {} @ 0x{:X} */",
        format_c_prototype(meta),
        sanitize_comment(&meta.original_name),
        meta.address
    )
    .ok();

    let zir = &prep.zir;
    let arch = zir.architecture;

    // Compute stack frame bounds
    let mut min_stack_off = 0i64;
    let mut max_stack_off = 0i64;
    let mut has_stack = false;
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    has_stack = true;
                    let off = node.offset as i64;
                    min_stack_off = min_stack_off.min(off);
                    max_stack_off = max_stack_off.max(off.saturating_add(i64::from(node.size)));
                }
            }
        }
    }
    if prep.frame_alloc_bytes > 0 {
        let alloc = i64::try_from(prep.frame_alloc_bytes).unwrap_or(4096);
        min_stack_off = min_stack_off.min(-alloc);
    }
    // A frame pointer read by the rehosted code (e.g. a leaf reading
    // [rbp-0x40]) needs a real host address, not the 0 seed that used to
    // wrap frame-relative loads down to ~0xFFFFFFFFFFFFFFC0 (issue #21).
    let fp_used = zir.blocks.iter().flat_map(|b| &b.insns).any(|insn| {
        insn.inputs.iter().any(|v| {
            v.space == Space::Register && v.version == 0 && is_fp_reg_offset(arch, v.offset)
        })
    });
    let uses_raw_sp = zir.blocks.iter().flat_map(|b| &b.insns).any(|insn| {
        insn.inputs.iter().any(|v| {
            v.space == Space::Register
                && v.version == 0
                && v.name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "sp" | "rsp" | "esp" | "$sp"))
        })
    });
    has_stack |= uses_raw_sp;

    let frame_base = min_stack_off;
    has_stack |= fp_used;
    if has_stack {
        let raw_span = max_stack_off.saturating_sub(frame_base).max(64) + 256;
        let aligned_span = ((raw_span + 15) & !15) as usize;
        writeln!(
            out,
            "    _Alignas(16) uint8_t hoz_stack[{aligned_span}] = {{0}};"
        )
        .ok();
    }

    // Collect all local variables keyed by (space, offset, version, is_vec128)
    let mut locals: BTreeMap<LocalKey, String> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if matches!(node.space, Space::Register | Space::Temp) {
                    let key = LocalKey {
                        space: node.space,
                        offset: node.offset,
                        version: node.version,
                        is_vec128: node.size == 16,
                    };
                    locals.entry(key).or_insert_with(|| {
                        let base = node
                            .name
                            .as_deref()
                            .map(sanitize_c_ident)
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("t{:x}", node.offset));
                        let prefix = if key.is_vec128 { "q" } else { "r" };
                        format!("hoz_{prefix}_{base}_{}", node.version)
                    });
                }
            }
        }
    }

    // Declare locals & initialize parameters / SP
    let param_init_map = build_param_init_map(prep, meta, is_wasm);
    for (key, cname) in &locals {
        if key.is_vec128 {
            writeln!(out, "    hoz_u128 {cname} = hoz_u128_zero();").ok();
        } else if key.space == Space::Register && key.version == 0 {
            if let Some(arg_idx) = param_init_map.get(&(key.space, key.offset)) {
                writeln!(out, "    uint64_t {cname} = a{arg_idx};").ok();
            } else if has_stack && is_sp_reg_offset(arch, key.offset) {
                let sp_delta = (-frame_base) as u64;
                writeln!(
                    out,
                    "    uint64_t {cname} = (uint64_t)(uintptr_t)(hoz_stack + {sp_delta}ULL);"
                )
                .ok();
            } else if is_tls_base_reg_offset(key.offset) {
                writeln!(out, "    uint64_t {cname} = HOZ_TLS_BASE;").ok();
            } else if fp_used && is_fp_reg_offset(arch, key.offset) {
                writeln!(
                    out,
                    "    uint64_t {cname} = (uint64_t)(uintptr_t)(hoz_stack + 64ULL);"
                )
                .ok();
            } else {
                writeln!(out, "    uint64_t {cname} = 0ULL;").ok();
            }
        } else {
            writeln!(out, "    uint64_t {cname} = 0ULL;").ok();
        }
    }

    if zir.blocks.is_empty() {
        let ret_s = if meta.returns_void {
            "return;"
        } else {
            "return 0ULL;"
        };
        writeln!(out, "    {ret_s}\n}}").ok();
        return out;
    }

    let mut block_addr_to_id = BTreeMap::new();
    for b in &zir.blocks {
        block_addr_to_id.insert(b.start_address, b.id);
    }

    let ctx = FuncEmitCtx {
        analysis,
        prep,
        func_metas,
        arenas,
        is_wasm,
        ptr_bytes,
        frame_base,
        has_stack,
        locals: &locals,
        block_addr_to_id: &block_addr_to_id,
        bare_registers: None,
    };

    if let Some(lines) = emit_structured_export_body(
        &ctx,
        zir,
        used_imports,
        unresolved_imports,
        helpers_used,
        unsupported,
    ) {
        for line in lines {
            if line.kind == LineKind::Block {
                writeln!(out, "{}", line.text).ok();
            } else {
                let spaces = "    ".repeat(line.indent + 1);
                for part in line.text.split('\n') {
                    writeln!(out, "{spaces}{part}").ok();
                }
            }
        }
        writeln!(out, "}}").ok();
        return out;
    }

    // Flat fallback if HIR construction rejects an unbalanced event stream.
    if zir.entry != 0 {
        writeln!(out, "    goto bb_{};", zir.entry).ok();
    }

    for (bid, block) in zir.blocks.iter().enumerate() {
        writeln!(out, "bb_{bid}: ;").ok();
        let mut terminated = false;
        for insn in &block.insns {
            if let Some(stmt) = emit_zir_insn_c(
                &ctx,
                zir,
                block,
                insn,
                used_imports,
                unresolved_imports,
                helpers_used,
                unsupported,
            ) {
                writeln!(out, "    {stmt}").ok();
                if matches!(
                    insn.op,
                    Op::Return | Op::Branch | Op::CBranch | Op::BranchInd | Op::X86InvalidOpcode
                ) || (insn.op == Op::CallOther
                    && insn.note.as_deref() == Some("pcodeop:wasm_unreachable"))
                {
                    terminated = true;
                }
            }
        }
        if !terminated {
            if let Some(&next_bid) = block.successors.first() {
                if next_bid != bid + 1 {
                    writeln!(out, "    goto bb_{next_bid};").ok();
                }
            } else {
                let ret_s = if meta.returns_void {
                    "return;"
                } else {
                    "return 0ULL;"
                };
                writeln!(out, "    {ret_s}").ok();
            }
        }
    }
    writeln!(out, "}}").ok();
    out
}

pub(super) fn emit_structured_export_body(
    ctx: &FuncEmitCtx<'_>,
    zir: &ZirFunction,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<Vec<crate::Line>> {
    let n = zir.blocks.len();
    if n == 0 || zir.entry >= n {
        return None;
    }

    // 1. Compute RPO + immediate post-dominators + natural loop bodies.
    let mut rpo = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    fn dfs_rpo(u: usize, zir: &ZirFunction, visited: &mut [bool], post: &mut Vec<usize>) {
        if u >= zir.blocks.len() || visited[u] {
            return;
        }
        visited[u] = true;
        for &s in &zir.blocks[u].successors {
            dfs_rpo(s, zir, visited, post);
        }
        post.push(u);
    }
    dfs_rpo(zir.entry, zir, &mut visited, &mut rpo);
    rpo.reverse();
    let rpo_pos = {
        let mut m = vec![usize::MAX; n];
        for (idx, &b) in rpo.iter().enumerate() {
            m[b] = idx;
        }
        m
    };

    let dom = DomTree::compute(zir);

    // Immediate post-dominator over reachable blocks via Cooper-Harvey-Kennedy on reverse graph.
    let ipdom: Vec<Option<usize>> = {
        let mut rev_rpo = Vec::with_capacity(rpo.len());
        let mut rev_vis = vec![false; n];
        let mut exit_nodes = Vec::new();
        for &b in &rpo {
            let has_rpo_succ = zir.blocks[b]
                .successors
                .iter()
                .any(|&s| s < n && rpo_pos[s] != usize::MAX);
            if !has_rpo_succ {
                exit_nodes.push(b);
            }
        }
        fn dfs_rev(u: usize, zir: &ZirFunction, visited: &mut [bool], post: &mut Vec<usize>) {
            visited[u] = true;
            for &p in &zir.blocks[u].predecessors {
                if p < zir.blocks.len() && !visited[p] {
                    dfs_rev(p, zir, visited, post);
                }
            }
            post.push(u);
        }
        for e in exit_nodes {
            if !rev_vis[e] {
                dfs_rev(e, zir, &mut rev_vis, &mut rev_rpo);
            }
        }
        for &b in rpo.iter().rev() {
            if !rev_vis[b] {
                dfs_rev(b, zir, &mut rev_vis, &mut rev_rpo);
            }
        }
        rev_rpo.reverse();
        let mut rrpo_idx = vec![usize::MAX; n];
        for (idx, &b) in rev_rpo.iter().enumerate() {
            rrpo_idx[b] = idx;
        }
        let v_exit = n;
        let mut idom_rev = vec![None; n + 1];
        idom_rev[v_exit] = Some(v_exit);
        let intersect = |idom_r: &[Option<usize>], mut a: usize, mut b: usize| -> usize {
            while a != b {
                let pa = if a == v_exit { 0 } else { rrpo_idx[a] + 1 };
                let pb = if b == v_exit { 0 } else { rrpo_idx[b] + 1 };
                if pa > pb {
                    a = idom_r[a].unwrap_or(v_exit);
                } else {
                    b = idom_r[b].unwrap_or(v_exit);
                }
            }
            a
        };
        for _ in 0..8 {
            let mut changed = false;
            for &b in &rev_rpo {
                let r_succs: Vec<usize> = zir.blocks[b]
                    .successors
                    .iter()
                    .copied()
                    .filter(|&s| s < n && rrpo_idx[s] != usize::MAX)
                    .collect();
                let new_idom = if r_succs.is_empty() {
                    Some(v_exit)
                } else {
                    let mut picked: Option<usize> = None;
                    for &s in &r_succs {
                        if idom_rev[s].is_some() {
                            picked = Some(match picked {
                                None => s,
                                Some(cur) => intersect(&idom_rev, s, cur),
                            });
                        }
                    }
                    picked
                };
                if new_idom.is_some() && idom_rev[b] != new_idom {
                    idom_rev[b] = new_idom;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        (0..n).map(|b| idom_rev[b].filter(|&x| x < n)).collect()
    };

    // Natural loops: header h -> set of blocks strictly belonging to the loop.
    let mut loop_bodies: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &u in &rpo {
        for &h in &zir.blocks[u].successors {
            if h < n && rpo_pos[h] != usize::MAX && dom.dominates(h, u) {
                let body = loop_bodies.entry(h).or_default();
                body.insert(h);
                let mut stack = Vec::new();
                if body.insert(u) {
                    stack.push(u);
                }
                while let Some(cur) = stack.pop() {
                    for &p in &zir.blocks[cur].predecessors {
                        if p < n && rpo_pos[p] != usize::MAX && body.insert(p) {
                            stack.push(p);
                        }
                    }
                }
            }
        }
    }

    struct ExportHirBuilder<'a, 'b> {
        ctx: &'a FuncEmitCtx<'b>,
        zir: &'a ZirFunction,
        rpo: &'a [usize],
        dom: &'a DomTree,
        ipdom: &'a [Option<usize>],
        loop_bodies: &'a BTreeMap<usize, BTreeSet<usize>>,
        used_imports: &'a mut BTreeSet<String>,
        unresolved_imports: &'a mut BTreeSet<String>,
        helpers_used: &'a mut BTreeSet<String>,
        unsupported: &'a mut BTreeSet<String>,
        events: Vec<Event>,
        expressions: Vec<HirExpression>,
        emitted: Vec<bool>,
    }

    impl ExportHirBuilder<'_, '_> {
        fn push_raw_expr(&mut self, address: u64, ty: TypeFact, text: String) -> ExprId {
            let id = self.expressions.len();
            self.expressions.push(HirExpression {
                address,
                ty,
                kind: ExpressionKind::Constant { value: 1 },
                format_override: Some(text),
            });
            id
        }

        fn bool_pred(&mut self, address: u64, text: String) -> Predicate {
            let id = self.push_raw_expr(address, TypeFact::Concrete(TypeKind::Bool), text);
            Predicate {
                expression: id,
                comparison: None,
                tree: None,
            }
        }

        fn true_pred(&mut self, address: u64) -> Predicate {
            let id = self.expressions.len();
            self.expressions.push(HirExpression {
                address,
                ty: TypeFact::Concrete(TypeKind::Bool),
                kind: ExpressionKind::Constant { value: 1 },
                format_override: None,
            });
            Predicate {
                expression: id,
                comparison: None,
                tree: None,
            }
        }

        fn emit_stmt(&mut self, address: u64, indent: usize, text: String, line_kind: LineKind) {
            self.events.push(Event::new(
                address,
                indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: HirInstruction {
                        op: Op::Nop,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: Some(text),
                        needs_review: false,
                        line_kind,
                    },
                }),
            ));
        }

        fn emit_jump(&mut self, address: u64, indent: usize, bid: usize) {
            self.events.push(Event::new(
                address,
                indent,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(bid),
                }),
            ));
        }

        fn resolve_cbranch_targets(&self, block: &ZirBlock, insn: &ZirInsn) -> (usize, usize) {
            let target = insn.inputs.get(1).map_or(0, |v| v.offset);
            let taken = self
                .ctx
                .block_addr_to_id
                .get(&target)
                .copied()
                .or_else(|| {
                    block.successors.iter().copied().find(|&s| {
                        self.zir
                            .blocks
                            .get(s)
                            .is_some_and(|b| b.start_address == target)
                    })
                })
                .or_else(|| block.successors.get(1).copied())
                .unwrap_or(block.id);
            let fallthrough = block
                .successors
                .iter()
                .copied()
                .find(|&s| s != taken)
                .unwrap_or(taken);
            (taken, fallthrough)
        }

        fn emit_switch(&mut self, addr: u64, indent: usize, sw: &Switch) {
            let sel_text = self.ctx.read_signed(&sw.selector);
            let sel_id = self.push_raw_expr(addr, TypeFact::Unknown, sel_text);
            self.events.push(Event::new(
                addr,
                indent,
                EventKind::Open(Region::Switch {
                    selector: sel_id,
                    bounds: sw.bounds.clone(),
                }),
            ));
            let mut has_explicit_default = false;
            for (&target_va, cases) in &sw.targets {
                let bid = self
                    .ctx
                    .block_addr_to_id
                    .get(&target_va)
                    .copied()
                    .or_else(|| {
                        self.zir
                            .blocks
                            .iter()
                            .find(|b| b.start_address == target_va)
                            .map(|b| b.id)
                    });
                let Some(bid) = bid else {
                    continue;
                };
                let is_def = target_va == sw.bounds.out_of_range_target && sw.has_default;
                if is_def {
                    has_explicit_default = true;
                }
                self.events.push(Event::new(
                    addr,
                    indent + 1,
                    EventKind::Open(Region::Case {
                        values: cases.clone(),
                        target: target_va,
                        is_default: is_def,
                    }),
                ));
                self.emit_jump(addr, indent + 2, bid);
                self.events
                    .push(Event::new(addr, indent + 1, EventKind::Close(None)));
            }
            if !has_explicit_default {
                self.events.push(Event::new(
                    addr,
                    indent + 1,
                    EventKind::Open(Region::Case {
                        values: Vec::new(),
                        target: sw.bounds.out_of_range_target,
                        is_default: true,
                    }),
                ));
                if let Some(dbid) = self
                    .ctx
                    .block_addr_to_id
                    .get(&sw.bounds.out_of_range_target)
                    .copied()
                {
                    self.emit_jump(addr, indent + 2, dbid);
                } else {
                    self.emit_stmt(
                        addr,
                        indent + 2,
                        self.ctx.default_empty_return_stmt().to_owned(),
                        LineKind::Control,
                    );
                }
                self.events
                    .push(Event::new(addr, indent + 1, EventKind::Close(None)));
            }
            self.events
                .push(Event::new(addr, indent, EventKind::Close(None)));
        }

        fn emit_target_or_jump(
            &mut self,
            addr: u64,
            indent: usize,
            target: usize,
            stops: &[bool],
            active_loops: &[bool],
            depth: usize,
        ) {
            if !self.emitted[target] && !stops[target] && depth < 128 {
                self.emit_seq(target, indent, stops, active_loops, depth + 1);
            } else {
                self.emit_jump(addr, indent, target);
            }
        }

        fn emit_seq(
            &mut self,
            start: usize,
            indent: usize,
            stops: &[bool],
            active_loops: &[bool],
            depth: usize,
        ) {
            let mut cur = start;
            loop {
                if cur >= self.zir.blocks.len() || self.emitted[cur] || stops[cur] {
                    self.emit_jump(
                        self.zir
                            .blocks
                            .get(cur)
                            .map_or(self.ctx.prep.address, |b| b.start_address),
                        indent,
                        cur,
                    );
                    return;
                }

                // If `cur` starts a natural loop that isn't active yet, wrap it in `while (1)`.
                if !active_loops[cur]
                    && let Some(loop_set) = self.loop_bodies.get(&cur)
                {
                    let loop_addr = self.zir.blocks[cur].start_address;
                    let mut inner_stops = stops.to_vec();
                    for (b, stop) in inner_stops.iter_mut().enumerate() {
                        if !loop_set.contains(&b) {
                            *stop = true;
                        }
                    }
                    let mut next_loops = active_loops.to_vec();
                    next_loops[cur] = true;
                    let true_p = self.true_pred(loop_addr);
                    self.events.push(Event::new(
                        loop_addr,
                        indent,
                        EventKind::Open(Region::While { test: true_p }),
                    ));
                    self.emit_seq(cur, indent + 1, &inner_stops, &next_loops, depth + 1);
                    for &b in self.rpo {
                        if loop_set.contains(&b) && !self.emitted[b] && !inner_stops[b] {
                            self.emit_seq(b, indent + 1, &inner_stops, &next_loops, depth + 1);
                        }
                    }
                    self.events
                        .push(Event::new(loop_addr, indent, EventKind::Close(None)));

                    return;
                }

                self.emitted[cur] = true;
                let block = &self.zir.blocks[cur];
                self.events.push(Event::new(
                    block.start_address,
                    indent,
                    EventKind::Statement(StatementKind::Label { block: cur }),
                ));

                enum BlockEnd {
                    Terminated,
                    Fallthrough(usize),
                    CBranch {
                        addr: u64,
                        cond: String,
                        taken: usize,
                        fallthrough: usize,
                    },
                    Switch(u64, Switch),
                }

                let mut end = BlockEnd::Terminated;
                let mut explicit_term = false;
                for insn in &block.insns {
                    match insn.op {
                        Op::Branch => {
                            let target = insn.inputs.first().map_or(0, |v| v.offset);
                            if let Some(&bid) = self.ctx.block_addr_to_id.get(&target) {
                                end = BlockEnd::Fallthrough(bid);
                            } else if let Some(stmt) = emit_zir_insn_c(
                                self.ctx,
                                self.zir,
                                block,
                                insn,
                                self.used_imports,
                                self.unresolved_imports,
                                self.helpers_used,
                                self.unsupported,
                            ) {
                                self.emit_stmt(insn.address, indent, stmt, LineKind::Control);
                                end = BlockEnd::Terminated;
                            }
                            explicit_term = true;
                        }
                        Op::CBranch => {
                            let cond = insn
                                .inputs
                                .first()
                                .map_or_else(|| "0ULL".into(), |v| self.ctx.read_scalar(v, false));
                            let (taken, fallthrough) = self.resolve_cbranch_targets(block, insn);
                            if taken == fallthrough {
                                end = BlockEnd::Fallthrough(taken);
                            } else {
                                end = BlockEnd::CBranch {
                                    addr: insn.address,
                                    cond,
                                    taken,
                                    fallthrough,
                                };
                            }
                            explicit_term = true;
                        }
                        Op::BranchInd => {
                            if let Some(sw) = self.ctx.prep.switches.get(&insn.address) {
                                end = BlockEnd::Switch(insn.address, sw.clone());
                            } else {
                                self.unsupported.insert(format!(
                                    "unresolved_jump_indirect_0x{:X}",
                                    insn.address
                                ));
                                self.emit_stmt(
                                    insn.address,
                                    indent,
                                    self.ctx.default_empty_return_stmt().to_owned(),
                                    LineKind::Control,
                                );
                                end = BlockEnd::Terminated;
                            }
                            explicit_term = true;
                        }
                        _ => {
                            if let Some(stmt) = emit_zir_insn_c(
                                self.ctx,
                                self.zir,
                                block,
                                insn,
                                self.used_imports,
                                self.unresolved_imports,
                                self.helpers_used,
                                self.unsupported,
                            ) {
                                let is_ctrl = matches!(insn.op, Op::Return | Op::X86InvalidOpcode)
                                    || (insn.op == Op::CallOther
                                        && insn.note.as_deref()
                                            == Some("pcodeop:wasm_unreachable"));
                                let kind = if is_ctrl {
                                    explicit_term = true;
                                    end = BlockEnd::Terminated;
                                    LineKind::Control
                                } else {
                                    LineKind::Statement
                                };
                                self.emit_stmt(insn.address, indent, stmt, kind);
                            }
                        }
                    }
                }
                if !explicit_term {
                    if let Some(&next_bid) = block.successors.first() {
                        end = BlockEnd::Fallthrough(next_bid);
                    } else {
                        self.emit_stmt(
                            block.start_address,
                            indent,
                            self.ctx.default_empty_return_stmt().to_owned(),
                            LineKind::Control,
                        );
                        end = BlockEnd::Terminated;
                    }
                }

                match end {
                    BlockEnd::Terminated => return,
                    BlockEnd::Switch(addr, sw) => {
                        self.emit_switch(addr, indent, &sw);
                        return;
                    }
                    BlockEnd::Fallthrough(next) => {
                        if self.emitted[next] || stops[next] {
                            self.emit_jump(block.start_address, indent, next);
                            return;
                        }
                        cur = next;
                    }
                    BlockEnd::CBranch {
                        addr,
                        cond,
                        taken,
                        fallthrough,
                    } => {
                        let m = self.ipdom[cur];
                        let can_taken = !self.emitted[taken]
                            && !stops[taken]
                            && m != Some(taken)
                            && self.dom.dominates(cur, taken);
                        let can_fall = !self.emitted[fallthrough]
                            && !stops[fallthrough]
                            && m != Some(fallthrough)
                            && self.dom.dominates(cur, fallthrough);
                        let can_merge = m.is_some_and(|mid| !self.emitted[mid] && !stops[mid]);

                        if (can_taken && can_fall && depth < 96)
                            || (can_taken && !can_fall && depth < 96)
                            || (!can_taken && can_fall && depth < 96)
                        {
                            let mut sub_stops = stops.to_vec();
                            if let Some(mid) = m {
                                sub_stops[mid] = true;
                            }
                            if can_taken && can_fall {
                                // Both arms dominated by branch: emit if { then } else { else }, then merge.
                                sub_stops[fallthrough] = true;
                                let pred = self.bool_pred(addr, format!("({cond}) != 0ULL"));
                                self.events.push(Event::new(
                                    addr,
                                    indent,
                                    EventKind::Open(Region::If { test: pred }),
                                ));
                                self.emit_seq(
                                    taken,
                                    indent + 1,
                                    &sub_stops,
                                    active_loops,
                                    depth + 1,
                                );
                                self.events.push(Event::new(addr, indent, EventKind::Else));
                                let mut else_stops = stops.to_vec();
                                if let Some(mid) = m {
                                    else_stops[mid] = true;
                                }
                                self.emit_seq(
                                    fallthrough,
                                    indent + 1,
                                    &else_stops,
                                    active_loops,
                                    depth + 1,
                                );
                                self.events
                                    .push(Event::new(addr, indent, EventKind::Close(None)));
                                if let Some(mid) = m
                                    && can_merge
                                    && !self.emitted[mid]
                                    && !stops[mid]
                                {
                                    cur = mid;
                                    continue;
                                }
                                return;
                            } else if can_taken {
                                // One-sided then + direct continuation to fallthrough (avoid else).
                                if !self.emitted[fallthrough] && !stops[fallthrough] {
                                    sub_stops[fallthrough] = true;
                                    let pred = self.bool_pred(addr, format!("({cond}) != 0ULL"));
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Open(Region::If { test: pred }),
                                    ));
                                    self.emit_seq(
                                        taken,
                                        indent + 1,
                                        &sub_stops,
                                        active_loops,
                                        depth + 1,
                                    );
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Close(None),
                                    ));
                                    cur = fallthrough;
                                    continue;
                                } else {
                                    // Early-exit guard: invert check -> jump out, continue in `taken`.
                                    let pred = self.bool_pred(addr, format!("({cond}) == 0ULL"));
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Statement(StatementKind::ConditionalJump {
                                            test: pred,
                                            jump: Jump::Block(fallthrough),
                                        }),
                                    ));
                                    cur = taken;
                                    continue;
                                }
                            } else {
                                // Symmetric: only fallthrough is exclusively dominated.
                                if !self.emitted[taken] && !stops[taken] {
                                    sub_stops[taken] = true;
                                    let pred = self.bool_pred(addr, format!("({cond}) == 0ULL"));
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Open(Region::If { test: pred }),
                                    ));
                                    self.emit_seq(
                                        fallthrough,
                                        indent + 1,
                                        &sub_stops,
                                        active_loops,
                                        depth + 1,
                                    );
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Close(None),
                                    ));
                                    cur = taken;
                                    continue;
                                } else {
                                    let pred = self.bool_pred(addr, format!("({cond}) != 0ULL"));
                                    self.events.push(Event::new(
                                        addr,
                                        indent,
                                        EventKind::Statement(StatementKind::ConditionalJump {
                                            test: pred,
                                            jump: Jump::Block(taken),
                                        }),
                                    ));
                                    cur = fallthrough;
                                    continue;
                                }
                            }
                        }

                        // General / post-dominator merge: ConditionalJump + fallthrough or Jump.
                        let pred = self.bool_pred(addr, format!("({cond}) != 0ULL"));
                        self.events.push(Event::new(
                            addr,
                            indent,
                            EventKind::Statement(StatementKind::ConditionalJump {
                                test: pred,
                                jump: Jump::Block(taken),
                            }),
                        ));
                        self.emit_target_or_jump(
                            addr,
                            indent,
                            fallthrough,
                            stops,
                            active_loops,
                            depth,
                        );
                        return;
                    }
                }
            }
        }
    }

    let mut builder = ExportHirBuilder {
        ctx,
        zir,
        rpo: &rpo,
        dom: &dom,
        ipdom: &ipdom,
        loop_bodies: &loop_bodies,
        used_imports,
        unresolved_imports,
        helpers_used,
        unsupported,
        events: Vec::new(),
        expressions: Vec::new(),
        emitted: vec![false; n],
    };

    let empty_stops = vec![false; n];
    let empty_loops = vec![false; n];
    builder.emit_seq(zir.entry, 0, &empty_stops, &empty_loops, 0);
    // Guarantee every reachable block is emitted even after switches or stopped loops.
    for &bid in &rpo {
        if !builder.emitted[bid] {
            builder.emit_seq(bid, 0, &empty_stops, &empty_loops, 0);
        }
    }

    let invert_pred = |exprs: &mut Vec<HirExpression>, addr: u64, pred: Predicate| -> Predicate {
        if pred.tree.is_none()
            && pred.comparison.is_none()
            && let Some(e) = exprs.get(pred.expression)
            && e.format_override.is_none()
            && let ExpressionKind::LogicalNot { operand } = e.kind
        {
            return Predicate {
                expression: operand,
                comparison: None,
                tree: None,
            };
        }
        let inner = pred.expression;
        let not_id = exprs.len();
        exprs.push(HirExpression {
            address: addr,
            ty: TypeFact::Concrete(TypeKind::Bool),
            kind: ExpressionKind::LogicalNot { operand: inner },
            format_override: None,
        });
        Predicate {
            expression: not_id,
            comparison: None,
            tree: None,
        }
    };

    const EXPORT_MAX_HEAVY_CLEANUP_EVENTS: usize = 4_000;
    cleanup_control_flow_bounded(
        &mut builder.events,
        &mut builder.expressions,
        true,
        None,
        None,
        EXPORT_MAX_HEAVY_CLEANUP_EVENTS,
        invert_pred,
    );

    let hir = HirFunction::from_events(
        ctx.prep.name.clone(),
        ctx.prep.address,
        builder.events,
        builder.expressions,
    )
    .ok()?;
    Some(render_hir_plain(&hir, CEmitMode::CompilableExport))
}

pub(super) fn is_sp_reg_offset(arch: Architecture, offset: u64) -> bool {
    let sp_name = match arch {
        Architecture::Arm64 => "sp",
        Architecture::X86_64 => "rsp",
        Architecture::X86 => "esp",
        Architecture::TriCore => "a10",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r1",
        Architecture::Rh850 => "r3",
        _ => "sp",
    };
    VarNode::reg(sp_name, 8).offset == offset
}

pub(super) fn is_fp_reg_offset(arch: Architecture, offset: u64) -> bool {
    let names: &[&str] = match arch {
        Architecture::X86_64 => &["rbp"],
        Architecture::X86 => &["ebp", "bp"],
        Architecture::Arm64 => &["fp", "x29"],
        Architecture::Arm => &["r11", "fp"],
        Architecture::Mips32 | Architecture::Mips64 => &["s8", "fp", "r30"],
        _ => &[],
    };
    names.iter().any(|n| VarNode::reg(*n, 8).offset == offset)
}

/// `%fs`/`%gs`/`tpidr_el0` base registers materialise to a synthetic TLS block.
pub(super) fn is_tls_base_reg_offset(offset: u64) -> bool {
    VarNode::reg("fs_base", 8).offset == offset
        || VarNode::reg("gs_base", 8).offset == offset
        || VarNode::reg("tpidr_el0", 8).offset == offset
}

pub(super) fn build_param_init_map(
    prep: &PreparedSsaFunction,
    meta: &ExportedFuncMeta,
    is_wasm: bool,
) -> BTreeMap<(Space, u64), usize> {
    let mut map = BTreeMap::new();
    let arch = prep.zir.architecture;
    if is_wasm {
        for i in 0..meta.gp_arity {
            let vr = VarNode::reg(format!("r{i}"), 8);
            map.insert((Space::Register, vr.offset), i);
            let vl = VarNode::reg(format!("l{i}"), 8);
            map.insert((Space::Register, vl.offset), i);
        }
        return map;
    }
    for (i, reg) in prep.param_regs.iter().take(meta.gp_arity).enumerate() {
        let canon = canonical_reg(arch, reg);
        let v = VarNode::reg(canon, 8);
        map.insert((Space::Register, v.offset), i);
    }
    for (i, reg) in prep.float_param_regs.iter().take(meta.fp_arity).enumerate() {
        let canon = canonical_reg(arch, reg);
        let v = VarNode::reg(canon, 8);
        map.insert((Space::Register, v.offset), meta.gp_arity + i);
    }
    if meta.has_sret_x8 {
        let v = VarNode::reg("x8", 8);
        map.insert((Space::Register, v.offset), meta.gp_arity + meta.fp_arity);
    }
    map
}

pub(super) struct FuncEmitCtx<'a> {
    pub(super) analysis: &'a Analysis,
    pub(super) prep: &'a PreparedSsaFunction,
    pub(super) func_metas: &'a BTreeMap<u64, ExportedFuncMeta>,
    pub(super) arenas: &'a [DataArena],
    pub(super) is_wasm: bool,
    pub(super) ptr_bytes: u64,
    pub(super) frame_base: i64,
    pub(super) has_stack: bool,
    pub(super) locals: &'a BTreeMap<LocalKey, String>,
    pub(super) block_addr_to_id: &'a BTreeMap<u64, usize>,
    pub(super) bare_registers: Option<&'a bare_metal::Registers>,
}

impl<'a> FuncEmitCtx<'a> {
    pub(super) fn returns_void(&self) -> bool {
        self.func_metas
            .get(&self.prep.address)
            .is_some_and(|m| m.returns_void)
    }

    pub(super) fn default_empty_return_stmt(&self) -> &'static str {
        if self.returns_void() {
            return "return;";
        }
        if self.prep.zir.architecture == Architecture::Arm64 {
            let x0_off = VarNode::reg("x0", 8).offset;
            let has_x0_param = self.locals.contains_key(&LocalKey {
                space: Space::Register,
                offset: x0_off,
                version: 0,
                is_vec128: false,
            }) && self
                .func_metas
                .get(&self.prep.address)
                .is_some_and(|m| m.gp_arity > 0);
            let x0_written = self.prep.zir.blocks.iter().flat_map(|b| &b.insns).any(|i| {
                i.output.as_ref().is_some_and(|o| {
                    o.space == Space::Register
                        && o.name
                            .as_deref()
                            .is_some_and(|n| canonical_reg(Architecture::Arm64, n) == "x0")
                })
            });
            if has_x0_param && !x0_written {
                return "return hoz_r_x0_0;";
            }
        }
        "return 0ULL;"
    }

    pub(super) fn var_name(&self, v: &VarNode) -> String {
        let key = LocalKey {
            space: v.space,
            offset: v.offset,
            version: v.version,
            is_vec128: v.size == 16,
        };
        if let Some(name) = self.locals.get(&key) {
            return name.clone();
        }
        let alt_key = LocalKey {
            space: v.space,
            offset: v.offset,
            version: v.version,
            is_vec128: !key.is_vec128,
        };
        if let Some(name) = self.locals.get(&alt_key) {
            if key.is_vec128 {
                return format!("hoz_u128_from_u64({name})");
            }
            return format!("hoz_u128_to_u64({name})");
        }
        "0ULL".to_owned()
    }

    pub(super) fn stack_addr_expr(&self, v: &VarNode) -> String {
        if self.bare_registers.is_some() {
            return format!("(uint32_t)(entry_sp + 0x{:X}u)", v.offset as u32);
        }
        let off = (v.offset as i64).saturating_sub(self.frame_base);
        if off >= 0 {
            format!("(uint64_t)(uintptr_t)(hoz_stack + {off}ULL)")
        } else {
            "(uint64_t)(uintptr_t)(hoz_stack)".to_owned()
        }
    }

    pub(super) fn read_scalar(&self, v: &VarNode, allow_ptr_resolve: bool) -> String {
        if let Some(registers) = self.bare_registers {
            return registers.read(self, v);
        }
        match v.space {
            Space::Constant => {
                if allow_ptr_resolve
                    && !self.is_wasm
                    && v.size == self.ptr_bytes as u16
                    && v.offset >= 0x1000
                {
                    if let Some(meta) = self.func_metas.get(&v.offset) {
                        return format!("(uint64_t)(uintptr_t)(&{})", meta.c_name);
                    }
                    if let Some((aid, off)) = find_arena(self.arenas, v.offset) {
                        return format!("(uint64_t)(uintptr_t)(hoz_arena_{aid} + 0x{off:X}ULL)");
                    }
                }
                let masked = mask_to_size(v.offset, v.size);
                format!("0x{masked:X}ULL")
            }
            Space::Stack => self.stack_addr_expr(v),
            Space::Register | Space::Temp => {
                let key = LocalKey {
                    space: v.space,
                    offset: v.offset,
                    version: v.version,
                    is_vec128: false,
                };
                let expr = if let Some(name) = self.locals.get(&key) {
                    name.clone()
                } else {
                    let vkey = LocalKey {
                        is_vec128: true,
                        ..key
                    };
                    if let Some(name) = self.locals.get(&vkey) {
                        format!("hoz_u128_to_u64({name})")
                    } else {
                        "0ULL".to_owned()
                    }
                };
                mask_expr(v.size, &expr)
            }
            Space::Ram => format!("0x{:X}ULL", v.offset),
        }
    }

    pub(super) fn read_vec128(&self, v: &VarNode) -> String {
        match v.space {
            Space::Constant => format!("hoz_u128_from_u64(0x{:X}ULL)", v.offset),
            Space::Stack => format!("hoz_u128_from_u64({})", self.stack_addr_expr(v)),
            Space::Register | Space::Temp => {
                let vkey = LocalKey {
                    space: v.space,
                    offset: v.offset,
                    version: v.version,
                    is_vec128: true,
                };
                if let Some(name) = self.locals.get(&vkey) {
                    name.clone()
                } else {
                    format!("hoz_u128_from_u64({})", self.read_scalar(v, false))
                }
            }
            Space::Ram => "hoz_u128_zero()".to_owned(),
        }
    }

    pub(super) fn read_signed(&self, v: &VarNode) -> String {
        let raw = self.read_scalar(v, false);
        if self.bare_registers.is_some() {
            return format!("hoz_sign_extend({raw}, {}u)", v.size * 8);
        }
        match v.size {
            1 => format!("(int64_t)(int8_t)(uint8_t)({raw})"),
            2 => format!("(int64_t)(int16_t)(uint16_t)({raw})"),
            4 => format!("(int64_t)(int32_t)(uint32_t)({raw})"),
            _ => format!("(int64_t)({raw})"),
        }
    }

    pub(super) fn write_scalar(&self, dst: &VarNode, expr: &str) -> String {
        if dst.space == Space::Constant {
            return format!("(void)({expr});");
        }
        if let Some(registers) = self.bare_registers {
            return registers.write(self, dst, expr);
        }
        let lhs = self.var_name(dst);
        if dst.size == 16 {
            format!("{lhs} = hoz_u128_from_u64({expr});")
        } else {
            format!("{lhs} = {};", mask_expr(dst.size, expr))
        }
    }

    pub(super) fn write_vec128(&self, dst: &VarNode, expr: &str) -> String {
        if dst.space == Space::Constant {
            return format!("(void)({expr});");
        }
        let lhs = self.var_name(dst);
        format!("{lhs} = {expr};")
    }
}

pub(super) fn mask_to_size(val: u64, size: u16) -> u64 {
    match size {
        1 => val & 0xff,
        2 => val & 0xffff,
        4 => val & 0xffff_ffff,
        _ => val,
    }
}

pub(super) fn mask_expr(size: u16, expr: &str) -> String {
    match size {
        1 => format!("(uint64_t)(uint8_t)({expr})"),
        2 => format!("(uint64_t)(uint16_t)({expr})"),
        4 => format!("(uint64_t)(uint32_t)({expr})"),
        _ => expr.to_owned(),
    }
}

pub(super) fn bit_width(size: u16) -> u16 {
    match size {
        1 => 8,
        2 => 16,
        4 => 32,
        _ => 64,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_zir_insn_c(
    ctx: &FuncEmitCtx<'_>,
    zir: &ZirFunction,
    block: &ZirBlock,
    insn: &ZirInsn,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let out = insn.output.as_ref();
    let rs = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, true))
            .unwrap_or_else(|| "0ULL".to_owned())
    };
    let rs_noptr = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, false))
            .unwrap_or_else(|| "0ULL".to_owned())
    };

    match insn.op {
        Op::Nop | Op::Phi => None,
        Op::Clobber => {
            let dst = out?;
            if dst.space == Space::Constant {
                None
            } else if dst.size == 16 {
                Some(format!("{} = hoz_u128_zero();", ctx.var_name(dst)))
            } else {
                Some(ctx.write_scalar(dst, "0ULL"))
            }
        }
        Op::Copy => {
            let dst = out?;
            let src = insn.inputs.first()?;
            if dst.space == Space::Constant {
                None
            } else if dst.size == 16 {
                Some(format!("{} = {};", ctx.var_name(dst), ctx.read_vec128(src)))
            } else {
                let expr = if insn.note.as_deref() == Some("addr_of") && src.space == Space::Stack {
                    ctx.stack_addr_expr(src)
                } else {
                    ctx.read_scalar(src, true)
                };
                Some(ctx.write_scalar(dst, &expr))
            }
        }
        Op::ZExt => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &ctx.read_scalar(src, true)))
        }
        Op::SExt => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &format!("(uint64_t)({})", ctx.read_signed(src))))
        }
        Op::Trunc => {
            let dst = out?;
            let src = insn.inputs.first()?;
            Some(ctx.write_scalar(dst, &ctx.read_scalar(src, false)))
        }
        Op::Load => {
            let dst = out?;
            let ptr = insn.inputs.first()?;
            let addr_expr = if ctx.is_wasm {
                format!(
                    "(uintptr_t)(hoz_wasm_mem0 + (uint32_t)({}))",
                    ctx.read_scalar(ptr, false)
                )
            } else {
                format!("(uintptr_t)({})", ctx.read_scalar(ptr, true))
            };
            if dst.size == 16 {
                helpers_used.insert("hoz_load_u128".into());
                if dst.space == Space::Constant {
                    Some(format!("(void)hoz_load_u128({addr_expr});"))
                } else {
                    Some(format!(
                        "{} = hoz_load_u128({addr_expr});",
                        ctx.var_name(dst)
                    ))
                }
            } else {
                let bits = bit_width(dst.size);
                helpers_used.insert(format!("hoz_load_u{bits}"));
                Some(ctx.write_scalar(dst, &format!("hoz_load_u{bits}({addr_expr})")))
            }
        }
        Op::Store => {
            let ptr = insn.inputs.first()?;
            let val = insn.inputs.get(1)?;
            let addr_expr = if ctx.is_wasm {
                format!(
                    "(uintptr_t)(hoz_wasm_mem0 + (uint32_t)({}))",
                    ctx.read_scalar(ptr, false)
                )
            } else {
                format!("(uintptr_t)({})", ctx.read_scalar(ptr, true))
            };
            if val.size == 16 {
                helpers_used.insert("hoz_store_u128".into());
                Some(format!(
                    "hoz_store_u128({addr_expr}, {});",
                    ctx.read_vec128(val)
                ))
            } else {
                let bits = bit_width(val.size);
                helpers_used.insert(format!("hoz_store_u{bits}"));
                Some(format!(
                    "hoz_store_u{bits}({addr_expr}, {});",
                    ctx.read_scalar(val, true)
                ))
            }
        }
        Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => {
            let dst = out?;
            let sym = match insn.op {
                Op::Add => "+",
                Op::Sub => "-",
                Op::Mul => "*",
                Op::And => "&",
                Op::Or => "|",
                Op::Xor => "^",
                _ => unreachable!(),
            };
            let (l, r) = if matches!(insn.op, Op::Add | Op::Sub) {
                (rs(0), rs(1))
            } else {
                (rs_noptr(0), rs_noptr(1))
            };
            Some(ctx.write_scalar(dst, &format!("({l}) {sym} ({r})")))
        }
        Op::UDiv | Op::SDiv | Op::URem | Op::SRem | Op::Shl | Op::LShr | Op::AShr => {
            let dst = out?;
            let w = bit_width(dst.size.max(insn.inputs.first().map_or(8, |v| v.size)));
            let helper = match insn.op {
                Op::UDiv => format!("hoz_udiv{w}"),
                Op::SDiv => format!("hoz_sdiv{w}"),
                Op::URem => format!("hoz_urem{w}"),
                Op::SRem => format!("hoz_srem{w}"),
                Op::Shl => format!("hoz_shl{w}"),
                Op::LShr => format!("hoz_lshr{w}"),
                Op::AShr => format!("hoz_ashr{w}"),
                _ => unreachable!(),
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::UMulH | Op::SMulH => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = if insn.op == Op::UMulH {
                format!("hoz_umulh_u{w}")
            } else {
                format!("hoz_smulh_i{w}")
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::UAddCarry => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_carry_out_u{w}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::InsertBits => {
            let dst = out?;
            let width_bits = insn.inputs.get(1).map_or(32, |v| u32::from(v.size) * 8);
            helpers_used.insert("hoz_insert_bits".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_insert_bits({}, {}, {}, {width_bits}u)",
                    rs_noptr(0),
                    rs_noptr(1),
                    rs_noptr(2)
                ),
            ))
        }
        Op::Neg => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("(uint64_t)(-(int64_t)({}))", rs_noptr(0))))
        }
        Op::Not => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("~({})", rs_noptr(0))))
        }
        Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
            let dst = out?;
            let lhs = insn.inputs.first()?;
            let rhs = insn.inputs.get(1)?;
            let w = lhs.size.max(rhs.size);
            let expr = match insn.op {
                Op::Eq => format!("(uint64_t)({} == {})", rs(0), rs(1)),
                Op::Ne => format!("(uint64_t)({} != {})", rs(0), rs(1)),
                Op::ULt => format!(
                    "(uint64_t)({} < {})",
                    mask_expr(w, &rs_noptr(0)),
                    mask_expr(w, &rs_noptr(1))
                ),
                Op::ULe => format!(
                    "(uint64_t)({} <= {})",
                    mask_expr(w, &rs_noptr(0)),
                    mask_expr(w, &rs_noptr(1))
                ),
                Op::SLt => {
                    let mut l = lhs.clone();
                    let mut r = rhs.clone();
                    l.size = w;
                    r.size = w;
                    format!(
                        "(uint64_t)({} < {})",
                        ctx.read_signed(&l),
                        ctx.read_signed(&r)
                    )
                }
                Op::SLe => {
                    let mut l = lhs.clone();
                    let mut r = rhs.clone();
                    l.size = w;
                    r.size = w;
                    format!(
                        "(uint64_t)({} <= {})",
                        ctx.read_signed(&l),
                        ctx.read_signed(&r)
                    )
                }
                _ => unreachable!(),
            };
            Some(ctx.write_scalar(dst, &expr))
        }
        Op::Select => {
            let dst = out?;
            if dst.size == 16 {
                let a = insn
                    .inputs
                    .get(1)
                    .map(|v| ctx.read_vec128(v))
                    .unwrap_or_else(|| "hoz_u128_zero()".into());
                let b = insn
                    .inputs
                    .get(2)
                    .map(|v| ctx.read_vec128(v))
                    .unwrap_or_else(|| "hoz_u128_zero()".into());
                if dst.space == Space::Constant {
                    Some("/* discard */".to_owned())
                } else {
                    Some(format!(
                        "{} = (({}) != 0ULL) ? ({a}) : ({b});",
                        ctx.var_name(dst),
                        rs_noptr(0)
                    ))
                }
            } else {
                Some(ctx.write_scalar(
                    dst,
                    &format!("(({}) != 0ULL) ? ({}) : ({})", rs_noptr(0), rs(1), rs(2)),
                ))
            }
        }
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
            let dst = out?;
            let bits = if dst.size <= 4 { 32 } else { 64 };
            let op_name = match insn.op {
                Op::FAdd => "fadd",
                Op::FSub => "fsub",
                Op::FMul => "fmul",
                Op::FDiv => "fdiv",
                _ => unreachable!(),
            };
            let helper = format!("hoz_{op_name}{bits}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({}, {})", rs_noptr(0), rs_noptr(1))))
        }
        Op::FCmp => {
            let dst = out?;
            let bits = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                32
            } else {
                64
            };
            let code = match insn.note.as_deref().unwrap_or("==") {
                "==" => 0,
                "!=" => 1,
                "<" => 2,
                "<=" => 3,
                ">" => 4,
                ">=" => 5,
                "unordered" => 6,
                "ordered" => 7,
                _ => 0,
            };
            let helper = format!("hoz_fcmp{bits}");
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(
                dst,
                &format!("{helper}({}, {}, {code})", rs_noptr(0), rs_noptr(1)),
            ))
        }
        Op::IntToFloat => {
            let dst = out?;
            let fbits = if dst.size <= 4 { 32 } else { 64 };
            let src = insn.inputs.first()?;
            let sbits = bit_width(src.size);
            let helper = if insn.note.as_deref() == Some("unsigned") {
                format!("hoz_u2f{fbits}")
            } else {
                format!("hoz_i2f{fbits}")
            };
            helpers_used.insert(helper.clone());
            let arg = if insn.note.as_deref() == Some("unsigned") {
                mask_expr(src.size, &rs_noptr(0))
            } else {
                let mut s = src.clone();
                s.size = sbits / 8;
                format!("(uint64_t)({})", ctx.read_signed(&s))
            };
            Some(ctx.write_scalar(dst, &format!("{helper}({arg})")))
        }
        Op::FloatToInt => {
            let dst = out?;
            let sbits = if insn.inputs.first().is_some_and(|v| v.size <= 4) {
                32
            } else {
                64
            };
            let helper = if insn.note.as_deref() == Some("unsigned") {
                format!("hoz_f2u{sbits}")
            } else {
                format!("hoz_f2i{sbits}")
            };
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::Arm64Flags(kind) => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_{}", kind.name());
            helpers_used.insert(helper.clone());
            let expr = if insn.inputs.len() >= 2 {
                format!("{helper}({}, {}, {w})", rs_noptr(0), rs_noptr(1))
            } else {
                format!("{helper}(0ULL, 0ULL, {w})")
            };
            Some(ctx.write_scalar(dst, &expr))
        }
        Op::Arm64Condition(cond) => {
            let dst = out?;
            let helper = format!("hoz_arm64_{}", cond.suffix());
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::X86Flags(kind) => {
            let dst = out?;
            let w = bit_width(insn.inputs.first().map_or(8, |v| v.size));
            let helper = format!("hoz_{}", kind.name());
            helpers_used.insert(helper.clone());
            let a = rs_noptr(0);
            let b = rs_noptr(1);
            let extra = rs_noptr(2);
            Some(ctx.write_scalar(dst, &format!("{helper}({a}, {b}, {w}, {extra})")))
        }
        Op::X86Condition(cond) => {
            let dst = out?;
            let helper = format!("hoz_x86_{}", cond.suffix());
            helpers_used.insert(helper.clone());
            Some(ctx.write_scalar(dst, &format!("{helper}({})", rs_noptr(0))))
        }
        Op::X86Divide { signed } => {
            let dst = out?;
            let div_bytes = insn.inputs.get(2).map_or(8, |v| v.size);
            let bits = bit_width(div_bytes);
            let prefix = if signed { "idiv" } else { "div" };
            let helper = format!("hoz_x86_{prefix}{bits}");
            helpers_used.insert(helper.clone());
            let call = format!(
                "{helper}({}, {}, {})",
                rs_noptr(0),
                rs_noptr(1),
                rs_noptr(2)
            );
            if dst.size == 16 {
                if dst.space == Space::Constant {
                    Some(format!("(void)({call});"))
                } else {
                    Some(format!("{} = {call};", ctx.var_name(dst)))
                }
            } else {
                Some(ctx.write_scalar(dst, &call))
            }
        }
        Op::X86InvalidOpcode | Op::X86Breakpoint => Some("__builtin_trap();".to_owned()),
        Op::X86Direction(_) | Op::X86String { .. } => {
            unsupported.insert(format!("{:?}", insn.op));
            Some("/* x86 string/direction op */".to_owned())
        }
        Op::Vector(vop) => {
            let dst = out?;
            let vname = vop.name();
            let helper = format!("hoz_{vname}");
            helpers_used.insert(helper.clone());
            let args: Vec<String> = insn
                .inputs
                .iter()
                .enumerate()
                .map(|(slot_idx, v)| {
                    let expects_vec = if vname.starts_with("vector_splat_") {
                        false
                    } else if vname.starts_with("vector_set_") {
                        slot_idx == 0
                    } else {
                        true
                    };
                    if expects_vec || v.size == 16 {
                        ctx.read_vec128(v)
                    } else {
                        ctx.read_scalar(v, false)
                    }
                })
                .collect();
            let call = format!("{helper}({})", args.join(", "));
            if dst.size == 16 {
                if dst.space == Space::Constant {
                    Some(format!("(void)({call});"))
                } else {
                    Some(format!("{} = {call};", ctx.var_name(dst)))
                }
            } else if vname.starts_with("vector_get_") || vname.starts_with("vector_movemask_") {
                Some(ctx.write_scalar(dst, &call))
            } else {
                Some(ctx.write_scalar(dst, &format!("hoz_u128_to_u64({call})")))
            }
        }
        Op::Call => emit_call_c(
            ctx,
            insn,
            used_imports,
            unresolved_imports,
            helpers_used,
            unsupported,
        ),
        Op::CallInd => {
            let raw_args: Vec<String> = (1..insn.inputs.len()).map(&rs).collect();
            let target_expr = rs(0);
            let call_expr = if ctx.is_wasm
                && let Some(rest) = insn.note.as_deref().and_then(|n| {
                    n.strip_prefix("wasm_call_indirect:")
                        .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                }) {
                let parts: Vec<usize> = rest.split(':').filter_map(|p| p.parse().ok()).collect();
                let tbl = parts.first().copied().unwrap_or(0);
                let arity = parts.get(2).copied().unwrap_or(raw_args.len());
                let mut padded = raw_args;
                padded.resize(arity, "0ULL".to_owned());
                let ptr_ty = if arity == 0 {
                    "uint64_t (*)(void)".to_owned()
                } else {
                    let ps = vec!["uint64_t"; arity].join(", ");
                    format!("uint64_t (*)({ps})")
                };
                format!(
                    "(({ptr_ty})(uintptr_t)(hoz_wasm_table_{tbl}[(uint32_t)({target_expr})]))({})",
                    padded.join(", ")
                )
            } else {
                let arity = raw_args.len();
                let ptr_ty = if arity == 0 {
                    "uint64_t (*)(void)".to_owned()
                } else {
                    let ps = vec!["uint64_t"; arity].join(", ");
                    format!("uint64_t (*)({ps})")
                };
                format!(
                    "(({ptr_ty})(uintptr_t)({target_expr}))({})",
                    raw_args.join(", ")
                )
            };
            if let Some(dst) = out {
                Some(ctx.write_scalar(dst, &call_expr))
            } else {
                Some(format!("{call_expr};"))
            }
        }
        Op::Branch => {
            let target = insn.inputs.first().map(|v| v.offset)?;
            if let Some(&bid) = ctx.block_addr_to_id.get(&target) {
                Some(format!("goto bb_{bid};"))
            } else if let Some(meta) = ctx.func_metas.get(&target) {
                let args: Vec<String> = (0..meta.gp_arity + meta.fp_arity)
                    .map(|i| format!("0ULL /* tail arg{i} */"))
                    .collect();
                let call = format!("{}({})", meta.c_name, args.join(", "));
                if ctx.returns_void() {
                    Some(format!("{call}; return;"))
                } else if meta.returns_void {
                    Some(format!("{call}; return 0ULL;"))
                } else {
                    Some(format!("return {call};"))
                }
            } else {
                unsupported.insert(format!("branch_external_0x{target:X}"));
                Some(ctx.default_empty_return_stmt().to_owned())
            }
        }
        Op::CBranch => {
            let cond = rs_noptr(0);
            let target = insn.inputs.get(1).map(|v| v.offset)?;
            let taken = ctx
                .block_addr_to_id
                .get(&target)
                .copied()
                .or_else(|| {
                    block
                        .successors
                        .iter()
                        .copied()
                        .find(|&s| zir.blocks.get(s).is_some_and(|b| b.start_address == target))
                })
                .or_else(|| block.successors.get(1).copied())
                .unwrap_or(block.id);
            let fallthrough = block
                .successors
                .iter()
                .copied()
                .find(|&s| s != taken)
                .unwrap_or(taken);
            Some(format!(
                "if (({cond}) != 0ULL) goto bb_{taken}; else goto bb_{fallthrough};"
            ))
        }
        Op::BranchInd => {
            if let Some(sw) = ctx.prep.switches.get(&insn.address) {
                emit_switch_c(ctx, sw, zir)
            } else {
                unsupported.insert(format!("unresolved_jump_indirect_0x{:X}", insn.address));
                Some(ctx.default_empty_return_stmt().to_owned())
            }
        }
        Op::Return => {
            if ctx.returns_void() {
                Some("return;".to_owned())
            } else if let Some(val) = insn.inputs.first() {
                if val.size == 16 {
                    Some(format!("return hoz_u128_to_u64({});", ctx.read_vec128(val)))
                } else {
                    Some(format!("return {};", ctx.read_scalar(val, true)))
                }
            } else {
                Some(ctx.default_empty_return_stmt().to_owned())
            }
        }
        Op::CallOther => emit_call_other_c(ctx, insn, helpers_used, unsupported),
        Op::Atomic(aop) => {
            use zeus_ir::AtomicOp;
            if aop == AtomicOp::Fence {
                return Some("__atomic_thread_fence(__ATOMIC_SEQ_CST);".to_owned());
            }
            let ptr = insn.inputs.first()?;
            let addr_expr = if ctx.is_wasm {
                format!(
                    "(uintptr_t)(hoz_wasm_mem0 + (uint32_t)({}))",
                    ctx.read_scalar(ptr, false)
                )
            } else {
                format!("(uintptr_t)({})", ctx.read_scalar(ptr, true))
            };
            let bytes = match aop {
                AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => out.map_or(8, |d| d.size),
                AtomicOp::CompareExchange => insn
                    .inputs
                    .get(1)
                    .map(|v| v.size)
                    .or_else(|| out.map(|d| d.size))
                    .unwrap_or(8),
                _ => insn
                    .inputs
                    .get(1)
                    .map(|v| v.size)
                    .or_else(|| out.map(|d| d.size))
                    .unwrap_or(8),
            };
            let bits = bit_width(bytes);
            let load_h = format!("hoz_load_u{bits}");
            let store_h = format!("hoz_store_u{bits}");
            match aop {
                AtomicOp::Fence => unreachable!(),
                AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => {
                    let dst = out?;
                    helpers_used.insert(load_h.clone());
                    Some(ctx.write_scalar(dst, &format!("{load_h}({addr_expr})")))
                }
                AtomicOp::StoreRelease => {
                    let val = insn.inputs.get(1)?;
                    helpers_used.insert(store_h.clone());
                    Some(format!(
                        "{store_h}({addr_expr}, {});",
                        ctx.read_scalar(val, true)
                    ))
                }
                AtomicOp::StoreExclusive => {
                    let val = insn.inputs.get(1)?;
                    helpers_used.insert(store_h.clone());
                    let st = format!("{store_h}({addr_expr}, {});", ctx.read_scalar(val, true));
                    Some(match out {
                        Some(dst) => format!("{st} {}", ctx.write_scalar(dst, "0ULL")),
                        None => st,
                    })
                }
                AtomicOp::Exchange
                | AtomicOp::FetchAdd
                | AtomicOp::FetchSub
                | AtomicOp::FetchAnd
                | AtomicOp::FetchOr
                | AtomicOp::FetchXor
                | AtomicOp::FetchMin
                | AtomicOp::FetchMax
                | AtomicOp::FetchUMin
                | AtomicOp::FetchUMax => {
                    let rhs = insn
                        .inputs
                        .get(1)
                        .map(|v| ctx.read_scalar(v, true))
                        .unwrap_or_else(|| "0ULL".to_owned());
                    helpers_used.insert(load_h.clone());
                    helpers_used.insert(store_h.clone());
                    let mask = if bits >= 64 {
                        "UINT64_MAX".to_owned()
                    } else {
                        format!("((1ULL << {bits}) - 1ULL)")
                    };
                    let new_expr = match aop {
                        AtomicOp::Exchange => format!("({rhs})"),
                        AtomicOp::FetchAdd => format!("((_old + (uint64_t)({rhs})) & {mask})"),
                        AtomicOp::FetchSub => format!("((_old - (uint64_t)({rhs})) & {mask})"),
                        AtomicOp::FetchAnd => format!("((_old & (uint64_t)({rhs})) & {mask})"),
                        AtomicOp::FetchOr => format!("((_old | (uint64_t)({rhs})) & {mask})"),
                        AtomicOp::FetchXor => format!("((_old ^ (uint64_t)({rhs})) & {mask})"),
                        AtomicOp::FetchUMin => format!(
                            "((_old < ((uint64_t)({rhs}) & {mask})) ? _old : ((uint64_t)({rhs}) & {mask}))"
                        ),
                        AtomicOp::FetchUMax => format!(
                            "((_old > ((uint64_t)({rhs}) & {mask})) ? _old : ((uint64_t)({rhs}) & {mask}))"
                        ),
                        AtomicOp::FetchMin => format!(
                            "(((int{bits}_t)_old < (int{bits}_t)({rhs})) ? _old : ((uint64_t)({rhs}) & {mask}))"
                        ),
                        AtomicOp::FetchMax => format!(
                            "(((int{bits}_t)_old > (int{bits}_t)({rhs})) ? _old : ((uint64_t)({rhs}) & {mask}))"
                        ),
                        _ => unreachable!(),
                    };
                    let write_dst = out
                        .map(|dst| ctx.write_scalar(dst, "_old"))
                        .unwrap_or_default();
                    Some(format!(
                        "{{ uintptr_t _aptr = {addr_expr}; uint64_t _old = {load_h}(_aptr); {store_h}(_aptr, {new_expr}); {write_dst} }}"
                    ))
                }
                AtomicOp::CompareExchange => {
                    let exp = insn
                        .inputs
                        .get(1)
                        .map(|v| ctx.read_scalar(v, true))
                        .unwrap_or_else(|| "0ULL".to_owned());
                    let des = insn
                        .inputs
                        .get(2)
                        .map(|v| ctx.read_scalar(v, true))
                        .unwrap_or_else(|| "0ULL".to_owned());
                    helpers_used.insert(load_h.clone());
                    helpers_used.insert(store_h.clone());
                    let write_dst = out
                        .map(|dst| ctx.write_scalar(dst, "_old"))
                        .unwrap_or_default();
                    Some(format!(
                        "{{ uintptr_t _aptr = {addr_expr}; uint64_t _old = {load_h}(_aptr); if (_old == (uint{bits}_t)({exp})) {{ {store_h}(_aptr, (uint{bits}_t)({des})); }} {write_dst} }}"
                    ))
                }
            }
        }
        Op::Unimplemented | Op::Opaque => {
            let note = insn.note.clone().unwrap_or_else(|| "unimplemented".into());
            unsupported.insert(note.clone());
            if insn.op == Op::Opaque
                && let Some(dst) = insn.output.as_ref()
                && dst.space != Space::Constant
            {
                let assign = if dst.size == 16 {
                    format!("{} = hoz_u128_zero();", ctx.var_name(dst))
                } else {
                    ctx.write_scalar(dst, "0ULL")
                };
                Some(format!(
                    "{assign} /* opaque: {} */",
                    sanitize_comment(&note)
                ))
            } else {
                Some(format!("/* unimplemented: {} */", sanitize_comment(&note)))
            }
        }
    }
}

pub(super) fn emit_switch_c(
    ctx: &FuncEmitCtx<'_>,
    sw: &Switch,
    zir: &ZirFunction,
) -> Option<String> {
    let sel = ctx.read_signed(&sw.selector);
    let mut s = format!("switch ({sel}) {{\n");
    let mut default_bid: Option<usize> = None;
    for (&target_va, cases) in &sw.targets {
        let Some(&bid) = ctx.block_addr_to_id.get(&target_va).or_else(|| {
            zir.blocks
                .iter()
                .find(|b| b.start_address == target_va)
                .map(|b| &b.id)
        }) else {
            continue;
        };
        if target_va == sw.bounds.out_of_range_target && sw.has_default {
            default_bid = Some(bid);
        }
        for c in cases {
            let _ = writeln!(s, "        case {c}: goto bb_{bid};");
        }
    }
    if let Some(dbid) = default_bid.or_else(|| {
        ctx.block_addr_to_id
            .get(&sw.bounds.out_of_range_target)
            .copied()
    }) {
        let _ = writeln!(s, "        default: goto bb_{dbid};");
    } else {
        let _ = writeln!(s, "        default: {}", ctx.default_empty_return_stmt());
    }
    s.push_str("    }");
    Some(s)
}

pub(super) fn emit_call_c(
    ctx: &FuncEmitCtx<'_>,
    insn: &ZirInsn,
    used_imports: &mut BTreeSet<String>,
    unresolved_imports: &mut BTreeSet<String>,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let target = insn
        .inputs
        .first()
        .filter(|v| v.space == Space::Constant)?
        .offset;
    let out = insn.output.as_ref();
    let args: Vec<String> = insn
        .inputs
        .iter()
        .skip(1)
        .map(|v| ctx.read_scalar(v, true))
        .collect();

    // 1. Direct internal function call
    let meta_call = |meta: &ExportedFuncMeta, args: &[String]| -> String {
        let sret_arg = meta
            .has_sret_x8
            .then(|| args.last().cloned().unwrap_or_else(|| "0ULL".to_owned()));
        let base_expected = meta.gp_arity + meta.fp_arity;
        let mut call_args = if meta.has_sret_x8 && !args.is_empty() {
            args[..args.len() - 1].to_vec()
        } else {
            args.to_vec()
        };
        call_args.resize(base_expected, "0ULL".to_owned());
        call_args.truncate(base_expected);
        if let Some(sret) = sret_arg {
            call_args.push(sret);
        }
        format!("{}({})", meta.c_name, call_args.join(", "))
    };
    if let Some(meta) = ctx.func_metas.get(&target) {
        let call_expr = meta_call(meta, &args);
        if meta.returns_void {
            return Some(format!("{call_expr};"));
        }
        return Some(match out {
            Some(dst) => ctx.write_scalar(dst, &call_expr),
            None => format!("{call_expr};"),
        });
    }

    // 2. Import call
    let raw_name = ctx
        .analysis
        .display_name(target)
        .or_else(|| {
            ctx.analysis
                .layout
                .elf_got_imports
                .get(&target)
                .map(String::as_str)
        })
        .or_else(|| {
            ctx.analysis
                .layout
                .wasm
                .as_deref()
                .and_then(|w| w.import_by_va(target))
                .map(|i| i.name.as_str())
        })
        .map(normalize_import_name)
        .unwrap_or_else(|| format!("sub_{target:X}"));

    if let Some((fmt_idx, is_scanf)) = format_arg_index_for_import(&raw_name) {
        let vararg_specs = ctx.prep.vararg_hints.get(&insn.address);
        let call_expr = emit_variadic_libc_call(
            ctx,
            &raw_name,
            fmt_idx,
            is_scanf,
            &args,
            vararg_specs,
            helpers_used,
        );
        if let Some(expr) = call_expr {
            return Some(match out {
                Some(dst) => ctx.write_scalar(dst, &expr),
                None => format!("{expr};"),
            });
        }
    }

    // 1b. GNU IFUNC slot: the workspace pass labels resolved slots
    // "ifunc_0x{impl:X}". When the implementation lives inside this image,
    // forward to the rehosted implementation instead of emitting a
    // zero-return stub whose result callers dereference (issue #21).
    let ifunc_impl = raw_name
        .strip_prefix("ifunc_0x")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .or_else(|| {
            ctx.analysis
                .layout
                .elf_ifuncs
                .get(&target)
                .copied()
                .and_then(|resolver| {
                    zeus_analysis::workspace::static_decode_ifunc_resolver(ctx.analysis, resolver)
                })
        })
        .filter(|&va| va != target && ctx.func_metas.contains_key(&va));
    if let Some(impl_va) = ifunc_impl
        && let Some(meta) = ctx.func_metas.get(&impl_va)
    {
        let call_expr = meta_call(meta, &args);
        return Some(match out {
            Some(dst) => ctx.write_scalar(dst, &call_expr),
            None => format!("{call_expr};"),
        });
    }

    if raw_name.starts_with("sub_") {
        unsupported.insert(format!("missing_callee_{raw_name}"));
        unresolved_imports.insert(raw_name.clone());
    }
    used_imports.insert(raw_name.clone());
    let imp_ident = format!("hoz_imp_{}", sanitize_c_ident(&raw_name));
    let expected_arity = standard_import_arity(&raw_name).unwrap_or(8);
    let mut imp_args = args;
    imp_args.resize(expected_arity, "0ULL".to_owned());
    imp_args.truncate(expected_arity);
    let call_expr = format!("{imp_ident}({})", imp_args.join(", "));
    Some(match out {
        Some(dst) => ctx.write_scalar(dst, &call_expr),
        None => format!("{call_expr};"),
    })
}

pub(super) fn emit_variadic_libc_call(
    ctx: &FuncEmitCtx<'_>,
    norm: &str,
    fmt_idx: usize,
    is_scanf: bool,
    args: &[String],
    specs: Option<&Vec<VarargKind>>,
    helpers_used: &mut BTreeSet<String>,
) -> Option<String> {
    let get_arg =
        |i: usize| -> String { args.get(i).cloned().unwrap_or_else(|| "0ULL".to_owned()) };
    let fmt_expr = format!("(const char *)(uintptr_t)({})", get_arg(fmt_idx));
    let vararg_start = fmt_idx + 1;
    let vararg_count = specs
        .map(Vec::len)
        .unwrap_or_else(|| args.len().saturating_sub(vararg_start));

    if specs.is_none()
        && vararg_count == 0
        && !is_scanf
        && ctx.has_stack
        && ctx.analysis.layout.format == "Mach-O"
        && ctx.prep.zir.architecture == Architecture::Arm64
    {
        let sp_va = -(i64::try_from(ctx.prep.frame_alloc_bytes).unwrap_or(0));
        let sp0_off = sp_va.saturating_sub(ctx.frame_base).max(0);
        let sp0_expr = format!("(uintptr_t)(hoz_stack + {sp0_off}ULL)");
        match norm {
            "printf" | "__printf_chk" => {
                helpers_used.insert("hoz_darwin_printf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_printf({fmt_expr}, {sp0_expr})"
                ));
            }
            "fprintf" | "__fprintf_chk" => {
                helpers_used.insert("hoz_darwin_fprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_fprintf((FILE *)(uintptr_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0)
                ));
            }
            "sprintf" | "__sprintf_chk" => {
                helpers_used.insert("hoz_darwin_sprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_sprintf((char *)(uintptr_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0)
                ));
            }
            "snprintf" | "__snprintf_chk" => {
                helpers_used.insert("hoz_darwin_snprintf".into());
                return Some(format!(
                    "(uint64_t)(int64_t)hoz_darwin_snprintf((char *)(uintptr_t)({}), (size_t)({}), {fmt_expr}, {sp0_expr})",
                    get_arg(0),
                    get_arg(1)
                ));
            }
            _ => {}
        }
    }

    let mut c_args: Vec<String> = match norm {
        "printf" | "vprintf" => vec![fmt_expr],
        "__printf_chk" => vec![fmt_expr],
        "fprintf" | "fscanf" => {
            vec![format!("(FILE *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "__fprintf_chk" => {
            vec![format!("(FILE *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "sprintf" | "sscanf" => {
            vec![format!("(char *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "__sprintf_chk" => {
            vec![format!("(char *)(uintptr_t)({})", get_arg(0)), fmt_expr]
        }
        "snprintf" | "__snprintf_chk" => vec![
            format!("(char *)(uintptr_t)({})", get_arg(0)),
            format!("(size_t)({})", get_arg(1)),
            fmt_expr,
        ],
        "scanf" => vec![fmt_expr],
        _ => return None,
    };

    for idx in 0..vararg_count {
        let raw = get_arg(vararg_start + idx);
        let cast_arg = if is_scanf {
            format!("(void *)(uintptr_t)({raw})")
        } else {
            match specs.and_then(|s| s.get(idx)) {
                Some(VarargKind::Int32) => format!("(int)(int32_t)(uint32_t)({raw})"),
                Some(VarargKind::UInt32) => format!("(unsigned int)(uint32_t)({raw})"),
                Some(VarargKind::Int64) => format!("(long long)(int64_t)({raw})"),
                Some(VarargKind::UInt64) => format!("(unsigned long long)(uint64_t)({raw})"),
                Some(VarargKind::Double) => {
                    helpers_used.insert("hoz_f64_from_bits".into());
                    format!("hoz_f64_from_bits({raw})")
                }
                Some(VarargKind::CStr) => format!("(const char *)(uintptr_t)({raw})"),
                Some(VarargKind::Ptr) => format!("(void *)(uintptr_t)({raw})"),
                None => format!("(long long)(int64_t)({raw})"),
            }
        };
        c_args.push(cast_arg);
    }

    let c_fn = match norm {
        "__printf_chk" => "printf",
        "__fprintf_chk" => "fprintf",
        "__sprintf_chk" => "sprintf",
        "__snprintf_chk" => "snprintf",
        other => other,
    };
    Some(format!("(uint64_t)(int64_t){c_fn}({})", c_args.join(", ")))
}

pub(super) fn emit_call_other_c(
    ctx: &FuncEmitCtx<'_>,
    insn: &ZirInsn,
    helpers_used: &mut BTreeSet<String>,
    unsupported: &mut BTreeSet<String>,
) -> Option<String> {
    let raw_name = insn
        .note
        .as_deref()
        .and_then(|n| n.strip_prefix("pcodeop:"))
        .or(insn.note.as_deref())
        .unwrap_or("pcodeop");
    let out = insn.output.as_ref();
    let rs = |slot: usize| -> String {
        insn.inputs
            .get(slot)
            .map(|v| ctx.read_scalar(v, false))
            .unwrap_or_else(|| "0ULL".to_owned())
    };
    match raw_name {
        "wasm_unreachable" => Some("__builtin_trap();".to_owned()),
        "wasm_global_get" => {
            let dst = out?;
            Some(ctx.write_scalar(dst, &format!("hoz_wasm_globals[(uint32_t)({})]", rs(0))))
        }
        "wasm_global_set" => Some(format!(
            "hoz_wasm_globals[(uint32_t)({})] = {};",
            rs(0),
            rs(1)
        )),
        "wasm_mem_load" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_mem_load".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_wasm_mem_load((uint32_t)({}), (uint32_t)({}), (uint32_t)({}))",
                    rs(0),
                    rs(1),
                    rs(2)
                ),
            ))
        }
        "wasm_mem_store" => {
            helpers_used.insert("hoz_wasm_mem_store".into());
            Some(format!(
                "hoz_wasm_mem_store((uint32_t)({}), {}, (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3)
            ))
        }
        "wasm_memory_size" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_memory_size".into());
            Some(ctx.write_scalar(dst, &format!("hoz_wasm_memory_size((uint32_t)({}))", rs(0))))
        }
        "wasm_memory_grow" => {
            let dst = out?;
            helpers_used.insert("hoz_wasm_memory_grow".into());
            Some(ctx.write_scalar(
                dst,
                &format!(
                    "hoz_wasm_memory_grow((uint32_t)({}), (uint32_t)({}))",
                    rs(0),
                    rs(1)
                ),
            ))
        }
        "wasm_memory_copy" => {
            helpers_used.insert("hoz_wasm_memory_copy".into());
            Some(format!(
                "hoz_wasm_memory_copy((uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3),
                rs(4)
            ))
        }
        "wasm_memory_fill" => {
            helpers_used.insert("hoz_wasm_memory_fill".into());
            Some(format!(
                "hoz_wasm_memory_fill((uint32_t)({}), (uint32_t)({}), (uint32_t)({}), (uint32_t)({}));",
                rs(0),
                rs(1),
                rs(2),
                rs(3)
            ))
        }
        "wasm_i32_clz" | "lzcount" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_clz{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        "wasm_i64_clz" => {
            let dst = out?;
            helpers_used.insert("hoz_clz64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_clz64({})", rs(0))))
        }
        "wasm_i32_ctz" => {
            let dst = out?;
            helpers_used.insert("hoz_ctz32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_ctz32({})", rs(0))))
        }
        "wasm_i64_ctz" => {
            let dst = out?;
            helpers_used.insert("hoz_ctz64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_ctz64({})", rs(0))))
        }
        "wasm_i32_popcnt" => {
            let dst = out?;
            helpers_used.insert("hoz_popcnt32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_popcnt32({})", rs(0))))
        }
        "wasm_i64_popcnt" => {
            let dst = out?;
            helpers_used.insert("hoz_popcnt64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_popcnt64({})", rs(0))))
        }
        "wasm_i32_rotl" => {
            let dst = out?;
            helpers_used.insert("hoz_rotl32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotl32({}, {})", rs(0), rs(1))))
        }
        "wasm_i32_rotr" => {
            let dst = out?;
            helpers_used.insert("hoz_rotr32".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotr32({}, {})", rs(0), rs(1))))
        }
        "wasm_i64_rotl" => {
            let dst = out?;
            helpers_used.insert("hoz_rotl64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotl64({}, {})", rs(0), rs(1))))
        }
        "wasm_i64_rotr" => {
            let dst = out?;
            helpers_used.insert("hoz_rotr64".into());
            Some(ctx.write_scalar(dst, &format!("hoz_rotr64({}, {})", rs(0), rs(1))))
        }
        "arm_rbit" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_rbit{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        "arm_rev" => {
            let dst = out?;
            let w = bit_width(dst.size);
            let h = format!("hoz_bswap{w}");
            helpers_used.insert(h.clone());
            Some(ctx.write_scalar(dst, &format!("{h}({})", rs(0))))
        }
        other => {
            if let Some(emitted) =
                super::wasm_simd::emit_wasm_call_other(ctx, insn, other, helpers_used)
            {
                return Some(emitted);
            }
            unsupported.insert(other.to_owned());
            if let Some(dst) = out {
                Some(ctx.write_scalar(dst, &format!("0ULL /* {other} */")))
            } else {
                Some(format!(
                    "/* unsupported pcodeop: {} */",
                    sanitize_comment(other)
                ))
            }
        }
    }
}
