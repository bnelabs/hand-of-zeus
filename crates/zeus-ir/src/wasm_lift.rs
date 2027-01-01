#![forbid(unsafe_code)]

use crate::ir::{Op, VarNode, ZirBlock, ZirFunction, ZirInsn};
use zeus_arch::decode::Instruction;
use zeus_core::arch::{Architecture, WasmModuleInfo, WasmValType};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CtrlKind {
    Function,
    Block,
    Loop,
    If,
}

struct CtrlFrame {
    kind: CtrlKind,
    arity_out: usize,
    stack_height: usize,
    start_block: usize,
    else_block: Option<usize>,
    end_block: usize,
    label_vars: Vec<VarNode>,
    in_vals: Vec<VarNode>,
    end_reachable: bool,
}

fn valtype_bytes(vt: WasmValType) -> u16 {
    match vt {
        WasmValType::I64 | WasmValType::F64 => 8,
        WasmValType::V128 => 16,
        _ => 4,
    }
}

fn parse_blocktype(op: &str, wasm: &WasmModuleInfo) -> (Vec<u16>, Vec<u16>) {
    let trimmed = op.trim();
    match trimmed {
        "" | "void" => (Vec::new(), Vec::new()),
        "i32" | "f32" | "funcref" | "externref" => (Vec::new(), vec![4]),
        "i64" | "f64" => (Vec::new(), vec![8]),
        "v128" => (Vec::new(), vec![16]),
        _ => {
            if let Some(rest) = trimmed.strip_prefix("type=")
                && let Ok(tidx) = rest.parse::<u32>()
                && let Some(ft) = wasm.func_type(tidx)
            {
                let p = ft.params.iter().copied().map(valtype_bytes).collect();
                let r = ft.results.iter().copied().map(valtype_bytes).collect();
                return (p, r);
            }
            (Vec::new(), Vec::new())
        }
    }
}

fn parse_memarg_full(operands: &str) -> (u64, u32, u8) {
    let mut offset = 0u64;
    let mut mem = 0u32;
    let mut lane = 0u8;
    for part in operands.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("offset=") {
            offset = rest.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(rest) = p.strip_prefix("mem=") {
            mem = rest.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(rest) = p.strip_prefix("lane=") {
            lane = rest.trim().parse::<u8>().unwrap_or(0);
        }
    }
    (offset, mem, lane)
}

fn parse_call_indirect_args(operands: &str) -> (u32, u32) {
    let mut tidx = 0u32;
    let mut table = 0u32;
    for part in operands.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("type=") {
            tidx = v.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(v) = p.strip_prefix("table=") {
            table = v.trim().parse::<u32>().unwrap_or(0);
        }
    }
    (tidx, table)
}

fn parse_br_table(operands: &str) -> (Vec<usize>, usize) {
    let mut targets = Vec::new();
    let mut default_depth = 0usize;
    for part in operands.split(',') {
        let p = part.trim();
        if let Some(d) = p.strip_prefix("default=") {
            default_depth = d.trim().parse::<usize>().unwrap_or(0);
        } else if !p.is_empty()
            && let Ok(d) = p.parse::<usize>()
        {
            targets.push(d);
        }
    }
    (targets, default_depth)
}

struct LiftCtx {
    blocks: Vec<ZirBlock>,
    cur_block: usize,
    temp_seq: u64,
    stack: Vec<VarNode>,
    ctrl: Vec<CtrlFrame>,
    unreachable: bool,
    local_sizes: Vec<u16>,
    infer_raw_return: bool,
    bool_origins: std::collections::BTreeMap<u64, VarNode>,
}

impl LiftCtx {
    fn alloc_block(&mut self, addr: u64) -> usize {
        let id = self.blocks.len();
        let unique_addr = if self.blocks.iter().any(|b| b.start_address == addr) {
            0xFFFF_9000_0000_0000u64 | (id as u64)
        } else {
            addr
        };
        self.blocks.push(ZirBlock {
            id,
            start_address: unique_addr,
            insns: Vec::new(),
            predecessors: Vec::new(),
            successors: Vec::new(),
        });
        id
    }

    fn alloc_temp(&mut self, size: u16) -> VarNode {
        self.temp_seq += 1;
        VarNode::temp(0x10_0000 + self.temp_seq, size.max(1))
    }

    fn local_var(&self, idx: u32) -> VarNode {
        let sz = self.local_sizes.get(idx as usize).copied().unwrap_or(4);
        VarNode::reg(format!("l{idx}"), sz)
    }

    fn emit(&mut self, insn: ZirInsn) {
        self.blocks[self.cur_block].insns.push(insn);
    }

    fn link(&mut self, from: usize, to: usize) {
        if !self.blocks[from].successors.contains(&to) {
            self.blocks[from].successors.push(to);
        }
    }

    fn pop(&mut self, default_size: u16) -> VarNode {
        self.stack
            .pop()
            .unwrap_or_else(|| VarNode::constant(0, default_size))
    }

    fn coerce(&mut self, addr: u64, val: VarNode, target_size: u16) -> VarNode {
        if val.size == target_size {
            return val;
        }
        let out = self.alloc_temp(target_size);
        let op = if val.size < target_size {
            Op::ZExt
        } else {
            Op::Trunc
        };
        self.emit(ZirInsn {
            address: addr,
            op,
            output: Some(out.clone()),
            inputs: vec![val],
            note: None,
        });
        out
    }

    fn emit_cond_bool(&mut self, addr: u64, val: VarNode) -> VarNode {
        if val.size == 1 {
            return val;
        }
        if val.space == crate::ir::Space::Temp
            && let Some(flag) = self.bool_origins.get(&val.offset)
        {
            return flag.clone();
        }
        let out = self.alloc_temp(1);
        let sz = val.size;
        self.emit(ZirInsn {
            address: addr,
            op: Op::Ne,
            output: Some(out.clone()),
            inputs: vec![val, VarNode::constant(0, sz)],
            note: None,
        });
        out
    }

    fn copy_top_to_labels(&mut self, addr: u64, labels: &[VarNode]) {
        if labels.is_empty() {
            return;
        }
        let n = labels.len();
        let base = self.stack.len().saturating_sub(n);
        let avail = self.stack[base..].to_vec();
        for (i, dst) in labels.iter().enumerate() {
            let src = avail
                .get(i)
                .cloned()
                .unwrap_or_else(|| VarNode::constant(0, dst.size));
            let val = self.coerce(addr, src, dst.size);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst.clone()),
                inputs: vec![val],
                note: None,
            });
        }
    }

    fn pop_to_labels(&mut self, addr: u64, labels: &[VarNode]) {
        self.copy_top_to_labels(addr, labels);
        let keep = self.stack.len().saturating_sub(labels.len());
        self.stack.truncate(keep);
    }

    fn emit_return_values(&mut self, addr: u64, num_results: usize, result_sizes: &[u16]) {
        if num_results == 0 {
            self.emit(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: Vec::new(),
                note: None,
            });
            return;
        }
        let base = self.stack.len().saturating_sub(num_results);
        let vals: Vec<VarNode> = self.stack[base..].to_vec();
        let mut ret_nodes = Vec::with_capacity(num_results);
        for i in 0..num_results {
            let sz = result_sizes.get(i).copied().unwrap_or(4);
            let src = vals
                .get(i)
                .cloned()
                .unwrap_or_else(|| VarNode::constant(0, sz));
            let v = self.coerce(addr, src, sz);
            let reg = VarNode::reg(format!("r{i}"), sz);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(reg.clone()),
                inputs: vec![v],
                note: None,
            });
            ret_nodes.push(reg);
        }
        self.emit(ZirInsn {
            address: addr,
            op: Op::Return,
            output: None,
            inputs: ret_nodes,
            note: Some(format!("wasm_returns:{num_results}")),
        });
    }

    fn emit_function_return(&mut self, addr: u64, result_sizes: &[u16]) {
        if result_sizes.is_empty() && self.infer_raw_return && !self.stack.is_empty() {
            let top_sz = self.stack.last().map_or(4, |v| v.size);
            self.emit_return_values(addr, 1, &[top_sz]);
        } else {
            self.emit_return_values(addr, result_sizes.len(), result_sizes);
        }
    }

    fn emit_branch_to_frame(&mut self, addr: u64, depth: usize, result_sizes: &[u16]) {
        let Some(target_idx) = self.ctrl.len().checked_sub(1 + depth) else {
            return;
        };
        if target_idx == 0 {
            self.emit_function_return(addr, result_sizes);
            return;
        }
        let (target_block, labels) = {
            let frame = &mut self.ctrl[target_idx];
            if frame.kind != CtrlKind::Loop {
                frame.end_reachable = true;
            }
            let b = if frame.kind == CtrlKind::Loop {
                frame.start_block
            } else {
                frame.end_block
            };
            (b, frame.label_vars.clone())
        };
        self.copy_top_to_labels(addr, &labels);
        let target_addr = self.blocks[target_block].start_address;
        self.emit(ZirInsn {
            address: addr,
            op: Op::Branch,
            output: None,
            inputs: vec![VarNode::constant(target_addr, 8)],
            note: None,
        });
        self.link(self.cur_block, target_block);
    }

    fn emit_cmp(&mut self, addr: u64, op: Op, rhs: VarNode, lhs: VarNode, out_bytes: u16) {
        let flag = self.alloc_temp(1);
        self.emit(ZirInsn {
            address: addr,
            op,
            output: Some(flag.clone()),
            inputs: vec![lhs, rhs],
            note: None,
        });
        let zext = self.alloc_temp(out_bytes);
        self.emit(ZirInsn {
            address: addr,
            op: Op::ZExt,
            output: Some(zext.clone()),
            inputs: vec![flag.clone()],
            note: None,
        });
        self.bool_origins.insert(zext.offset, flag);
        self.stack.push(zext);
    }

    fn emit_binop(&mut self, addr: u64, op: Op, sz: u16, note: Option<String>) {
        let rhs_raw = self.pop(sz);
        let lhs_raw = self.pop(sz);
        let rhs = self.coerce(addr, rhs_raw, sz);
        let lhs = self.coerce(addr, lhs_raw, sz);
        let out = self.alloc_temp(sz);
        self.emit(ZirInsn {
            address: addr,
            op,
            output: Some(out.clone()),
            inputs: vec![lhs, rhs],
            note,
        });
        self.stack.push(out);
    }

    fn emit_load_mem(
        &mut self,
        addr: u64,
        offset: u64,
        mem_idx: u32,
        load_bytes: u16,
        target_bytes: u16,
        signed: bool,
    ) {
        let base_raw = self.pop(4);
        let base = self.coerce(addr, base_raw, 8);
        let ea = if offset == 0 {
            base
        } else {
            let sum = self.alloc_temp(8);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(sum.clone()),
                inputs: vec![base, VarNode::constant(offset, 8)],
                note: None,
            });
            sum
        };
        let loaded = self.alloc_temp(load_bytes);
        if mem_idx == 0 {
            self.emit(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![ea],
                note: Some(format!("wasm_mem_bytes:{load_bytes}")),
            });
        } else {
            self.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(loaded.clone()),
                inputs: vec![
                    ea,
                    VarNode::constant(u64::from(load_bytes), 4),
                    VarNode::constant(u64::from(mem_idx), 4),
                ],
                note: Some("pcodeop:wasm_mem_load".into()),
            });
        }
        if load_bytes == target_bytes {
            self.stack.push(loaded);
        } else {
            let ext = self.alloc_temp(target_bytes);
            self.emit(ZirInsn {
                address: addr,
                op: if signed { Op::SExt } else { Op::ZExt },
                output: Some(ext.clone()),
                inputs: vec![loaded],
                note: None,
            });
            self.stack.push(ext);
        }
    }

    fn emit_store_mem(
        &mut self,
        addr: u64,
        offset: u64,
        mem_idx: u32,
        val_bytes: u16,
        mem_bytes: u16,
    ) {
        let val_raw = self.pop(val_bytes);
        let base_raw = self.pop(4);
        let val = self.coerce(addr, val_raw, mem_bytes);
        let base = self.coerce(addr, base_raw, 8);
        let ea = if offset == 0 {
            base
        } else {
            let sum = self.alloc_temp(8);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(sum.clone()),
                inputs: vec![base, VarNode::constant(offset, 8)],
                note: None,
            });
            sum
        };
        if mem_idx == 0 {
            self.emit(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![ea, val],
                note: Some(format!("wasm_mem_bytes:{mem_bytes}")),
            });
        } else {
            self.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![
                    ea,
                    val,
                    VarNode::constant(u64::from(mem_bytes), 4),
                    VarNode::constant(u64::from(mem_idx), 4),
                ],
                note: Some("pcodeop:wasm_mem_store".into()),
            });
        }
    }

    fn emit_call_seq(
        &mut self,
        addr: u64,
        op: Op,
        first_input: VarNode,
        params: &[WasmValType],
        results: &[WasmValType],
        note: String,
    ) {
        let np = params.len();
        let nr = results.len();
        let mut popped = Vec::with_capacity(np);
        for p in params.iter().rev() {
            let raw = self.pop(valtype_bytes(*p));
            popped.push((raw, valtype_bytes(*p)));
        }
        popped.reverse();
        let mut call_inputs = Vec::with_capacity(1 + np);
        call_inputs.push(first_input);
        for (i, (raw, sz)) in popped.into_iter().enumerate() {
            let v = self.coerce(addr, raw, sz);
            let reg = VarNode::reg(format!("r{i}"), sz);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(reg.clone()),
                inputs: vec![v],
                note: None,
            });
            call_inputs.push(reg);
        }
        let call_out = (nr > 0).then(|| VarNode::reg("r0", valtype_bytes(results[0])));
        self.emit(ZirInsn {
            address: addr,
            op,
            output: call_out.clone(),
            inputs: call_inputs,
            note: Some(note),
        });
        for (i, rt) in results.iter().enumerate() {
            let sz = valtype_bytes(*rt);
            let tmp = self.alloc_temp(sz);
            let r_node = VarNode::reg(format!("r{i}"), sz);
            self.emit(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(tmp.clone()),
                inputs: vec![r_node],
                note: None,
            });
            self.stack.push(tmp);
        }
    }
}

pub fn lift_wasm_function(
    name: &str,
    func_va: u64,
    instructions: &[Instruction],
    wasm: &WasmModuleInfo,
) -> ZirFunction {
    let func_info = wasm.func_by_va(func_va);
    let func_type = func_info.and_then(|f| wasm.func_type(f.type_idx));
    let infer_raw_return = func_type.is_none();
    let param_sizes: Vec<u16> = func_type
        .map(|t| t.params.iter().copied().map(valtype_bytes).collect())
        .unwrap_or_default();
    let result_sizes: Vec<u16> = func_type
        .map(|t| t.results.iter().copied().map(valtype_bytes).collect())
        .unwrap_or_default();

    let mut local_sizes = param_sizes.clone();
    if let Some(info) = func_info {
        for &lt in &info.locals {
            local_sizes.push(valtype_bytes(lt));
        }
    }

    let mut ctx = LiftCtx {
        blocks: vec![ZirBlock {
            id: 0,
            start_address: func_va,
            insns: Vec::new(),
            predecessors: Vec::new(),
            successors: Vec::new(),
        }],
        cur_block: 0,
        temp_seq: 0,
        stack: Vec::new(),
        ctrl: Vec::new(),
        unreachable: false,
        local_sizes,
        infer_raw_return,
        bool_origins: std::collections::BTreeMap::new(),
    };

    // Initialize parameters l0..l{P-1} from r0..r{P-1} and zero declared locals
    for (i, &sz) in param_sizes.iter().enumerate() {
        ctx.emit(ZirInsn {
            address: func_va,
            op: Op::Copy,
            output: Some(VarNode::reg(format!("l{i}"), sz)),
            inputs: vec![VarNode::reg(format!("r{i}"), sz)],
            note: None,
        });
    }
    for i in param_sizes.len()..ctx.local_sizes.len() {
        let sz = ctx.local_sizes[i];
        ctx.emit(ZirInsn {
            address: func_va,
            op: Op::Copy,
            output: Some(VarNode::reg(format!("l{i}"), sz)),
            inputs: vec![VarNode::constant(0, sz)],
            note: None,
        });
    }

    let fn_end_block = ctx.alloc_block(0xFFFF_9000_0000_0001);
    let fn_labels: Vec<VarNode> = result_sizes.iter().map(|&sz| ctx.alloc_temp(sz)).collect();
    ctx.ctrl.push(CtrlFrame {
        kind: CtrlKind::Function,
        arity_out: result_sizes.len(),
        stack_height: 0,
        start_block: 0,
        else_block: None,
        end_block: fn_end_block,
        label_vars: fn_labels,
        in_vals: Vec::new(),
        end_reachable: false,
    });

    for insn in instructions {
        let addr = insn.address;
        let m = insn.mnemonic.as_str();
        let ops = insn.operands.as_str();

        // Control frame delimiters ALWAYS update ctrl stack even in unreachable code
        match m {
            "block" | "try_table" => {
                let (p_sz, r_sz) = parse_blocktype(ops, wasm);
                let arity_in = p_sz.len();
                let arity_out = r_sz.len();
                let labels: Vec<VarNode> = r_sz.iter().map(|&sz| ctx.alloc_temp(sz)).collect();
                let end_b = ctx.alloc_block(addr.wrapping_add(u64::from(insn.size)));
                let stack_height = if ctx.unreachable {
                    ctx.stack.len()
                } else {
                    ctx.stack.len().saturating_sub(arity_in)
                };
                ctx.ctrl.push(CtrlFrame {
                    kind: CtrlKind::Block,
                    arity_out,
                    stack_height,
                    start_block: ctx.cur_block,
                    else_block: None,
                    end_block: end_b,
                    label_vars: labels,
                    in_vals: Vec::new(),
                    end_reachable: false,
                });
                continue;
            }
            "loop" => {
                let (p_sz, r_sz) = parse_blocktype(ops, wasm);
                let _arity_in = p_sz.len();
                let arity_out = r_sz.len();
                let labels: Vec<VarNode> = p_sz.iter().map(|&sz| ctx.alloc_temp(sz)).collect();
                let header_b = ctx.alloc_block(addr.wrapping_add(u64::from(insn.size)));
                let end_b = ctx.alloc_block(0xFFFF_9000_0000_0000 | (addr << 4));
                if !ctx.unreachable {
                    ctx.pop_to_labels(addr, &labels);
                    let header_addr = ctx.blocks[header_b].start_address;
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(header_addr, 8)],
                        note: None,
                    });
                    ctx.link(ctx.cur_block, header_b);
                }
                let stack_height = ctx.stack.len();
                ctx.cur_block = header_b;
                ctx.stack.extend(labels.iter().cloned());
                ctx.ctrl.push(CtrlFrame {
                    kind: CtrlKind::Loop,
                    arity_out,
                    stack_height,
                    start_block: header_b,
                    else_block: None,
                    end_block: end_b,
                    label_vars: labels,
                    in_vals: Vec::new(),
                    end_reachable: false,
                });
                continue;
            }
            "if" => {
                let (p_sz, r_sz) = parse_blocktype(ops, wasm);
                let arity_in = p_sz.len();
                let arity_out = r_sz.len();
                let labels: Vec<VarNode> = r_sz.iter().map(|&sz| ctx.alloc_temp(sz)).collect();
                let then_b = ctx.alloc_block(addr.wrapping_add(u64::from(insn.size)));
                let else_b = ctx.alloc_block(0xFFFF_A000_0000_0000 | (addr << 4));
                let end_b = ctx.alloc_block(0xFFFF_B000_0000_0000 | (addr << 4));
                if !ctx.unreachable {
                    let cond_raw = ctx.pop(4);
                    let cond_b = ctx.emit_cond_bool(addr, cond_raw);
                    let then_addr = ctx.blocks[then_b].start_address;
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![cond_b, VarNode::constant(then_addr, 8)],
                        note: None,
                    });
                    // HoZ CFG convention: successors[0] = fallthrough (FALSE), successors[1] = taken (TRUE).
                    ctx.link(ctx.cur_block, else_b);
                    ctx.link(ctx.cur_block, then_b);
                }
                let stack_height = ctx.stack.len().saturating_sub(arity_in);
                let in_vals = if ctx.unreachable {
                    Vec::new()
                } else {
                    ctx.stack[stack_height..].to_vec()
                };
                ctx.cur_block = then_b;
                ctx.ctrl.push(CtrlFrame {
                    kind: CtrlKind::If,
                    arity_out,
                    stack_height,
                    start_block: then_b,
                    else_block: Some(else_b),
                    end_block: end_b,
                    label_vars: labels,
                    in_vals,
                    end_reachable: false,
                });
                continue;
            }
            "else" => {
                if let Some(frame) = ctx.ctrl.last_mut() {
                    let end_b = frame.end_block;
                    let labels = frame.label_vars.clone();
                    let base_h = frame.stack_height;
                    let in_vals = frame.in_vals.clone();
                    let else_b = frame.else_block.take().unwrap_or(end_b);
                    if !ctx.unreachable {
                        frame.end_reachable = true;
                        ctx.pop_to_labels(addr, &labels);
                        let end_addr = ctx.blocks[end_b].start_address;
                        ctx.emit(ZirInsn {
                            address: addr,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(end_addr, 8)],
                            note: None,
                        });
                        ctx.link(ctx.cur_block, end_b);
                    }
                    ctx.stack.truncate(base_h);
                    ctx.stack.extend(in_vals);
                    ctx.cur_block = else_b;
                    ctx.unreachable = false;
                }
                continue;
            }
            "end" => {
                if let Some(mut frame) = ctx.ctrl.pop() {
                    let end_b = frame.end_block;
                    if !ctx.unreachable {
                        frame.end_reachable = true;
                        if frame.kind == CtrlKind::Function {
                            ctx.emit_function_return(addr, &result_sizes);
                        } else if frame.kind == CtrlKind::Loop {
                            let end_addr = ctx.blocks[end_b].start_address;
                            ctx.emit(ZirInsn {
                                address: addr,
                                op: Op::Branch,
                                output: None,
                                inputs: vec![VarNode::constant(end_addr, 8)],
                                note: None,
                            });
                            ctx.link(ctx.cur_block, end_b);
                        } else {
                            ctx.pop_to_labels(addr, &frame.label_vars);
                            let end_addr = ctx.blocks[end_b].start_address;
                            ctx.emit(ZirInsn {
                                address: addr,
                                op: Op::Branch,
                                output: None,
                                inputs: vec![VarNode::constant(end_addr, 8)],
                                note: None,
                            });
                            ctx.link(ctx.cur_block, end_b);
                        }
                    }
                    if frame.kind == CtrlKind::If
                        && let Some(else_b) = frame.else_block.take()
                    {
                        // Else-less `if`: `else` edge simply falls into `end_b`
                        let prev_b = ctx.cur_block;
                        ctx.cur_block = else_b;
                        let end_addr = ctx.blocks[end_b].start_address;
                        ctx.emit(ZirInsn {
                            address: addr,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(end_addr, 8)],
                            note: None,
                        });
                        ctx.link(else_b, end_b);
                        ctx.cur_block = prev_b;
                        frame.end_reachable = true;
                    }
                    if frame.kind == CtrlKind::Function {
                        break;
                    }
                    ctx.cur_block = end_b;
                    if frame.kind == CtrlKind::Loop {
                        if !frame.end_reachable {
                            ctx.stack.truncate(frame.stack_height);
                            for _ in 0..frame.arity_out {
                                ctx.stack.push(VarNode::constant(0, 4));
                            }
                        }
                    } else {
                        ctx.stack.truncate(frame.stack_height);
                        ctx.stack.extend(frame.label_vars.iter().cloned());
                    }
                    ctx.unreachable = !frame.end_reachable;
                }
                continue;
            }
            _ => {}
        }

        if ctx.unreachable {
            continue;
        }

        match m {
            "nop" => {}
            "unreachable" => {
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: Vec::new(),
                    note: Some("pcodeop:wasm_unreachable".into()),
                });
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: Vec::new(),
                    note: None,
                });
                ctx.unreachable = true;
            }
            "return" => {
                ctx.emit_function_return(addr, &result_sizes);
                ctx.unreachable = true;
            }
            "br" => {
                let depth = ops.trim().parse::<usize>().unwrap_or(0);
                ctx.emit_branch_to_frame(addr, depth, &result_sizes);
                ctx.unreachable = true;
            }
            "br_if" => {
                let depth = ops.trim().parse::<usize>().unwrap_or(0);
                let cond_raw = ctx.pop(4);
                let cond_b = ctx.emit_cond_bool(addr, cond_raw);
                let taken_b = ctx.alloc_block(0xFFFF_C000_0000_0000 | (addr << 4));
                let fall_b = ctx.alloc_block(addr.wrapping_add(u64::from(insn.size)));
                let taken_addr = ctx.blocks[taken_b].start_address;
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![cond_b, VarNode::constant(taken_addr, 8)],
                    note: None,
                });
                // HoZ CFG convention: successors[0] = fallthrough (FALSE), successors[1] = taken (TRUE).
                ctx.link(ctx.cur_block, fall_b);
                ctx.link(ctx.cur_block, taken_b);
                ctx.cur_block = taken_b;
                ctx.emit_branch_to_frame(addr, depth, &result_sizes);
                ctx.cur_block = fall_b;
            }
            "br_table" => {
                let (targets, default_depth) = parse_br_table(ops);
                let idx_raw = ctx.pop(4);
                let idx = ctx.coerce(addr, idx_raw, 4);
                for (i, d) in targets.into_iter().enumerate() {
                    let cmp = ctx.alloc_temp(1);
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(cmp.clone()),
                        inputs: vec![idx.clone(), VarNode::constant(i as u64, 4)],
                        note: None,
                    });
                    let case_b = ctx.alloc_block(0xFFFF_D000_0000_0000 | (addr << 8) | (i as u64));
                    let next_b = ctx.alloc_block(0xFFFF_E000_0000_0000 | (addr << 8) | (i as u64));
                    let case_addr = ctx.blocks[case_b].start_address;
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![cmp, VarNode::constant(case_addr, 8)],
                        note: None,
                    });
                    // HoZ CFG convention: successors[0] = fallthrough (FALSE), successors[1] = taken (TRUE).
                    ctx.link(ctx.cur_block, next_b);
                    ctx.link(ctx.cur_block, case_b);
                    ctx.cur_block = case_b;
                    ctx.emit_branch_to_frame(addr, d, &result_sizes);
                    ctx.cur_block = next_b;
                }
                ctx.emit_branch_to_frame(addr, default_depth, &result_sizes);
                ctx.unreachable = true;
            }
            "call" => {
                let fidx = ops.trim().parse::<u32>().unwrap_or(0);
                let tgt_va = wasm.func_va(fidx).unwrap_or(0);
                let ft = wasm.func_type_idx(fidx).and_then(|t| wasm.func_type(t));
                let params = ft.map_or(&[][..], |t| &t.params[..]);
                let results = ft.map_or(&[][..], |t| &t.results[..]);
                let note = format!("wasm_call:{}:{}:{}", fidx, params.len(), results.len());
                ctx.emit_call_seq(
                    addr,
                    Op::Call,
                    VarNode::constant(tgt_va, 8),
                    params,
                    results,
                    note,
                );
            }
            "call_indirect" => {
                let (type_idx, table_idx) = parse_call_indirect_args(ops);
                let slot_raw = ctx.pop(4);
                let slot = ctx.coerce(addr, slot_raw, 4);
                let ft = wasm.func_type(type_idx);
                let params = ft.map_or(&[][..], |t| &t.params[..]);
                let results = ft.map_or(&[][..], |t| &t.results[..]);
                let note = format!(
                    "wasm_call_indirect:{}:{}:{}:{}",
                    table_idx,
                    type_idx,
                    params.len(),
                    results.len()
                );
                ctx.emit_call_seq(addr, Op::CallInd, slot, params, results, note);
            }
            "return_call" => {
                let fidx = ops.trim().parse::<u32>().unwrap_or(0);
                let tgt_va = wasm.func_va(fidx).unwrap_or(0);
                let ft = wasm.func_type_idx(fidx).and_then(|t| wasm.func_type(t));
                let params = ft.map_or(&[][..], |t| &t.params[..]);
                let results = ft.map_or(&[][..], |t| &t.results[..]);
                let note = format!(
                    "wasm_return_call:{}:{}:{}",
                    fidx,
                    params.len(),
                    results.len()
                );
                ctx.emit_call_seq(
                    addr,
                    Op::Call,
                    VarNode::constant(tgt_va, 8),
                    params,
                    results,
                    note,
                );
                ctx.emit_function_return(addr, &result_sizes);
                ctx.unreachable = true;
            }
            "return_call_indirect" => {
                let (type_idx, table_idx) = parse_call_indirect_args(ops);
                let slot_raw = ctx.pop(4);
                let slot = ctx.coerce(addr, slot_raw, 4);
                let ft = wasm.func_type(type_idx);
                let params = ft.map_or(&[][..], |t| &t.params[..]);
                let results = ft.map_or(&[][..], |t| &t.results[..]);
                let note = format!(
                    "wasm_return_call_indirect:{}:{}:{}:{}",
                    table_idx,
                    type_idx,
                    params.len(),
                    results.len()
                );
                ctx.emit_call_seq(addr, Op::CallInd, slot, params, results, note);
                ctx.emit_function_return(addr, &result_sizes);
                ctx.unreachable = true;
            }
            "throw" | "throw_ref" => {
                let inputs = if m == "throw" {
                    let tag = ops.trim().parse::<u64>().unwrap_or(0);
                    vec![VarNode::constant(tag, 4)]
                } else {
                    vec![ctx.pop(4)]
                };
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs,
                    note: Some(format!("pcodeop:wasm_{m}")),
                });
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: Vec::new(),
                    note: None,
                });
                ctx.unreachable = true;
            }
            "drop" => {
                let _ = ctx.pop(4);
            }
            "select" => {
                let cond_raw = ctx.pop(4);
                let val2 = ctx.pop(4);
                let val1 = ctx.pop(val2.size);
                let sz = val1.size.max(val2.size);
                let v1 = ctx.coerce(addr, val1, sz);
                let v2 = ctx.coerce(addr, val2, sz);
                let cbool = ctx.emit_cond_bool(addr, cond_raw);
                let out = ctx.alloc_temp(sz);
                if sz > 8 {
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: Some(out.clone()),
                        inputs: vec![cbool, v1, v2],
                        note: Some("pcodeop:wasm_v128_select".into()),
                    });
                } else {
                    ctx.emit(ZirInsn {
                        address: addr,
                        op: Op::Select,
                        output: Some(out.clone()),
                        inputs: vec![cbool, v1, v2],
                        note: None,
                    });
                }
                ctx.stack.push(out);
            }
            "local.get" => {
                let idx = ops.trim().parse::<u32>().unwrap_or(0);
                let lv = ctx.local_var(idx);
                let tmp = ctx.alloc_temp(lv.size);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(tmp.clone()),
                    inputs: vec![lv],
                    note: None,
                });
                ctx.stack.push(tmp);
            }
            "local.set" => {
                let idx = ops.trim().parse::<u32>().unwrap_or(0);
                let lv = ctx.local_var(idx);
                let v = ctx.pop(lv.size);
                let val = ctx.coerce(addr, v, lv.size);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(lv),
                    inputs: vec![val],
                    note: None,
                });
            }
            "local.tee" => {
                let idx = ops.trim().parse::<u32>().unwrap_or(0);
                let lv = ctx.local_var(idx);
                let v = ctx.pop(lv.size);
                let val = ctx.coerce(addr, v, lv.size);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(lv),
                    inputs: vec![val.clone()],
                    note: None,
                });
                ctx.stack.push(val);
            }
            "global.get" => {
                let idx = ops.trim().parse::<u32>().unwrap_or(0);
                let sz = wasm
                    .globals
                    .get(idx as usize)
                    .map_or(4, |g| valtype_bytes(g.val_type));
                let out = ctx.alloc_temp(sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: vec![VarNode::constant(u64::from(idx), 4)],
                    note: Some("pcodeop:wasm_global_get".into()),
                });
                ctx.stack.push(out);
            }
            "global.set" => {
                let idx = ops.trim().parse::<u32>().unwrap_or(0);
                let sz = wasm
                    .globals
                    .get(idx as usize)
                    .map_or(4, |g| valtype_bytes(g.val_type));
                let raw = ctx.pop(sz);
                let val = ctx.coerce(addr, raw, sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![VarNode::constant(u64::from(idx), 4), val],
                    note: Some("pcodeop:wasm_global_set".into()),
                });
            }
            "i32.load" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 4, 4, false);
            }
            "i64.load" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 8, 8, false);
            }
            "f32.load" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 4, 4, false);
            }
            "f64.load" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 8, 8, false);
            }
            "i32.load8_s" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 1, 4, true);
            }
            "i32.load8_u" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 1, 4, false);
            }
            "i32.load16_s" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 2, 4, true);
            }
            "i32.load16_u" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 2, 4, false);
            }
            "i64.load8_s" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 1, 8, true);
            }
            "i64.load8_u" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 1, 8, false);
            }
            "i64.load16_s" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 2, 8, true);
            }
            "i64.load16_u" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 2, 8, false);
            }
            "i64.load32_s" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 4, 8, true);
            }
            "i64.load32_u" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_load_mem(addr, off, mem, 4, 8, false);
            }
            "i32.store" | "f32.store" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 4, 4);
            }
            "i64.store" | "f64.store" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 8, 8);
            }
            "i32.store8" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 4, 1);
            }
            "i32.store16" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 4, 2);
            }
            "i64.store8" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 8, 1);
            }
            "i64.store16" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 8, 2);
            }
            "i64.store32" => {
                let (off, mem, _) = parse_memarg_full(ops);
                ctx.emit_store_mem(addr, off, mem, 8, 4);
            }
            "memory.size" => {
                let out = ctx.alloc_temp(4);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: Vec::new(),
                    note: Some("pcodeop:wasm_memory_size".into()),
                });
                ctx.stack.push(out);
            }
            "memory.grow" => {
                let pages = ctx.pop(4);
                let out = ctx.alloc_temp(4);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: vec![pages],
                    note: Some("pcodeop:wasm_memory_grow".into()),
                });
                ctx.stack.push(out);
            }
            "memory.copy" | "memory.fill" => {
                let n = ctx.pop(4);
                let src_or_val = ctx.pop(4);
                let dst = ctx.pop(4);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![dst, src_or_val, n],
                    note: Some(format!("pcodeop:wasm_{}", m.replace('.', "_"))),
                });
            }
            "i32.const" => {
                let v = ops.trim().parse::<i32>().unwrap_or(0) as u32;
                ctx.stack.push(VarNode::constant(u64::from(v), 4));
            }
            "i64.const" => {
                let v = ops.trim().parse::<i64>().unwrap_or(0) as u64;
                ctx.stack.push(VarNode::constant(v, 8));
            }
            "f32.const" => {
                let v = ops
                    .trim()
                    .strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .unwrap_or(0);
                ctx.stack.push(VarNode::constant(v, 4));
            }
            "f64.const" => {
                let v = ops
                    .trim()
                    .strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .unwrap_or(0);
                ctx.stack.push(VarNode::constant(v, 8));
            }
            "i32.eqz" => {
                let raw = ctx.pop(4);
                let v = ctx.coerce(addr, raw, 4);
                ctx.emit_cmp(addr, Op::Eq, VarNode::constant(0, 4), v, 4);
            }
            "i64.eqz" => {
                let raw = ctx.pop(8);
                let v = ctx.coerce(addr, raw, 8);
                ctx.emit_cmp(addr, Op::Eq, VarNode::constant(0, 8), v, 4);
            }
            "i32.eq" | "i32.ne" | "i32.lt_u" | "i32.lt_s" | "i32.le_u" | "i32.le_s"
            | "i32.gt_u" | "i32.gt_s" | "i32.ge_u" | "i32.ge_s" => {
                let rhs_raw = ctx.pop(4);
                let lhs_raw = ctx.pop(4);
                let rhs = ctx.coerce(addr, rhs_raw, 4);
                let lhs = ctx.coerce(addr, lhs_raw, 4);
                match m {
                    "i32.eq" => ctx.emit_cmp(addr, Op::Eq, rhs, lhs, 4),
                    "i32.ne" => ctx.emit_cmp(addr, Op::Ne, rhs, lhs, 4),
                    "i32.lt_u" => ctx.emit_cmp(addr, Op::ULt, rhs, lhs, 4),
                    "i32.lt_s" => ctx.emit_cmp(addr, Op::SLt, rhs, lhs, 4),
                    "i32.le_u" => ctx.emit_cmp(addr, Op::ULe, rhs, lhs, 4),
                    "i32.le_s" => ctx.emit_cmp(addr, Op::SLe, rhs, lhs, 4),
                    "i32.gt_u" => ctx.emit_cmp(addr, Op::ULt, lhs, rhs, 4),
                    "i32.gt_s" => ctx.emit_cmp(addr, Op::SLt, lhs, rhs, 4),
                    "i32.ge_u" => ctx.emit_cmp(addr, Op::ULe, lhs, rhs, 4),
                    _ => ctx.emit_cmp(addr, Op::SLe, lhs, rhs, 4),
                }
            }
            "i64.eq" | "i64.ne" | "i64.lt_u" | "i64.lt_s" | "i64.le_u" | "i64.le_s"
            | "i64.gt_u" | "i64.gt_s" | "i64.ge_u" | "i64.ge_s" => {
                let rhs_raw = ctx.pop(8);
                let lhs_raw = ctx.pop(8);
                let rhs = ctx.coerce(addr, rhs_raw, 8);
                let lhs = ctx.coerce(addr, lhs_raw, 8);
                match m {
                    "i64.eq" => ctx.emit_cmp(addr, Op::Eq, rhs, lhs, 4),
                    "i64.ne" => ctx.emit_cmp(addr, Op::Ne, rhs, lhs, 4),
                    "i64.lt_u" => ctx.emit_cmp(addr, Op::ULt, rhs, lhs, 4),
                    "i64.lt_s" => ctx.emit_cmp(addr, Op::SLt, rhs, lhs, 4),
                    "i64.le_u" => ctx.emit_cmp(addr, Op::ULe, rhs, lhs, 4),
                    "i64.le_s" => ctx.emit_cmp(addr, Op::SLe, rhs, lhs, 4),
                    "i64.gt_u" => ctx.emit_cmp(addr, Op::ULt, lhs, rhs, 4),
                    "i64.gt_s" => ctx.emit_cmp(addr, Op::SLt, lhs, rhs, 4),
                    "i64.ge_u" => ctx.emit_cmp(addr, Op::ULe, lhs, rhs, 4),
                    _ => ctx.emit_cmp(addr, Op::SLe, lhs, rhs, 4),
                }
            }
            "i32.add" => ctx.emit_binop(addr, Op::Add, 4, None),
            "i32.sub" => ctx.emit_binop(addr, Op::Sub, 4, None),
            "i32.mul" => ctx.emit_binop(addr, Op::Mul, 4, None),
            "i32.div_s" => ctx.emit_binop(addr, Op::SDiv, 4, Some("wasm_div".into())),
            "i32.div_u" => ctx.emit_binop(addr, Op::UDiv, 4, Some("wasm_div".into())),
            "i32.rem_s" => ctx.emit_binop(addr, Op::SRem, 4, Some("wasm_rem".into())),
            "i32.rem_u" => ctx.emit_binop(addr, Op::URem, 4, Some("wasm_rem".into())),
            "i32.and" => ctx.emit_binop(addr, Op::And, 4, None),
            "i32.or" => ctx.emit_binop(addr, Op::Or, 4, None),
            "i32.xor" => ctx.emit_binop(addr, Op::Xor, 4, None),
            "i32.shl" => ctx.emit_binop(addr, Op::Shl, 4, None),
            "i32.shr_s" => ctx.emit_binop(addr, Op::AShr, 4, None),
            "i32.shr_u" => ctx.emit_binop(addr, Op::LShr, 4, None),
            "i64.add" => ctx.emit_binop(addr, Op::Add, 8, None),
            "i64.sub" => ctx.emit_binop(addr, Op::Sub, 8, None),
            "i64.mul" => ctx.emit_binop(addr, Op::Mul, 8, None),
            "i64.div_s" => ctx.emit_binop(addr, Op::SDiv, 8, Some("wasm_div".into())),
            "i64.div_u" => ctx.emit_binop(addr, Op::UDiv, 8, Some("wasm_div".into())),
            "i64.rem_s" => ctx.emit_binop(addr, Op::SRem, 8, Some("wasm_rem".into())),
            "i64.rem_u" => ctx.emit_binop(addr, Op::URem, 8, Some("wasm_rem".into())),
            "i64.and" => ctx.emit_binop(addr, Op::And, 8, None),
            "i64.or" => ctx.emit_binop(addr, Op::Or, 8, None),
            "i64.xor" => ctx.emit_binop(addr, Op::Xor, 8, None),
            "i64.shl" => ctx.emit_binop(addr, Op::Shl, 8, None),
            "i64.shr_s" => ctx.emit_binop(addr, Op::AShr, 8, None),
            "i64.shr_u" => ctx.emit_binop(addr, Op::LShr, 8, None),
            "f32.add" => ctx.emit_binop(addr, Op::FAdd, 4, None),
            "f32.sub" => ctx.emit_binop(addr, Op::FSub, 4, None),
            "f32.mul" => ctx.emit_binop(addr, Op::FMul, 4, None),
            "f32.div" => ctx.emit_binop(addr, Op::FDiv, 4, None),
            "f64.add" => ctx.emit_binop(addr, Op::FAdd, 8, None),
            "f64.sub" => ctx.emit_binop(addr, Op::FSub, 8, None),
            "f64.mul" => ctx.emit_binop(addr, Op::FMul, 8, None),
            "f64.div" => ctx.emit_binop(addr, Op::FDiv, 8, None),
            "i32.wrap_i64" => {
                let raw = ctx.pop(8);
                let wrapped = ctx.coerce(addr, raw, 4);
                ctx.stack.push(wrapped);
            }
            "i64.extend_i32_u" => {
                let raw = ctx.pop(4);
                let v = ctx.coerce(addr, raw, 4);
                let out = ctx.alloc_temp(8);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(out.clone()),
                    inputs: vec![v],
                    note: None,
                });
                ctx.stack.push(out);
            }
            "i64.extend_i32_s" => {
                let raw = ctx.pop(4);
                let v = ctx.coerce(addr, raw, 4);
                let out = ctx.alloc_temp(8);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(out.clone()),
                    inputs: vec![v],
                    note: None,
                });
                ctx.stack.push(out);
            }
            "i32.extend8_s" | "i32.extend16_s" | "i64.extend8_s" | "i64.extend16_s"
            | "i64.extend32_s" => {
                let (src_w, sub_w) = if m.starts_with("i32") {
                    (4, if m.contains("8") { 1 } else { 2 })
                } else {
                    (
                        8,
                        if m.contains("8") {
                            1
                        } else if m.contains("16") {
                            2
                        } else {
                            4
                        },
                    )
                };
                let raw = ctx.pop(src_w);
                let trunc = ctx.coerce(addr, raw, sub_w);
                let out = ctx.alloc_temp(src_w);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(out.clone()),
                    inputs: vec![trunc],
                    note: None,
                });
                ctx.stack.push(out);
            }
            "i32.reinterpret_f32"
            | "f32.reinterpret_i32"
            | "i64.reinterpret_f64"
            | "f64.reinterpret_i64" => {
                let sz = if m.contains("64") { 8 } else { 4 };
                let note = match m {
                    "i32.reinterpret_f32" => "pcodeop:float_to_bits",
                    "f32.reinterpret_i32" => "pcodeop:float_from_bits",
                    "i64.reinterpret_f64" => "pcodeop:double_to_bits",
                    _ => "pcodeop:double_from_bits",
                };
                let src = ctx.pop(sz);
                let out = ctx.alloc_temp(sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: vec![src],
                    note: Some(note.into()),
                });
                ctx.stack.push(out);
            }
            "f32.convert_i32_s" | "f32.convert_i32_u" | "f32.convert_i64_s"
            | "f32.convert_i64_u" | "f64.convert_i32_s" | "f64.convert_i32_u"
            | "f64.convert_i64_s" | "f64.convert_i64_u" => {
                let src_sz = if m.contains("i64") { 8 } else { 4 };
                let dst_sz = if m.starts_with("f64") { 8 } else { 4 };
                let src = ctx.pop(src_sz);
                let out = ctx.alloc_temp(dst_sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::IntToFloat,
                    output: Some(out.clone()),
                    inputs: vec![src],
                    note: m.ends_with("_u").then(|| "unsigned".into()),
                });
                ctx.stack.push(out);
            }
            "i32.trunc_f32_s" | "i32.trunc_f32_u" | "i32.trunc_f64_s" | "i32.trunc_f64_u"
            | "i64.trunc_f32_s" | "i64.trunc_f32_u" | "i64.trunc_f64_s" | "i64.trunc_f64_u" => {
                let src_sz = if m.contains("f64") { 8 } else { 4 };
                let dst_sz = if m.starts_with("i64") { 8 } else { 4 };
                let src = ctx.pop(src_sz);
                let out = ctx.alloc_temp(dst_sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::FloatToInt,
                    output: Some(out.clone()),
                    inputs: vec![src],
                    note: m.ends_with("_u").then(|| "unsigned".into()),
                });
                ctx.stack.push(out);
            }
            "i32.clz"
            | "i32.ctz"
            | "i32.popcnt"
            | "i64.clz"
            | "i64.ctz"
            | "i64.popcnt"
            | "f32.abs"
            | "f32.neg"
            | "f32.ceil"
            | "f32.floor"
            | "f32.trunc"
            | "f32.nearest"
            | "f32.sqrt"
            | "f64.abs"
            | "f64.neg"
            | "f64.ceil"
            | "f64.floor"
            | "f64.trunc"
            | "f64.nearest"
            | "f64.sqrt"
            | "f32.demote_f64"
            | "f64.promote_f32"
            | "i32.trunc_sat_f32_s"
            | "i32.trunc_sat_f32_u"
            | "i32.trunc_sat_f64_s"
            | "i32.trunc_sat_f64_u"
            | "i64.trunc_sat_f32_s"
            | "i64.trunc_sat_f32_u"
            | "i64.trunc_sat_f64_s"
            | "i64.trunc_sat_f64_u"
            | "ref.is_null" => {
                let src_sz = if m.starts_with("i64.c")
                    || m.starts_with("i64.p")
                    || (m.starts_with("f64.") && m != "f64.promote_f32")
                    || m.ends_with("_f64")
                    || m.contains("trunc_sat_f64")
                {
                    8
                } else {
                    4
                };
                let dst_sz = if m.starts_with("i64") || m.starts_with("f64") {
                    8
                } else {
                    4
                };
                let src = ctx.pop(src_sz);
                let out = ctx.alloc_temp(dst_sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: vec![src],
                    note: Some(format!("pcodeop:wasm_{}", m.replace('.', "_"))),
                });
                ctx.stack.push(out);
            }
            "i32.rotl" | "i32.rotr" | "i64.rotl" | "i64.rotr" | "f32.min" | "f32.max"
            | "f32.copysign" | "f64.min" | "f64.max" | "f64.copysign" | "f32.eq" | "f32.ne"
            | "f32.lt" | "f32.gt" | "f32.le" | "f32.ge" | "f64.eq" | "f64.ne" | "f64.lt"
            | "f64.gt" | "f64.le" | "f64.ge" => {
                let op_sz = if m.starts_with("i64") || m.starts_with("f64") {
                    8
                } else {
                    4
                };
                let out_sz = if matches!(
                    m,
                    "f32.eq"
                        | "f32.ne"
                        | "f32.lt"
                        | "f32.gt"
                        | "f32.le"
                        | "f32.ge"
                        | "f64.eq"
                        | "f64.ne"
                        | "f64.lt"
                        | "f64.gt"
                        | "f64.le"
                        | "f64.ge"
                ) {
                    4
                } else {
                    op_sz
                };
                let rhs = ctx.pop(op_sz);
                let lhs = ctx.pop(op_sz);
                let out = ctx.alloc_temp(out_sz);
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(out.clone()),
                    inputs: vec![lhs, rhs],
                    note: Some(format!("pcodeop:wasm_{}", m.replace('.', "_"))),
                });
                ctx.stack.push(out);
            }
            "ref.null" | "ref.func" => {
                let val = if m == "ref.null" {
                    u64::MAX
                } else {
                    ops.trim().parse::<u64>().unwrap_or(0)
                };
                ctx.stack.push(VarNode::constant(val, 4));
            }
            _ if lift_wasm_simd(addr, m, ops, &mut ctx) => {}
            _ => {
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("pcodeop:wasm_{}", m.replace('.', "_"))),
                });
            }
        }
    }

    // Ensure final return block is cleanly populated
    if ctx.blocks[fn_end_block].insns.is_empty() {
        ctx.cur_block = fn_end_block;
        let labels = if let Some(f) = ctx.ctrl.first() {
            f.label_vars.clone()
        } else {
            Vec::new()
        };
        if !labels.is_empty() {
            for l in &labels {
                ctx.stack.push(l.clone());
            }
            ctx.emit_return_values(func_va, result_sizes.len(), &result_sizes);
        } else {
            ctx.emit(ZirInsn {
                address: func_va,
                op: Op::Return,
                output: None,
                inputs: Vec::new(),
                note: None,
            });
        }
    }

    // Populate predecessors
    let n = ctx.blocks.len();
    for from in 0..n {
        let succs = ctx.blocks[from].successors.clone();
        for to in succs {
            if let Some(b) = ctx.blocks.get_mut(to)
                && !b.predecessors.contains(&from)
            {
                b.predecessors.push(from);
            }
        }
    }

    ZirFunction {
        name: name.into(),
        architecture: Architecture::Wasm,
        entry: 0,
        blocks: ctx.blocks,
        is_ssa: false,
    }
}

fn lift_wasm_simd(addr: u64, m: &str, ops: &str, ctx: &mut LiftCtx) -> bool {
    if !(m.starts_with("v128.")
        || m.starts_with("i8x16.")
        || m.starts_with("i16x8.")
        || m.starts_with("i32x4.")
        || m.starts_with("i64x2.")
        || m.starts_with("f32x4.")
        || m.starts_with("f64x2."))
    {
        return false;
    }
    let note = format!("pcodeop:wasm_{}", m.replace('.', "_"));
    match m {
        "v128.const" => {
            let mut parts = ops.split(',').map(str::trim);
            let lo = parts
                .next()
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .unwrap_or(0);
            let hi = parts
                .next()
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .unwrap_or(0);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![VarNode::constant(lo, 8), VarNode::constant(hi, 8)],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "i8x16.shuffle" => {
            let mut lo = 0u64;
            let mut hi = 0u64;
            for (i, part) in ops.split(',').take(16).enumerate() {
                let idx = u64::from(part.trim().parse::<u8>().unwrap_or(0));
                if i < 8 {
                    lo |= idx << (i * 8);
                } else {
                    hi |= idx << ((i - 8) * 8);
                }
            }
            let v2 = ctx.pop(16);
            let v1 = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![v1, v2, VarNode::constant(lo, 8), VarNode::constant(hi, 8)],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "v128.load" | "v128.load8x8_s" | "v128.load8x8_u" | "v128.load16x4_s"
        | "v128.load16x4_u" | "v128.load32x2_s" | "v128.load32x2_u" | "v128.load8_splat"
        | "v128.load16_splat" | "v128.load32_splat" | "v128.load64_splat" | "v128.load32_zero"
        | "v128.load64_zero" => {
            let (off, mem, _) = parse_memarg_full(ops);
            let base = ctx.pop(4);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![
                    base,
                    VarNode::constant(off, 8),
                    VarNode::constant(u64::from(mem), 4),
                ],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "v128.load8_lane" | "v128.load16_lane" | "v128.load32_lane" | "v128.load64_lane" => {
            let (off, mem, lane) = parse_memarg_full(ops);
            let vec_in = ctx.pop(16);
            let base = ctx.pop(4);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![
                    base,
                    vec_in,
                    VarNode::constant(off, 8),
                    VarNode::constant(u64::from(lane), 4),
                    VarNode::constant(u64::from(mem), 4),
                ],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "v128.store" => {
            let (off, mem, _) = parse_memarg_full(ops);
            let val = ctx.pop(16);
            let base = ctx.pop(4);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![
                    base,
                    val,
                    VarNode::constant(off, 8),
                    VarNode::constant(u64::from(mem), 4),
                ],
                note: Some(note),
            });
        }
        "v128.store8_lane" | "v128.store16_lane" | "v128.store32_lane" | "v128.store64_lane" => {
            let (off, mem, lane) = parse_memarg_full(ops);
            let val = ctx.pop(16);
            let base = ctx.pop(4);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![
                    base,
                    val,
                    VarNode::constant(off, 8),
                    VarNode::constant(u64::from(lane), 4),
                    VarNode::constant(u64::from(mem), 4),
                ],
                note: Some(note),
            });
        }
        "i8x16.splat" | "i16x8.splat" | "i32x4.splat" | "f32x4.splat" => {
            let val = ctx.pop(4);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![val],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "i64x2.splat" | "f64x2.splat" => {
            let val = ctx.pop(8);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![val],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        m_ext if m_ext.contains(".extract_lane") => {
            let lane = ops.trim().parse::<u64>().unwrap_or(0);
            let out_sz = if m_ext.starts_with("i64x2") || m_ext.starts_with("f64x2") {
                8
            } else {
                4
            };
            let vec_in = ctx.pop(16);
            let out = ctx.alloc_temp(out_sz);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![vec_in, VarNode::constant(lane, 4)],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        m_rep if m_rep.contains(".replace_lane") => {
            let lane = ops.trim().parse::<u64>().unwrap_or(0);
            let val_sz = if m_rep.starts_with("i64x2") || m_rep.starts_with("f64x2") {
                8
            } else {
                4
            };
            let val = ctx.pop(val_sz);
            let vec_in = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![vec_in, val, VarNode::constant(lane, 4)],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "v128.bitselect" => {
            let c = ctx.pop(16);
            let v2 = ctx.pop(16);
            let v1 = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![v1, v2, c],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        m_bool
            if m_bool.ends_with(".all_true")
                || m_bool == "v128.any_true"
                || m_bool.ends_with(".bitmask") =>
        {
            let v = ctx.pop(16);
            let out = ctx.alloc_temp(4);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![v],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        m_sh if m_sh.ends_with(".shl") || m_sh.ends_with(".shr_s") || m_sh.ends_with(".shr_u") => {
            let shift = ctx.pop(4);
            let v = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![v, shift],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        "v128.not"
        | "i8x16.abs"
        | "i8x16.neg"
        | "i8x16.popcnt"
        | "i16x8.abs"
        | "i16x8.neg"
        | "i32x4.abs"
        | "i32x4.neg"
        | "i64x2.abs"
        | "i64x2.neg"
        | "f32x4.abs"
        | "f32x4.neg"
        | "f32x4.sqrt"
        | "f32x4.ceil"
        | "f32x4.floor"
        | "f32x4.trunc"
        | "f32x4.nearest"
        | "f64x2.abs"
        | "f64x2.neg"
        | "f64x2.sqrt"
        | "f64x2.ceil"
        | "f64x2.floor"
        | "f64x2.trunc"
        | "f64x2.nearest"
        | "f32x4.demote_f64x2_zero"
        | "f64x2.promote_low_f32x4"
        | "i16x8.extend_low_i8x16_s"
        | "i16x8.extend_high_i8x16_s"
        | "i16x8.extend_low_i8x16_u"
        | "i16x8.extend_high_i8x16_u"
        | "i32x4.extend_low_i16x8_s"
        | "i32x4.extend_high_i16x8_s"
        | "i32x4.extend_low_i16x8_u"
        | "i32x4.extend_high_i16x8_u"
        | "i64x2.extend_low_i32x4_s"
        | "i64x2.extend_high_i32x4_s"
        | "i64x2.extend_low_i32x4_u"
        | "i64x2.extend_high_i32x4_u"
        | "i16x8.extadd_pairwise_i8x16_s"
        | "i16x8.extadd_pairwise_i8x16_u"
        | "i32x4.extadd_pairwise_i16x8_s"
        | "i32x4.extadd_pairwise_i16x8_u"
        | "i32x4.trunc_sat_f32x4_s"
        | "i32x4.trunc_sat_f32x4_u"
        | "f32x4.convert_i32x4_s"
        | "f32x4.convert_i32x4_u"
        | "i32x4.trunc_sat_f64x2_s_zero"
        | "i32x4.trunc_sat_f64x2_u_zero"
        | "f64x2.convert_low_i32x4_s"
        | "f64x2.convert_low_i32x4_u" => {
            let v = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![v],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
        _ => {
            let rhs = ctx.pop(16);
            let lhs = ctx.pop(16);
            let out = ctx.alloc_temp(16);
            ctx.emit(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(out.clone()),
                inputs: vec![lhs, rhs],
                note: Some(note),
            });
            ctx.stack.push(out);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_arch::decode::Flow;
    use zeus_core::arch::{WasmFuncInfo, WasmFuncType};

    fn wi(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
        Instruction {
            address: addr,
            size: 1,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        }
    }

    fn make_wasm(params: Vec<WasmValType>, results: Vec<WasmValType>) -> WasmModuleInfo {
        WasmModuleInfo {
            types: vec![WasmFuncType { params, results }],
            functions: vec![WasmFuncInfo {
                func_idx: 0,
                type_idx: 0,
                va: 0x1000_0000,
                size: 0x100,
                locals: Vec::new(),
                name: "test_fn".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn wasm_if_br_if_br_table_successor_order_matches_hoz_convention() {
        // 1. if/else
        let wasm = make_wasm(vec![WasmValType::I32], vec![WasmValType::I32]);
        let insns = [
            wi(0x1000_0000, "local.get", "0"),
            wi(0x1000_0001, "i32.eqz", ""),
            wi(0x1000_0002, "if", "i32"),
            wi(0x1000_0003, "i32.const", "11"),
            wi(0x1000_0004, "else", ""),
            wi(0x1000_0005, "i32.const", "22"),
            wi(0x1000_0006, "end", ""),
            wi(0x1000_0007, "end", ""),
        ];
        let z = lift_wasm_function("if_test", 0x1000_0000, &insns, &wasm);
        let cbr_b = z
            .blocks
            .iter()
            .find(|b| b.insns.last().is_some_and(|i| i.op == Op::CBranch))
            .expect("if cbranch block");
        let cbr = cbr_b.insns.last().expect("cbranch");
        let taken_addr = cbr.inputs[1].offset;
        assert_eq!(cbr_b.successors.len(), 2);
        assert_eq!(z.blocks[cbr_b.successors[1]].start_address, taken_addr);
        assert_ne!(z.blocks[cbr_b.successors[0]].start_address, taken_addr);
        // i32.eqz feeds Op::Eq directly without redundant Op::Ne(..., 0)
        let cond_node = &cbr.inputs[0];
        let cond_def = cbr_b
            .insns
            .iter()
            .find(|i| i.output.as_ref() == Some(cond_node))
            .expect("eqz flag def");
        assert_eq!(cond_def.op, Op::Eq);
        assert_eq!(cond_def.inputs[1].offset, 0);

        // 2. br_if
        let insns_br_if = [
            wi(0x1000_0000, "block", "void"),
            wi(0x1000_0001, "local.get", "0"),
            wi(0x1000_0002, "i32.eqz", ""),
            wi(0x1000_0003, "br_if", "0"),
            wi(0x1000_0004, "i32.const", "99"),
            wi(0x1000_0005, "return", ""),
            wi(0x1000_0006, "end", ""),
            wi(0x1000_0007, "i32.const", "-1"),
            wi(0x1000_0008, "end", ""),
        ];
        let zb = lift_wasm_function("br_if_test", 0x1000_0000, &insns_br_if, &wasm);
        let cbr_b = zb
            .blocks
            .iter()
            .find(|b| b.insns.last().is_some_and(|i| i.op == Op::CBranch))
            .expect("br_if cbranch block");
        let taken_addr = cbr_b.insns.last().expect("cbranch").inputs[1].offset;
        assert_eq!(zb.blocks[cbr_b.successors[1]].start_address, taken_addr);
        assert_ne!(zb.blocks[cbr_b.successors[0]].start_address, taken_addr);

        // 3. br_table
        let insns_tbl = [
            wi(0x1000_0000, "block", "void"),
            wi(0x1000_0001, "local.get", "0"),
            wi(0x1000_0002, "br_table", "0, 0, default=1"),
            wi(0x1000_0003, "end", ""),
            wi(0x1000_0004, "i32.const", "7"),
            wi(0x1000_0005, "end", ""),
        ];
        let zt = lift_wasm_function("br_table_test", 0x1000_0000, &insns_tbl, &wasm);
        for blk in &zt.blocks {
            if let Some(last) = blk.insns.last()
                && last.op == Op::CBranch
            {
                let taken_addr = last.inputs[1].offset;
                assert_eq!(blk.successors.len(), 2);
                assert_eq!(zt.blocks[blk.successors[1]].start_address, taken_addr);
                assert_ne!(zt.blocks[blk.successors[0]].start_address, taken_addr);
            }
        }
    }

    #[test]
    fn wasm_br_if_function_return_preserves_stack_on_fallthrough() {
        let wasm = make_wasm(vec![WasmValType::I32], vec![WasmValType::I32]);
        let insns = [
            wi(0x1000_0000, "i32.const", "42"),
            wi(0x1000_0001, "local.get", "0"),
            wi(0x1000_0002, "br_if", "0"),
            wi(0x1000_0003, "i32.const", "1"),
            wi(0x1000_0004, "i32.add", ""),
            wi(0x1000_0005, "end", ""),
        ];
        let z = lift_wasm_function("ret_preserve", 0x1000_0000, &insns, &wasm);
        let add_insn = z
            .blocks
            .iter()
            .flat_map(|b| &b.insns)
            .find(|i| i.op == Op::Add)
            .expect("fallthrough add");
        assert_eq!(add_insn.inputs[0].offset, 42);
        assert_eq!(add_insn.inputs[1].offset, 1);
    }

    #[test]
    fn wasm_select_relops_and_wasm2_ops_lift_cleanly() {
        let wasm = make_wasm(
            vec![WasmValType::I32, WasmValType::I32, WasmValType::I32],
            vec![WasmValType::I32],
        );
        let insns = [
            wi(0x1000_0000, "local.get", "0"), // val1 (true arm)
            wi(0x1000_0001, "local.get", "1"), // val2 (false arm)
            wi(0x1000_0002, "local.get", "0"),
            wi(0x1000_0003, "local.get", "2"),
            wi(0x1000_0004, "i32.lt_u", ""),
            wi(0x1000_0005, "select", ""),
            wi(0x1000_0006, "i32.extend8_s", ""),
            wi(0x1000_0007, "end", ""),
        ];
        let z = lift_wasm_function("select_test", 0x1000_0000, &insns, &wasm);
        let flat: Vec<_> = z.blocks.iter().flat_map(|b| &b.insns).collect();
        let ult = flat.iter().find(|i| i.op == Op::ULt).expect("lt_u");
        let sel = flat.iter().find(|i| i.op == Op::Select).expect("select");
        // select cond reuses lt_u 1-byte flag directly
        assert_eq!(sel.inputs[0], ult.output.clone().expect("ult out"));
        let sext = flat.iter().find(|i| i.op == Op::SExt).expect("extend8_s");
        assert_eq!(sext.inputs[0].size, 1);
        assert_eq!(sext.output.as_ref().expect("sext out").size, 4);

        let insns_bulk = [
            wi(0x1000_0000, "i32.const", "0"),
            wi(0x1000_0001, "i32.const", "1"),
            wi(0x1000_0002, "i32.const", "8"),
            wi(0x1000_0003, "memory.fill", "mem=0"),
            wi(0x1000_0004, "i32.const", "16"),
            wi(0x1000_0005, "i32.const", "0"),
            wi(0x1000_0006, "i32.const", "8"),
            wi(0x1000_0007, "memory.copy", "dst=0, src=0"),
            wi(0x1000_0008, "i32.const", "0"),
            wi(0x1000_0009, "f64.const", "0x400921fb54442d18"),
            wi(0x1000_000a, "i32.trunc_sat_f64_u", ""),
            wi(0x1000_000b, "i32.add", ""),
            wi(0x1000_000c, "end", ""),
        ];
        let zb = lift_wasm_function("bulk_test", 0x1000_0000, &insns_bulk, &wasm);
        let notes: Vec<_> = zb
            .blocks
            .iter()
            .flat_map(|b| &b.insns)
            .filter_map(|i| i.note.as_deref())
            .collect();
        assert!(notes.contains(&"pcodeop:wasm_memory_fill"));
        assert!(notes.contains(&"pcodeop:wasm_memory_copy"));
        assert!(notes.contains(&"pcodeop:wasm_i32_trunc_sat_f64_u"));
    }
}
