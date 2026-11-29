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

fn parse_memarg_offset(operands: &str) -> u64 {
    for part in operands.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("offset=")
            && let Ok(v) = rest.trim().parse::<u64>()
        {
            return v;
        }
    }
    0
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
        let vals: Vec<VarNode> = self.stack.drain(base..).collect();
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
            inputs: ret_nodes.first().cloned().into_iter().collect(),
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
            inputs: vec![flag],
            note: None,
        });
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

    fn emit_load(
        &mut self,
        addr: u64,
        offset: u64,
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
        self.emit(ZirInsn {
            address: addr,
            op: Op::Load,
            output: Some(loaded.clone()),
            inputs: vec![ea],
            note: Some(format!("wasm_mem_bytes:{load_bytes}")),
        });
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

    fn emit_store(&mut self, addr: u64, offset: u64, val_bytes: u16, mem_bytes: u16) {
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
        self.emit(ZirInsn {
            address: addr,
            op: Op::Store,
            output: None,
            inputs: vec![ea, val],
            note: Some(format!("wasm_mem_bytes:{mem_bytes}")),
        });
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
        end_reachable: false,
    });

    for insn in instructions {
        let addr = insn.address;
        let m = insn.mnemonic.as_str();
        let ops = insn.operands.as_str();

        // Control frame delimiters ALWAYS update ctrl stack even in unreachable code
        match m {
            "block" => {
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
                    ctx.link(ctx.cur_block, then_b);
                    ctx.link(ctx.cur_block, else_b);
                }
                let stack_height = ctx.stack.len().saturating_sub(arity_in);
                ctx.cur_block = then_b;
                ctx.ctrl.push(CtrlFrame {
                    kind: CtrlKind::If,
                    arity_out,
                    stack_height,
                    start_block: then_b,
                    else_block: Some(else_b),
                    end_block: end_b,
                    label_vars: labels,
                    end_reachable: false,
                });
                continue;
            }
            "else" => {
                if let Some(frame) = ctx.ctrl.last_mut() {
                    let end_b = frame.end_block;
                    let labels = frame.label_vars.clone();
                    let base_h = frame.stack_height;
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
                ctx.link(ctx.cur_block, taken_b);
                ctx.link(ctx.cur_block, fall_b);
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
                    ctx.link(ctx.cur_block, case_b);
                    ctx.link(ctx.cur_block, next_b);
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
                ctx.emit(ZirInsn {
                    address: addr,
                    op: Op::Select,
                    output: Some(out.clone()),
                    inputs: vec![cbool, v1, v2],
                    note: None,
                });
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
            "i32.load" => ctx.emit_load(addr, parse_memarg_offset(ops), 4, 4, false),
            "i64.load" => ctx.emit_load(addr, parse_memarg_offset(ops), 8, 8, false),
            "f32.load" => ctx.emit_load(addr, parse_memarg_offset(ops), 4, 4, false),
            "f64.load" => ctx.emit_load(addr, parse_memarg_offset(ops), 8, 8, false),
            "i32.load8_s" => ctx.emit_load(addr, parse_memarg_offset(ops), 1, 4, true),
            "i32.load8_u" => ctx.emit_load(addr, parse_memarg_offset(ops), 1, 4, false),
            "i32.load16_s" => ctx.emit_load(addr, parse_memarg_offset(ops), 2, 4, true),
            "i32.load16_u" => ctx.emit_load(addr, parse_memarg_offset(ops), 2, 4, false),
            "i64.load8_s" => ctx.emit_load(addr, parse_memarg_offset(ops), 1, 8, true),
            "i64.load8_u" => ctx.emit_load(addr, parse_memarg_offset(ops), 1, 8, false),
            "i64.load16_s" => ctx.emit_load(addr, parse_memarg_offset(ops), 2, 8, true),
            "i64.load16_u" => ctx.emit_load(addr, parse_memarg_offset(ops), 2, 8, false),
            "i64.load32_s" => ctx.emit_load(addr, parse_memarg_offset(ops), 4, 8, true),
            "i64.load32_u" => ctx.emit_load(addr, parse_memarg_offset(ops), 4, 8, false),
            "i32.store" | "f32.store" => ctx.emit_store(addr, parse_memarg_offset(ops), 4, 4),
            "i64.store" | "f64.store" => ctx.emit_store(addr, parse_memarg_offset(ops), 8, 8),
            "i32.store8" => ctx.emit_store(addr, parse_memarg_offset(ops), 4, 1),
            "i32.store16" => ctx.emit_store(addr, parse_memarg_offset(ops), 4, 2),
            "i64.store8" => ctx.emit_store(addr, parse_memarg_offset(ops), 8, 1),
            "i64.store16" => ctx.emit_store(addr, parse_memarg_offset(ops), 8, 2),
            "i64.store32" => ctx.emit_store(addr, parse_memarg_offset(ops), 8, 4),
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
                let v = ctx.pop(sz);
                ctx.stack.push(v);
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
