//! Bind scalar call values to physical registers before assigning SSA versions.

use crate::hir::ReturnEvidence;
use std::collections::{BTreeMap, BTreeSet};
use zeus_ir::{
    DomTree, Op, Space, VarNode, ZirFunction, ZirInsn, attach_call_arguments_with_varargs,
};
use zeus_types::{
    AbiArgument, AbiLocation, AbiRegister, CallingConvention, ScalarAbi, floating_registers,
    param_registers, return_register,
};

type Key = (Space, u64, u32);

fn key(value: &VarNode) -> Key {
    (value.space, value.offset, value.version)
}

/// Report the provenance of the displayed result register before copy
/// propagation can substitute constants or a differently named argument.
pub(crate) fn return_evidence(code: &ZirFunction) -> ReturnEvidence {
    fn written(value: &VarNode, definitions: &BTreeMap<Key, &ZirInsn>, budget: &mut usize) -> bool {
        if *budget == 0 || value.version == 0 {
            return false;
        }
        *budget -= 1;
        match definitions.get(&key(value)) {
            Some(def) if def.op == Op::Phi => {
                !def.inputs.is_empty()
                    && def
                        .inputs
                        .iter()
                        .all(|value| written(value, definitions, budget))
            }
            Some(def)
                if def.op == Op::Copy
                    && def
                        .inputs
                        .first()
                        .is_some_and(|prior| prior.base_key() == value.base_key()) =>
            {
                written(&def.inputs[0], definitions, budget)
            }
            Some(def) => def.op != Op::Clobber,
            None => false,
        }
    }
    let dom = DomTree::compute(code);
    let instructions = || {
        code.blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
    };
    let returns = || instructions().filter(|insn| insn.op == Op::Return);
    let Some(first) = returns().next() else {
        return ReturnEvidence::NoReachableReturn;
    };
    if returns().all(|ret| ret.inputs.is_empty()) {
        return ReturnEvidence::VoidTailCall;
    }
    let register = first.inputs.first().and_then(|value| value.name.clone());
    if register.is_none()
        || returns().any(|ret| {
            ret.inputs
                .first()
                .is_none_or(|value| value.version == 0 || value.name != register)
        })
    {
        return ReturnEvidence::Unresolved { register };
    }
    let base = first.inputs[0].base_key();
    let definitions = instructions()
        .filter_map(|insn| {
            let value = insn.output.as_ref()?;
            (value.base_key() == base && value.version != 0).then_some((key(value), insn))
        })
        .collect::<BTreeMap<_, _>>();
    if returns().all(|insn| written(&insn.inputs[0], &definitions, &mut 64))
        && let Some(register) = register
    {
        ReturnEvidence::RegisterDefinition { register }
    } else {
        ReturnEvidence::Unresolved { register }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VarargKind {
    Int32,
    UInt32,
    Int64,
    UInt64,
    Double,
    CStr,
    Ptr,
}

pub(crate) fn format_arg_index_for_import(norm_name: &str) -> Option<(usize, bool)> {
    match norm_name {
        "printf" | "vprintf" => Some((0, false)),
        "fprintf" | "sprintf" | "dprintf" => Some((1, false)),
        "snprintf" => Some((2, false)),
        "__printf_chk" => Some((1, false)),
        "__fprintf_chk" => Some((2, false)),
        "__sprintf_chk" => Some((3, false)),
        "__snprintf_chk" => Some((4, false)),
        "sscanf" | "fscanf" => Some((1, true)),
        "scanf" => Some((0, true)),
        _ => None,
    }
}

pub(crate) fn parse_format_specifiers(fmt: &str, is_scanf: bool) -> Vec<VarargKind> {
    let mut specs = Vec::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'%' {
            i += 1;
            continue;
        }
        let mut suppressed = false;
        if is_scanf && bytes[i] == b'*' {
            suppressed = true;
            i += 1;
        }
        // Flags
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            i += 1;
        }
        // Width
        if i < bytes.len() && bytes[i] == b'*' {
            if !is_scanf {
                specs.push(VarargKind::Int32);
            }
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Precision
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                if !is_scanf {
                    specs.push(VarargKind::Int32);
                }
                i += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        // Length modifier
        let mut is_long = 0u8;
        let mut is_size_t = false;
        while i < bytes.len() {
            match bytes[i] {
                b'l' => {
                    is_long = is_long.saturating_add(1);
                    i += 1;
                }
                b'h' => {
                    i += 1;
                }
                b'z' | b'j' | b't' => {
                    is_size_t = true;
                    i += 1;
                }
                b'L' => {
                    i += 1;
                }
                _ => break,
            }
        }
        if i >= bytes.len() {
            break;
        }
        let conv = bytes[i];
        i += 1;
        if is_scanf {
            if !suppressed && conv != b'%' {
                if conv == b'[' {
                    while i < bytes.len() && bytes[i] != b']' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                specs.push(VarargKind::Ptr);
            }
            continue;
        }
        let kind = match conv {
            b'd' | b'i' => {
                if is_long >= 2 || is_long == 1 || is_size_t {
                    VarargKind::Int64
                } else {
                    VarargKind::Int32
                }
            }
            b'u' | b'o' | b'x' | b'X' => {
                if is_long >= 2 || is_long == 1 || is_size_t {
                    VarargKind::UInt64
                } else {
                    VarargKind::UInt32
                }
            }
            b'c' => VarargKind::Int32,
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => VarargKind::Double,
            b's' => VarargKind::CStr,
            b'p' | b'n' => VarargKind::Ptr,
            _ => continue,
        };
        specs.push(kind);
    }
    specs
}

pub(crate) struct CallBindings<'a> {
    pub convention: CallingConvention,
    pub is_darwin: bool,
    pub layouts: &'a BTreeMap<u64, ScalarAbi>,
    pub stack_arguments: &'a BTreeMap<u64, Vec<(i64, u16)>>,
    pub arities: &'a BTreeMap<u64, usize>,
    pub variadic: &'a BTreeSet<u64>,
    pub fixed_vararg_arities: &'a BTreeMap<u64, usize>,
    pub sret_x8: &'a BTreeSet<u64>,
    pub debug_void: &'a BTreeSet<u64>,
    pub vararg_hints: &'a BTreeMap<u64, Vec<VarargKind>>,
}

impl CallBindings<'_> {
    /// The return value reports whether the SSA stage must resolve a scalar
    /// floating-point return candidate. Declarations require no inference.
    pub fn prepare(&self, address: u64, code: &mut ZirFunction, infer_return: bool) -> bool {
        let gp = param_registers(self.convention);
        let legacy_variadic: BTreeSet<_> = self
            .variadic
            .iter()
            .copied()
            .filter(|target| {
                !self
                    .layouts
                    .get(target)
                    .is_some_and(|layout| layout.variadic)
            })
            .collect();
        attach_call_arguments_with_varargs(code, gp, self.arities, &legacy_variadic);
        let declared = self.layouts.get(&address);
        let floating = floating_registers(self.convention);
        let fp_result = floating.first().copied();
        let has_scalar_fp = fp_result.is_some()
            && code
                .blocks
                .iter()
                .flat_map(|block| &block.insns)
                .any(|insn| {
                    fp_producer(insn.op)
                        || fp_consumer(insn.op)
                        || call_layout(insn, self.layouts).is_some_and(|layout| {
                            layout.arguments.iter().any(|slot| {
                                slot.location
                                    .register()
                                    .is_some_and(|name| floating.contains(&name))
                            }) || layout
                                .result
                                .is_some_and(|slot| floating.contains(&slot.name))
                        })
                });
        let void_root = self.debug_void.contains(&address);
        let trial = infer_return && declared.is_none() && !void_root && has_scalar_fp;
        if !has_scalar_fp
            && declared.is_none()
            && self.layouts.is_empty()
            && self.stack_arguments.is_empty()
            && self.debug_void.is_empty()
        {
            return false;
        }
        let has_stack = self.layouts.values().any(|layout| {
            layout.variadic
                || layout
                    .arguments
                    .iter()
                    .any(|slot| slot.location.stack_offset().is_some())
        });
        let mut temporaries = BTreeSet::new();
        if has_stack {
            temporaries.extend(
                code.blocks
                    .iter()
                    .flat_map(|block| &block.insns)
                    .flat_map(|insn| insn.inputs.iter().chain(insn.output.iter()))
                    .filter(|value| value.space == Space::Temp)
                    .map(|value| value.offset),
            );
        }
        let mut next_temp = u64::MAX;
        for block in &mut code.blocks {
            let mut tail_void = None;
            let mut prepared = Vec::with_capacity(block.insns.len());
            for mut insn in std::mem::take(&mut block.insns) {
                if insn.op == Op::Return {
                    if let Some(layout) = declared {
                        insn.inputs = layout
                            .result
                            .into_iter()
                            .map(|slot| VarNode::reg(slot.name, slot.bytes))
                            .collect();
                    } else if void_root || tail_void == Some(insn.address) {
                        insn.inputs.clear();
                    } else if trial {
                        insn.inputs
                            .push(VarNode::reg(fp_result.expect("supported result bank"), 8));
                    }
                }
                let layout = call_layout(&insn, self.layouts);
                let sp = insn
                    .note
                    .as_deref()
                    .and_then(|note| note.strip_prefix("call_sp:"))
                    .and_then(|value| value.parse::<i64>().ok());
                if let Some(layout) = layout {
                    if sp.is_some()
                        || layout
                            .arguments
                            .iter()
                            .all(|slot| slot.location.register().is_some())
                    {
                        insn.inputs.truncate(1);
                        for slot in &layout.arguments {
                            let value = match slot.location {
                                AbiLocation::Register(name) => VarNode::reg(name, slot.bytes),
                                AbiLocation::Stack(offset) => {
                                    // The callee's entry RSP includes the return address.
                                    let offset = sp
                                        .expect("known x64 call stack")
                                        .saturating_add(offset - 8);
                                    if let Some(value) =
                                        outgoing_stack_value(&prepared, offset, slot.bytes)
                                    {
                                        insn.inputs.push(value);
                                        continue;
                                    }
                                    while !temporaries.insert(next_temp) {
                                        next_temp -= 1;
                                    }
                                    let value = VarNode::temp(next_temp, slot.bytes);
                                    next_temp -= 1;
                                    prepared.push(ZirInsn {
                                        address: insn.address,
                                        op: Op::Load,
                                        output: Some(value.clone()),
                                        inputs: vec![VarNode::stack(offset, 8)],
                                        note: None,
                                    });
                                    value
                                }
                            };
                            insn.inputs.push(value);
                        }
                        if layout.variadic {
                            let expected_specs = self.vararg_hints.get(&insn.address);
                            if self.convention == CallingConvention::Win64 {
                                let mut stacked = Vec::new();
                                if let Some(sp) = sp {
                                    for index in layout.arguments.len().max(4)..16 {
                                        let offset = sp.saturating_add((index as i64) * 8);
                                        let Some(value) = outgoing_stack_value(
                                            &prepared, offset, 8,
                                        )
                                        .or_else(|| outgoing_stack_value(&prepared, offset, 4)) else {
                                            break;
                                        };
                                        stacked.push(value);
                                    }
                                }
                                let mut varargs = win64_variadic_slots(
                                    &prepared,
                                    layout.arguments.len(),
                                    !stacked.is_empty(),
                                );
                                varargs.extend(stacked);
                                if let Some(specs) = expected_specs {
                                    varargs.truncate(specs.len());
                                }
                                insn.inputs.extend(varargs);
                            } else if self.convention == CallingConvention::Aapcs64
                                && self.is_darwin
                            {
                                let max_args = expected_specs.map_or(16, Vec::len);
                                if max_args > 0 {
                                    let mut stack_args: Vec<(i64, usize, VarNode)> = Vec::new();
                                    let min_j = prepared.len().saturating_sub(32);
                                    for j in (min_j..prepared.len()).rev() {
                                        let prev = &prepared[j];
                                        if matches!(
                                            prev.op,
                                            Op::Call
                                                | Op::CallInd
                                                | Op::Branch
                                                | Op::CBranch
                                                | Op::BranchInd
                                                | Op::Return
                                        ) {
                                            break;
                                        }
                                        if prev.op == Op::Store
                                            && prev.inputs.len() >= 2
                                            && prev.inputs[1].size <= 8
                                            && let Some(off) = prev
                                                .note
                                                .as_deref()
                                                .and_then(|n| n.strip_prefix("sp_arg:"))
                                                .and_then(|s| s.parse::<i64>().ok())
                                            && !stack_args.iter().any(|(o, _, _)| *o == off)
                                        {
                                            stack_args.push((off, j, prev.inputs[1].clone()));
                                        }
                                    }
                                    stack_args.sort_by_key(|a| a.0);
                                    let mut expected = 0i64;
                                    for (captured_count, (off, store_idx, val_var)) in
                                        stack_args.into_iter().enumerate()
                                    {
                                        if off != expected || captured_count >= max_args {
                                            break;
                                        }
                                        while !temporaries.insert(next_temp) {
                                            next_temp -= 1;
                                        }
                                        let captured = VarNode::temp(next_temp, val_var.size);
                                        next_temp -= 1;
                                        let store = &mut prepared[store_idx];
                                        store.op = Op::Copy;
                                        store.output = Some(captured.clone());
                                        store.inputs = vec![val_var];
                                        store.note = None;
                                        insn.inputs.push(captured);
                                        expected += 8;
                                    }
                                }
                            } else if matches!(
                                self.convention,
                                CallingConvention::SysVAmd64 | CallingConvention::Aapcs64
                            ) {
                                let fixed_gp = layout
                                    .arguments
                                    .iter()
                                    .filter(|slot| {
                                        slot.location.register().is_some_and(|r| gp.contains(&r))
                                    })
                                    .count();
                                let fixed_fp = layout
                                    .arguments
                                    .iter()
                                    .filter(|slot| {
                                        slot.location
                                            .register()
                                            .is_some_and(|r| floating.contains(&r))
                                    })
                                    .count();
                                apply_sysv_varargs(
                                    (fixed_gp, fixed_fp),
                                    expected_specs,
                                    sp,
                                    gp,
                                    floating,
                                    &prepared,
                                    &mut insn,
                                );
                            }
                        }
                    }
                } else if insn.op == Op::Call
                    && matches!(
                        self.convention,
                        CallingConvention::SysVAmd64 | CallingConvention::Aapcs64
                    )
                    && !(self.convention == CallingConvention::Aapcs64 && self.is_darwin)
                    && let Some(target) = insn
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset)
                    && self.variadic.contains(&target)
                {
                    let fixed_gp = self.fixed_vararg_arities.get(&target).copied().unwrap_or(1);
                    let expected_specs = self.vararg_hints.get(&insn.address);
                    if expected_specs.is_some() {
                        insn.inputs.truncate(1);
                        for &greg in gp.iter().take(fixed_gp) {
                            insn.inputs.push(VarNode::reg(greg, 8));
                        }
                    }
                    apply_sysv_varargs(
                        (fixed_gp, 0),
                        expected_specs,
                        sp,
                        gp,
                        floating,
                        &prepared,
                        &mut insn,
                    );
                } else if let Some(sp) = sp
                    && insn.op == Op::Call
                    && insn.inputs.len() == gp.len() + 1
                    && let Some(slots) = self.stack_arguments.get(&insn.inputs[0].offset)
                {
                    insn.inputs
                        .extend(slots.iter().map_while(|&(offset, bytes)| {
                            outgoing_stack_value(&prepared, sp.saturating_add(offset - 8), bytes)
                        }));
                }
                if insn.op == Op::Call
                    && let Some(target) = insn
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset)
                    && self.sret_x8.contains(&target)
                {
                    insn.inputs.push(VarNode::reg("x8", 8));
                }
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    let mut discarded = Vec::new();
                    let debug_void = insn.op == Op::Call
                        && insn.inputs.first().is_some_and(|target| {
                            target.space == Space::Constant
                                && self.debug_void.contains(&target.offset)
                        });
                    if layout.is_some() || debug_void {
                        let result = layout
                            .and_then(|layout| layout.result)
                            .map(|slot| VarNode::reg(slot.name, slot.bytes));
                        if let Some(prior) = insn.output.take()
                            && result
                                .as_ref()
                                .is_none_or(|typed| prior.base_key() != typed.base_key())
                        {
                            discarded.push(prior);
                        }
                        insn.output = result;
                        if insn.output.is_none() && insn.note.as_deref() == Some("tail call") {
                            tail_void = Some(insn.address);
                        }
                    }
                    if has_scalar_fp {
                        let result = insn.output.as_ref().and_then(|out| out.name.as_deref());
                        discarded.extend(
                            floating
                                .iter()
                                .copied()
                                .filter(|&name| result != Some(name))
                                .map(|name| VarNode::reg(name, 8)),
                        );
                    }
                    let call_address = insn.address;
                    prepared.push(insn);
                    for reg in discarded {
                        prepared.push(ZirInsn {
                            address: call_address,
                            op: Op::Clobber,
                            output: Some(reg),
                            inputs: vec![],
                            note: Some("unknown_abi_value()".into()),
                        });
                    }
                } else {
                    prepared.push(insn);
                }
            }
            block.insns = prepared;
        }
        trial
    }
}

fn apply_sysv_varargs(
    (fixed_gp, fixed_fp): (usize, usize),
    expected_specs: Option<&Vec<VarargKind>>,
    sp: Option<i64>,
    gp: &[&'static str],
    floating: &[&'static str],
    prepared: &[ZirInsn],
    insn: &mut ZirInsn,
) {
    if let Some(specs) = expected_specs {
        let mut gp_idx = fixed_gp;
        let mut fp_idx = fixed_fp;
        let mut stack_idx = 0i64;
        for spec in specs {
            if *spec == VarargKind::Double {
                if let Some(&freg) = floating.get(fp_idx) {
                    fp_idx += 1;
                    insn.inputs.push(VarNode::reg(freg, 8));
                } else if let Some(sp_off) = sp
                    && let Some(val) =
                        outgoing_stack_value(prepared, sp_off.saturating_add(stack_idx * 8), 8)
                {
                    stack_idx += 1;
                    insn.inputs.push(val);
                }
            } else if let Some(&greg) = gp.get(gp_idx) {
                gp_idx += 1;
                let sz = if matches!(spec, VarargKind::Int32 | VarargKind::UInt32) {
                    4
                } else {
                    8
                };
                insn.inputs.push(VarNode::reg(greg, sz));
            } else if let Some(sp_off) = sp
                && let Some(val) =
                    outgoing_stack_value(prepared, sp_off.saturating_add(stack_idx * 8), 8).or_else(
                        || outgoing_stack_value(prepared, sp_off.saturating_add(stack_idx * 8), 4),
                    )
            {
                stack_idx += 1;
                insn.inputs.push(val);
            }
        }
    } else {
        let writes: Vec<_> = prepared
            .iter()
            .rev()
            .take(24)
            .take_while(|prev| {
                !matches!(
                    prev.op,
                    Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
                )
            })
            .collect();
        let mut last_written = None;
        for (i, &greg) in gp.iter().enumerate().skip(fixed_gp) {
            if writes.iter().any(|prev| {
                prev.output
                    .as_ref()
                    .is_some_and(|v| v.name.as_deref() == Some(greg))
            }) {
                last_written = Some(i);
            }
        }
        let already_gp = insn.inputs.len().saturating_sub(1);
        let start = fixed_gp.max(already_gp);
        if let Some(last) = last_written
            && last >= start
        {
            for &greg in &gp[start..=last] {
                insn.inputs.push(VarNode::reg(greg, 8));
            }
        }
    }
}

fn win64_variadic_slots(before: &[ZirInsn], fixed: usize, has_stack_slots: bool) -> Vec<VarNode> {
    let writes: Vec<_> = before
        .iter()
        .rev()
        .take(32)
        .take_while(|insn| !matches!(insn.op, Op::Call | Op::CallInd | Op::Unimplemented))
        .collect();
    let candidates = param_registers(CallingConvention::Win64)
        .iter()
        .zip(floating_registers(CallingConvention::Win64))
        .skip(fixed)
        .map(|(&gp, &fp)| {
            let writer = writes.iter().enumerate().find(|(_, insn)| {
                insn.output
                    .as_ref()
                    .is_some_and(|value| value.name.as_deref() == Some(gp))
            });
            let Some((index, writer)) = writer else {
                return (false, VarNode::reg(gp, 8));
            };
            let out = writer.output.as_ref().expect("found physical output");
            let mirror = writer.op == Op::Copy
                && out.size == 8
                && writer
                    .inputs
                    .first()
                    .is_some_and(|value| value.name.as_deref() == Some(fp))
                && !writes[..index].iter().any(|insn| {
                    insn.output
                        .as_ref()
                        .is_some_and(|value| value.name.as_deref() == Some(fp))
                });
            (
                true,
                if mirror {
                    VarNode::reg(fp, 8)
                } else {
                    out.clone()
                },
            )
        })
        .collect::<Vec<_>>();
    let used = if has_stack_slots {
        candidates.len()
    } else {
        candidates
            .iter()
            .rposition(|(definite, _)| *definite)
            .map_or(0, |last| last + 1)
    };
    candidates
        .into_iter()
        .take(used)
        .map(|(_, value)| value)
        .collect()
}

/// Substitute a same-block stack store only when no later write can have
/// changed the slot or the physical value copied into it.
fn outgoing_stack_value(before: &[ZirInsn], offset: i64, bytes: u16) -> Option<VarNode> {
    let end = offset.checked_add(i64::from(bytes))?;
    for (index, insn) in before.iter().enumerate().rev().take(64) {
        if !insn.op.may_write_memory() {
            continue;
        }
        let (Op::Store, [address, source]) = (insn.op, insn.inputs.as_slice()) else {
            return None;
        };
        if address.space != Space::Stack {
            return None;
        }
        let start = address.offset as i64;
        let stop = start.checked_add(i64::from(source.size))?;
        if start >= end || offset >= stop {
            continue;
        }
        return (start == offset
            && source.size == bytes
            && source.space != Space::Stack
            && !before[index + 1..].iter().any(|later| {
                later
                    .output
                    .as_ref()
                    .is_some_and(|output| output.base_key() == source.base_key())
            }))
        .then(|| source.clone());
    }
    None
}

fn call_layout<'a>(insn: &ZirInsn, layouts: &'a BTreeMap<u64, ScalarAbi>) -> Option<&'a ScalarAbi> {
    if insn.op != Op::Call {
        return None;
    }
    let target = insn
        .inputs
        .first()
        .filter(|value| value.space == Space::Constant)?;
    layouts.get(&target.offset)
}

fn fp_producer(op: Op) -> bool {
    matches!(
        op,
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat
    )
}

/// The shared SIMD interpreter represents these operations identically for one lane.
pub(crate) fn scalar_vfp_width(insn: &ZirInsn) -> Option<u8> {
    use zeus_ir::simd::VectorOp;
    let Op::Vector(
        VectorOp::FMAdd(bytes)
        | VectorOp::FMSub(bytes)
        | VectorOp::FNMAdd(bytes)
        | VectorOp::FSqrt(bytes),
    ) = insn.op
    else {
        return None;
    };
    (insn
        .output
        .as_ref()
        .is_some_and(|out| out.size == u16::from(bytes))
        && insn
            .inputs
            .iter()
            .all(|input| input.size == u16::from(bytes)))
    .then_some(bytes)
}

pub(crate) fn fp_consumer(op: Op) -> bool {
    matches!(
        op,
        Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::FloatToInt
            | Op::Arm64Flags(zeus_ir::arm64::FlagOperation::FloatCompare)
            | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
    )
}

/// A declaration-free scalar leaf binding is used only when the caller reads
/// its floating-point result before another write, and the leaf itself
/// independently produces a compatible value. The frame must use register
/// arguments; neither an opaque operation nor a stack argument can be omitted.
pub(crate) fn recover_leaf_layouts(
    root: &ZirFunction,
    bodies: &BTreeMap<u64, ZirFunction>,
    declared: &BTreeSet<u64>,
    convention: CallingConvention,
) -> BTreeMap<u64, ScalarAbi> {
    let floating = floating_registers(convention);
    let Some(&fp) = floating.first() else {
        return BTreeMap::new();
    };
    let gp = return_register(convention);
    let bank = param_registers(convention);
    let mut used = BTreeMap::<u64, Option<u16>>::new();
    for block in std::iter::once(root)
        .chain(bodies.values())
        .flat_map(|body| &body.blocks)
    {
        for (index, insn) in block.insns.iter().enumerate() {
            let Some(target) = insn.inputs.first().filter(|value| {
                insn.op == Op::Call
                    && value.space == Space::Constant
                    && !declared.contains(&value.offset)
                    && bodies.contains_key(&value.offset)
            }) else {
                continue;
            };
            let width = caller_float_width(&block.insns[index + 1..], fp, gp);
            used.entry(target.offset)
                .and_modify(|prior| {
                    if *prior != width {
                        *prior = None;
                    }
                })
                .or_insert(width);
        }
    }
    used.into_iter()
        .filter_map(|(target, width)| {
            let width = width?;
            let body = &bodies[&target];
            if body.blocks.len() > 32
                || body.instruction_count() > 256
                || !body
                    .blocks
                    .iter()
                    .flat_map(|block| &block.insns)
                    .any(|insn| fp_producer(insn.op))
            {
                return None;
            }
            let dom = DomTree::compute(body);
            if body.blocks.iter().any(|block| {
                dom.idom[block.id].is_some()
                    && block.successors.is_empty()
                    && block.insns.last().is_none_or(|last| last.op != Op::Return)
            }) {
                return None;
            }
            let mut leaf = body.clone();
            for instruction in leaf.blocks.iter_mut().flat_map(|block| &mut block.insns) {
                if matches!(
                    instruction.op,
                    Op::Call | Op::CallInd | Op::BranchInd | Op::Unimplemented
                ) || instruction
                    .inputs
                    .iter()
                    .any(|val| val.space == Space::Stack && (val.offset as i64) > 0)
                {
                    return None;
                }
                if instruction.op == Op::Return {
                    instruction.inputs.push(VarNode::reg(fp, 8));
                }
            }
            zeus_ir::to_ssa(&mut leaf);
            if choose_scalar_return(&mut leaf) != Some(width) {
                return None;
            }
            zeus_ir::optimize(&mut leaf);
            let mut register_args = BTreeMap::new();
            let mut wide_aliases = BTreeSet::new();
            for insn in leaf.blocks.iter().flat_map(|block| &block.insns) {
                for input in insn
                    .inputs
                    .iter()
                    .filter(|value| value.space == Space::Register && value.version == 0)
                {
                    let Some(&register) = bank
                        .iter()
                        .chain(floating)
                        .find(|&&reg| input.name.as_deref() == Some(reg))
                    else {
                        continue;
                    };
                    if floating.contains(&register)
                        && input.size == 16
                        && matches!(insn.op, Op::Copy | Op::Phi)
                    {
                        wide_aliases.insert(register);
                        continue;
                    }
                    let bytes = register_args.entry(register).or_insert(input.size);
                    if floating.contains(&register)
                        && (*bytes != input.size || !matches!(input.size, 4 | 8))
                    {
                        return None;
                    }
                    *bytes = (*bytes).max(input.size);
                }
            }
            if wide_aliases
                .iter()
                .any(|name| !register_args.contains_key(name))
            {
                return None;
            }
            // With independent banks the output order is explicitly a register
            // order. Win64 can recover positions, but demands one bank per slot.
            let arguments: Vec<_> = if convention == CallingConvention::Win64 {
                bank.iter()
                    .zip(floating)
                    .map(
                        |(&int, &fp)| match (register_args.get(int), register_args.get(fp)) {
                            (Some(&bytes), None) => Some(AbiArgument::in_register(int, bytes)),
                            (None, Some(&bytes)) => Some(AbiArgument::in_register(fp, bytes)),
                            _ => None,
                        },
                    )
                    .take_while(Option::is_some)
                    .flatten()
                    .collect()
            } else {
                [bank, floating]
                    .into_iter()
                    .flat_map(|bank| {
                        bank.iter()
                            .map(|&name| {
                                register_args
                                    .get(name)
                                    .map(|&bytes| AbiArgument::in_register(name, bytes))
                            })
                            .take_while(Option::is_some)
                            .flatten()
                    })
                    .collect()
            };
            (arguments.len() == register_args.len()).then_some((
                target,
                ScalarAbi {
                    arguments,
                    variadic: false,
                    result: Some(AbiRegister {
                        name: fp,
                        bytes: width,
                    }),
                },
            ))
        })
        .collect()
}

fn caller_float_width(suffix: &[ZirInsn], fp: &str, gp: &str) -> Option<u16> {
    let mut width = None;
    let mut gp_live = true;
    let mut fp_live = true;
    for insn in suffix {
        if insn.op == Op::Return {
            return width;
        }
        if matches!(insn.op, Op::Call | Op::CallInd | Op::Unimplemented) {
            return None;
        }
        if gp_live
            && insn
                .inputs
                .iter()
                .any(|value| value.name.as_deref() == Some(gp))
        {
            return None;
        }
        if fp_live
            && fp_consumer(insn.op)
            && let Some(input) = insn
                .inputs
                .iter()
                .find(|value| value.name.as_deref() == Some(fp))
        {
            if width.is_some_and(|prior| prior != input.size) {
                return None;
            }
            width = Some(input.size);
        }
        match insn.output.as_ref().and_then(|value| value.name.as_deref()) {
            Some(name) if name == gp => gp_live = false,
            Some(name) if name == fp => fp_live = false,
            _ => {}
        }
    }
    None
}

/// Retain the floating-point result if every reachable return agrees on its
/// width and the integer result register is an entry value or an ABI clobber.
/// Ambiguous scalar/vector returns keep their original integer candidate.
pub(crate) fn choose_scalar_return(code: &mut ZirFunction) -> Option<u16> {
    fn fp_width(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        remaining: &mut usize,
    ) -> Option<u16> {
        *remaining = remaining.checked_sub(1)?;
        let insn = definitions.get(&key(value))?;
        let out = insn.output.as_ref()?;
        if matches!(out.size, 4 | 8) && (fp_producer(insn.op) || insn.op == Op::Call) {
            return Some(out.size);
        }
        let inputs = match insn.op {
            Op::Copy if insn.note.is_none() => insn.inputs.as_slice(),
            Op::Phi => insn.inputs.as_slice(),
            Op::Select => insn.inputs.get(1..)?,
            _ => return None,
        };
        let (first, rest) = inputs.split_first()?;
        let width = fp_width(first, definitions, remaining)?;
        if out.size != width
            || rest
                .iter()
                .any(|value| fp_width(value, definitions, remaining) != Some(width))
        {
            return None;
        }
        Some(width)
    }
    fn gp_unchanged(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        remaining: &mut usize,
    ) -> bool {
        if *remaining == 0 || value.space != Space::Register {
            return false;
        }
        *remaining -= 1;
        if value.version == 0 {
            return true;
        }
        match definitions
            .get(&key(value))
            .map(|insn| (insn.op, insn.inputs.as_slice()))
        {
            Some((Op::Clobber, _)) => true,
            Some((Op::Phi | Op::Copy, inputs)) => {
                !inputs.is_empty()
                    && inputs.iter().all(|input| {
                        input.size == value.size
                            && input.base_key() == value.base_key()
                            && gp_unchanged(input, definitions, remaining)
                    })
            }
            _ => false,
        }
    }
    let dom = DomTree::compute(code);
    let definitions = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let output = insn.output.as_ref()?;
            (output.version != 0).then_some((key(output), insn))
        })
        .collect::<BTreeMap<_, _>>();
    let other_uses = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter(|insn| insn.op != Op::Return)
        .flat_map(|insn| &insn.inputs)
        .filter(|value| value.space == Space::Register)
        .map(key)
        .collect::<BTreeSet<_>>();
    let mut widths = BTreeSet::new();
    let mut valid = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .all(|insn| insn.op != Op::Unimplemented);
    for ret in code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter(|insn| insn.op == Op::Return)
    {
        if let [gp, fp] = ret.inputs.as_slice()
            && (gp_unchanged(gp, &definitions, &mut 64)
                || (other_uses.contains(&key(gp))
                    && definitions.get(&key(gp)).is_some_and(|definition| {
                        matches!(definition.op, Op::Copy | Op::ZExt)
                            && definition
                                .output
                                .as_ref()
                                .is_some_and(|output| output.size < gp.size)
                    })))
            && !other_uses.contains(&key(fp))
            && let Some(width) = fp_width(fp, &definitions, &mut 64)
        {
            widths.insert(width);
        } else {
            valid = false;
            break;
        }
    }
    let chosen = if valid && widths.len() == 1 {
        widths.first().copied()
    } else {
        None
    };
    for ret in code
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.insns)
        .filter(|insn| insn.op == Op::Return && insn.inputs.len() == 2)
    {
        if let Some(width) = chosen {
            let mut result = ret.inputs.pop().expect("floating candidate");
            result.size = width;
            ret.inputs = vec![result];
        } else {
            ret.inputs.truncate(1);
        }
    }
    chosen
}
