//! Bind scalar call values to physical registers before assigning SSA versions.

use crate::hir::ReturnEvidence;
use std::collections::{BTreeMap, BTreeSet};
use zeus_ir::{
    DomTree, Op, Space, VarNode, ZirFunction, ZirInsn, attach_call_arguments_with_varargs,
    attach_call_arguments_written_only,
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

pub(crate) const X86_PAIR_RESULT: &str = "x86_edx_eax_pair";

pub(crate) fn is_x86_pair_candidate(code: &ZirFunction) -> bool {
    if code.architecture != zeus_core::arch::Architecture::X86 {
        return false;
    }
    let has_pair_producer = code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        matches!(
            i.op,
            Op::X86Flags(
                zeus_ir::x86::FlagOperation::AddCarry | zeus_ir::x86::FlagOperation::SubtractBorrow
            ) | Op::SMulH
                | Op::UMulH
        ) || (i.op == Op::X86Divide { signed: true } || i.op == Op::X86Divide { signed: false })
            || (i.output.as_ref().and_then(|o| o.name.as_deref()) == Some("edx")
                && matches!(
                    i.op,
                    Op::AShr | Op::LShr | Op::Shl | Op::Or | Op::Xor | Op::Add | Op::Sub
                )
                && i.inputs.iter().any(|v| v.name.as_deref() == Some("edx")))
    });
    if !has_pair_producer {
        return false;
    }
    let writes_edx = code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        i.output
            .as_ref()
            .is_some_and(|o| o.space == Space::Register && o.name.as_deref() == Some("edx"))
    });
    let writes_eax = code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        i.output
            .as_ref()
            .is_some_and(|o| o.space == Space::Register && o.name.as_deref() == Some("eax"))
    });
    writes_eax && writes_edx
}

pub(crate) fn finalize_x86_pair_return(code: &mut ZirFunction) -> bool {
    if code.architecture != zeus_core::arch::Architecture::X86 {
        return false;
    }
    let dom = DomTree::compute(code);
    let definitions: BTreeMap<Key, &ZirInsn> = code
        .blocks
        .iter()
        .filter(|b| dom.idom[b.id].is_some())
        .flat_map(|b| &b.insns)
        .filter_map(|i| {
            let out = i.output.as_ref()?;
            (out.version != 0).then_some((key(out), i))
        })
        .collect();
    let is_defined_pair_val = |v: &VarNode| -> bool {
        if v.version == 0 {
            return false;
        }
        definitions.get(&key(v)).is_some_and(|d| {
            !matches!(
                d.op,
                Op::Clobber | Op::Call | Op::CallInd | Op::Unimplemented
            )
        })
    };
    let mut has_ret = false;
    let mut valid_pair = true;
    for ret in code
        .blocks
        .iter()
        .filter(|b| dom.idom[b.id].is_some())
        .flat_map(|b| &b.insns)
        .filter(|i| i.op == Op::Return)
    {
        if let [lo, hi] = ret.inputs.as_slice()
            && lo.name.as_deref() == Some("eax")
            && hi.name.as_deref() == Some("edx")
            && is_defined_pair_val(lo)
            && is_defined_pair_val(hi)
        {
            has_ret = true;
        } else {
            valid_pair = false;
            break;
        }
    }
    let accepted = has_ret && valid_pair;
    for ret in code
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.insns)
        .filter(|i| i.op == Op::Return && i.inputs.len() == 2)
    {
        if accepted {
            ret.note = Some(X86_PAIR_RESULT.into());
        } else {
            ret.inputs.truncate(1);
        }
    }
    accepted
}

pub(crate) fn fold_x86_pic_thunk_calls(
    analysis: &zeus_analysis::analysis::Analysis,
    zir: &mut ZirFunction,
) {
    if zir.architecture != zeus_core::arch::Architecture::X86 {
        return;
    }
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&analysis.bytes);
    for block in &mut zir.blocks {
        for insn in &mut block.insns {
            if insn.op != Op::Call {
                continue;
            }
            let Some(target) = insn
                .inputs
                .first()
                .filter(|v| v.space == Space::Constant)
                .map(|v| v.offset)
            else {
                continue;
            };
            let Some(pic_reg) = zeus_analysis::analysis::detect_x86_pic_thunk_reg(
                target,
                &analysis.layout,
                payload,
            ) else {
                continue;
            };
            let insn_size = analysis
                .instructions
                .binary_search_by_key(&insn.address, |row| row.address)
                .ok()
                .map(|idx| u64::from(analysis.instructions[idx].size))
                .filter(|&sz| sz > 0)
                .unwrap_or(5);
            let next_pc = insn.address.wrapping_add(insn_size);
            insn.op = Op::Copy;
            insn.output = Some(VarNode::reg(pic_reg, 4));
            insn.inputs = vec![VarNode::constant(next_pc, 4)];
            insn.note = Some("x86_pic_thunk".into());
        }
    }
}

pub(crate) fn clear_void_clobbered_returns(code: &mut ZirFunction, convention: CallingConvention) {
    clear_void_clobbered_returns_inner(code, convention, false);
}

pub(crate) fn clear_void_clobbered_returns_for_export(
    code: &mut ZirFunction,
    convention: CallingConvention,
) {
    clear_void_clobbered_returns_inner(code, convention, true);
}

pub(crate) fn is_void_clobbered_or_uninit_return(
    code: &ZirFunction,
    convention: CallingConvention,
) -> bool {
    should_clear_void_returns(code, convention, false)
}

fn clear_void_clobbered_returns_inner(
    code: &mut ZirFunction,
    convention: CallingConvention,
    preserve_partial_writes: bool,
) {
    if should_clear_void_returns(code, convention, preserve_partial_writes) {
        for insn in code.blocks.iter_mut().flat_map(|b| &mut b.insns) {
            if insn.op == Op::Return {
                insn.inputs.clear();
            }
        }
    }
}

fn should_clear_void_returns(
    code: &ZirFunction,
    convention: CallingConvention,
    preserve_partial_writes: bool,
) -> bool {
    fn strictly_clobbered(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        budget: &mut usize,
    ) -> bool {
        if *budget == 0 || value.version == 0 {
            return false;
        }
        *budget -= 1;
        match definitions.get(&key(value)) {
            Some(def) if def.op == Op::Clobber => true,
            Some(def) if def.op == Op::Phi => {
                !def.inputs.is_empty()
                    && def
                        .inputs
                        .iter()
                        .all(|v| strictly_clobbered(v, definitions, budget))
            }
            Some(def)
                if def.op == Op::Copy
                    && def
                        .inputs
                        .first()
                        .is_some_and(|prior| prior.base_key() == value.base_key()) =>
            {
                strictly_clobbered(&def.inputs[0], definitions, budget)
            }
            _ => false,
        }
    }
    fn strictly_uninit_or_clobbered(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        allow_uninit_rax: bool,
        budget: &mut usize,
    ) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if value.version == 0 {
            return allow_uninit_rax
                && value.space == Space::Register
                && matches!(value.name.as_deref(), Some("rax" | "eax"));
        }
        match definitions.get(&key(value)) {
            Some(def) if def.op == Op::Clobber => true,
            Some(def) if def.op == Op::Phi => {
                !def.inputs.is_empty()
                    && def.inputs.iter().all(|v| {
                        strictly_uninit_or_clobbered(v, definitions, allow_uninit_rax, budget)
                    })
            }
            Some(def)
                if def.op == Op::Copy
                    && def
                        .inputs
                        .first()
                        .is_some_and(|prior| prior.base_key() == value.base_key()) =>
            {
                strictly_uninit_or_clobbered(&def.inputs[0], definitions, allow_uninit_rax, budget)
            }
            _ => false,
        }
    }
    fn reaches_uninit_rax(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        budget: &mut usize,
    ) -> bool {
        if *budget == 0 || value.space != Space::Register {
            return false;
        }
        if !matches!(value.name.as_deref(), Some("rax" | "eax")) {
            return false;
        }
        if value.version == 0 {
            return true;
        }
        *budget -= 1;
        match definitions.get(&key(value)) {
            Some(def) if def.op == Op::Phi => def
                .inputs
                .iter()
                .any(|v| reaches_uninit_rax(v, definitions, budget)),
            Some(def)
                if def.op == Op::Copy
                    && def
                        .inputs
                        .first()
                        .is_some_and(|prior| prior.base_key() == value.base_key()) =>
            {
                reaches_uninit_rax(&def.inputs[0], definitions, budget)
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
    let has_reachable_ret = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .any(|insn| insn.op == Op::Return);
    if !has_reachable_ret {
        return false;
    }
    let has_side_effects = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .any(|insn| {
            matches!(
                insn.op,
                Op::Call | Op::CallInd | Op::Store | Op::Atomic(_) | Op::X86String { .. }
            )
        });
    let allow_uninit_rax = has_side_effects
        && matches!(
            convention,
            CallingConvention::SysVAmd64
                | CallingConvention::Win64
                | CallingConvention::Cdecl
                | CallingConvention::Stdcall
                | CallingConvention::Fastcall
                | CallingConvention::Thiscall
        );
    let is_clobbered_call = |value: &VarNode| -> bool {
        if value.version == 0 {
            return false;
        }
        definitions
            .get(&key(value))
            .is_some_and(|d| matches!(d.op, Op::Call | Op::CallInd | Op::Clobber))
    };
    let should_clear = if preserve_partial_writes {
        code.blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
            .filter(|insn| insn.op == Op::Return)
            .all(|ret| {
                ret.inputs.is_empty()
                    || (ret.inputs.len() == 1
                        && strictly_uninit_or_clobbered(
                            &ret.inputs[0],
                            &definitions,
                            allow_uninit_rax,
                            &mut 64,
                        ))
            })
    } else {
        let mut any_reaches_uninit_rax = false;
        for ret in code
            .blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
            .filter(|insn| insn.op == Op::Return)
        {
            if ret.inputs.len() == 1
                && allow_uninit_rax
                && reaches_uninit_rax(&ret.inputs[0], &definitions, &mut 64)
            {
                any_reaches_uninit_rax = true;
            }
        }
        let all_clobbered = code
            .blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
            .filter(|insn| insn.op == Op::Return)
            .all(|ret| {
                ret.inputs.is_empty()
                    || (ret.inputs.len() == 1
                        && strictly_clobbered(&ret.inputs[0], &definitions, &mut 64))
            });
        all_clobbered || any_reaches_uninit_rax
    };
    let _ = is_clobbered_call;
    should_clear
}

pub(crate) fn format_arg_index_for_import(norm_name: &str) -> Option<(usize, bool)> {
    match norm_name {
        "printf" | "vprintf" | "wprintf" | "SDL_SetError" | "SDL_SetError_REAL"
        | "sqlite3_mprintf" => Some((0, false)),
        "fprintf" | "sprintf" | "dprintf" | "asprintf" | "sqlite3ErrorMsg" | "BIO_printf"
        | "err" | "errx" | "warn" | "warnx" | "syslog" | "wsprintfA" | "wsprintfW"
        | "_sprintf_p" => Some((1, false)),
        "snprintf" | "_snprintf" | "swprintf" | "_snwprintf" | "sqlite3_snprintf"
        | "BIO_snprintf" | "ERR_set_error" | "error" => Some((2, false)),
        "__printf_chk" => Some((1, false)),
        "__fprintf_chk" => Some((2, false)),
        "__sprintf_chk" => Some((3, false)),
        "__snprintf_chk" => Some((4, false)),
        "sscanf" | "fscanf" | "swscanf" | "fwscanf" => Some((1, true)),
        "scanf" | "wscanf" => Some((0, true)),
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
    pub regparm_regs: &'a BTreeMap<u64, Vec<&'static str>>,
    pub arities: &'a BTreeMap<u64, usize>,
    pub variadic: &'a BTreeSet<u64>,
    pub fixed_vararg_arities: &'a BTreeMap<u64, usize>,
    pub sret_x8: &'a BTreeSet<u64>,
    pub go_write_barriers: &'a BTreeSet<u64>,
    pub debug_void: &'a BTreeSet<u64>,
    pub vararg_hints: &'a BTreeMap<u64, Vec<VarargKind>>,
    pub indirect_call_arities: &'a BTreeMap<u64, usize>,
}

fn xtensa_reg_index(name: &str) -> Option<usize> {
    name.strip_prefix('a')
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n < 16)
}

fn attach_xtensa_windowed_calls(
    code: &mut ZirFunction,
    arities: &BTreeMap<u64, usize>,
    debug_void: &BTreeSet<u64>,
) {
    let n = code.blocks.len();
    let order = {
        let mut visited = vec![false; n];
        let mut post = Vec::with_capacity(n);
        let mut stack: Vec<(usize, bool)> = Vec::new();
        if code.entry < n {
            stack.push((code.entry, false));
        }
        while let Some((bid, done)) = stack.pop() {
            if done {
                post.push(bid);
                continue;
            }
            if bid >= n || visited[bid] {
                continue;
            }
            visited[bid] = true;
            stack.push((bid, true));
            for &succ in code.blocks[bid].successors.iter().rev() {
                if succ < n && !visited[succ] {
                    stack.push((succ, false));
                }
            }
        }
        post.reverse();
        post
    };
    let mut mask_in: Vec<Option<u16>> = vec![None; n];
    let mut mask_out: Vec<Option<u16>> = vec![None; n];
    if code.entry < n {
        mask_in[code.entry] = Some(0);
    }
    let reg_bit = |v: &VarNode| -> Option<usize> {
        if v.space != Space::Register {
            return None;
        }
        xtensa_reg_index(v.name.as_deref()?)
    };
    let win_args = |inc: usize| -> &'static [&'static str] {
        match inc {
            4 => &["a6", "a7", "a8", "a9", "a10", "a11"],
            8 => &["a10", "a11", "a12", "a13", "a14", "a15"],
            12 => &["a14", "a15"],
            _ => &["a2", "a3", "a4", "a5", "a6", "a7"],
        }
    };
    for _ in 0..8 {
        let mut changed = false;
        for &bid in &order {
            let incoming = if bid == code.entry {
                Some(0)
            } else {
                let mut acc: Option<u16> = None;
                for &p in &code.blocks[bid].predecessors {
                    if let Some(m) = mask_out.get(p).copied().flatten() {
                        acc = Some(match acc {
                            None => m,
                            Some(cur) => cur & m,
                        });
                    }
                }
                acc
            };
            if incoming != mask_in[bid] {
                mask_in[bid] = incoming;
                changed = true;
            }
            let mut cur = incoming.unwrap_or(0);
            let insns = &code.blocks[bid].insns;
            let mut pending_win: Option<(u64, usize)> = None;
            for insn in insns {
                if insn.op == Op::CallOther {
                    if insn.note.as_deref() == Some("pcodeop:xtensa_call_win") {
                        let inc = insn
                            .inputs
                            .first()
                            .filter(|v| v.space == Space::Constant)
                            .map_or(0, |v| v.offset as usize);
                        pending_win = Some((insn.address, inc));
                    }
                    continue;
                }
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    let inc = pending_win
                        .take()
                        .filter(|&(a, _)| a == insn.address)
                        .map_or(0, |(_, w)| w);
                    let preserve_mask = if matches!(inc, 4 | 8 | 12) {
                        (1u16 << inc) - 1
                    } else {
                        1u16 << 1 // preserve sp (a1)
                    };
                    cur &= preserve_mask;
                    let ret_slot = inc + 2;
                    if ret_slot < 16 {
                        cur |= 1u16 << ret_slot;
                    }
                } else if let Some(out) = &insn.output
                    && let Some(idx) = reg_bit(out)
                {
                    cur |= 1u16 << idx;
                }
            }
            if mask_out[bid] != Some(cur) {
                mask_out[bid] = Some(cur);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (bid, block) in code.blocks.iter_mut().enumerate() {
        let mut cur = mask_in[bid].unwrap_or(0);
        let orig = std::mem::take(&mut block.insns);
        let mut remove = vec![false; orig.len()];
        let mut call_patches: Vec<(usize, usize, usize, bool)> = Vec::new();
        let mut last_win: Option<(usize, u64, usize)> = None;

        for (i, insn) in orig.iter().enumerate() {
            if insn.op == Op::CallOther {
                match insn.note.as_deref() {
                    Some("pcodeop:xtensa_entry" | "pcodeop:xtensa_retw") => {
                        remove[i] = true;
                    }
                    Some("pcodeop:xtensa_call_win") => {
                        let inc = insn
                            .inputs
                            .first()
                            .filter(|v| v.space == Space::Constant)
                            .map_or(0, |v| v.offset as usize);
                        last_win = Some((i, insn.address, inc));
                        remove[i] = true;
                    }
                    _ => {}
                }
                continue;
            }
            if matches!(insn.op, Op::Call | Op::CallInd) {
                let inc = last_win
                    .take()
                    .filter(|&(_, a, _)| a == insn.address)
                    .map_or(0, |(_, _, w)| w);
                let args = win_args(inc);
                let target_opt = (insn.op == Op::Call)
                    .then(|| {
                        insn.inputs
                            .first()
                            .filter(|v| v.space == Space::Constant)
                            .map(|v| v.offset)
                    })
                    .flatten();
                let is_void = target_opt.is_some_and(|t| debug_void.contains(&t));
                let link_name = match inc {
                    4 => "a4",
                    8 => "a8",
                    12 => "a12",
                    _ => "a0",
                };
                // Drop the `a{N} = inst_next` return-address write emitted at the same PC.
                for j in (i.saturating_sub(4)..i).rev() {
                    let prev = &orig[j];
                    if prev.address != insn.address {
                        break;
                    }
                    if prev.op == Op::Copy
                        && prev.output.as_ref().and_then(|o| o.name.as_deref()) == Some(link_name)
                        && prev.inputs.len() == 1
                        && prev.inputs[0].space == Space::Constant
                    {
                        remove[j] = true;
                    }
                }
                let arg_count = match target_opt.and_then(|t| arities.get(&t).copied()) {
                    Some(known) => known.min(args.len()),
                    None => (0..args.len())
                        .take_while(|&k| {
                            let ridx = inc + 2 + k;
                            ridx < 16 && (cur & (1u16 << ridx)) != 0
                        })
                        .count(),
                };
                call_patches.push((i, inc, arg_count, is_void));
                let preserve_mask = if matches!(inc, 4 | 8 | 12) {
                    (1u16 << inc) - 1
                } else {
                    1u16 << 1
                };
                cur &= preserve_mask;
                if !is_void && inc + 2 < 16 {
                    cur |= 1u16 << (inc + 2);
                }
            } else if let Some(out) = &insn.output
                && let Some(idx) = reg_bit(out)
            {
                // Ignore the `a{N} = inst_next` link write when tracking written arg regs.
                let is_next_pc_link = insn.op == Op::Copy
                    && insn.inputs.len() == 1
                    && insn.inputs[0].space == Space::Constant
                    && matches!(idx, 0 | 4 | 8 | 12)
                    && orig.get(i + 1..orig.len().min(i + 4)).is_some_and(|tail| {
                        tail.iter().any(|after| {
                            after.address == insn.address
                                && matches!(after.op, Op::Call | Op::CallInd)
                        })
                    });
                if !is_next_pc_link {
                    cur |= 1u16 << idx;
                }
            }
        }

        let mut patched = orig;
        for (idx, inc, arg_count, is_void) in call_patches {
            let args = win_args(inc);
            let call = &mut patched[idx];
            call.inputs.truncate(1);
            for &reg in &args[..arg_count] {
                call.inputs.push(VarNode::reg(reg, 4));
            }
            call.output = (!is_void).then(|| VarNode::reg(args[0], 4));
        }
        block.insns = patched
            .into_iter()
            .enumerate()
            .filter_map(|(i, insn)| (!remove[i]).then_some(insn))
            .collect();
    }
}

fn linux_x86_64_syscall(nr: u64) -> Option<(&'static str, usize)> {
    Some(match nr {
        0 => ("read", 3),
        1 => ("write", 3),
        2 => ("open", 3),
        3 => ("close", 1),
        4 => ("stat", 2),
        5 => ("fstat", 2),
        6 => ("lstat", 2),
        7 => ("poll", 3),
        8 => ("lseek", 3),
        9 => ("mmap", 6),
        10 => ("mprotect", 3),
        11 => ("munmap", 2),
        12 => ("brk", 1),
        13 => ("rt_sigaction", 4),
        14 => ("rt_sigprocmask", 4),
        15 => ("rt_sigreturn", 0),
        16 => ("ioctl", 3),
        17 => ("pread64", 4),
        18 => ("pwrite64", 4),
        20 => ("writev", 3),
        21 => ("access", 2),
        22 => ("pipe", 1),
        24 => ("sched_yield", 0),
        32 => ("dup", 1),
        33 => ("dup2", 2),
        35 => ("nanosleep", 2),
        39 => ("getpid", 0),
        41 => ("socket", 3),
        42 => ("connect", 3),
        56 => ("clone", 5),
        57 => ("fork", 0),
        59 => ("execve", 3),
        60 => ("exit", 1),
        61 => ("wait4", 4),
        62 => ("kill", 2),
        63 => ("uname", 1),
        72 => ("fcntl", 3),
        79 => ("getcwd", 2),
        80 => ("chdir", 1),
        87 => ("unlink", 1),
        89 => ("readlink", 3),
        96 => ("gettimeofday", 2),
        102 => ("getuid", 0),
        104 => ("getgid", 0),
        107 => ("geteuid", 0),
        108 => ("getegid", 0),
        158 => ("arch_prctl", 2),
        186 => ("gettid", 0),
        200 => ("tkill", 2),
        202 => ("futex", 6),
        218 => ("set_tid_address", 1),
        228 => ("clock_gettime", 2),
        231 => ("exit_group", 1),
        234 => ("tgkill", 3),
        257 => ("openat", 4),
        262 => ("newfstatat", 4),
        273 => ("set_robust_list", 2),
        292 => ("dup3", 3),
        293 => ("pipe2", 2),
        302 => ("prlimit64", 4),
        318 => ("getrandom", 3),
        _ => return None,
    })
}

fn linux_arm64_syscall(nr: u64) -> Option<(&'static str, usize)> {
    Some(match nr {
        56 => ("openat", 4),
        57 => ("close", 1),
        63 => ("read", 3),
        64 => ("write", 3),
        93 => ("exit", 1),
        94 => ("exit_group", 1),
        98 => ("futex", 6),
        101 => ("nanosleep", 2),
        113 => ("clock_gettime", 2),
        129 => ("kill", 2),
        131 => ("tgkill", 3),
        134 => ("rt_sigaction", 4),
        135 => ("rt_sigprocmask", 4),
        172 => ("getpid", 0),
        178 => ("gettid", 0),
        215 => ("munmap", 2),
        222 => ("mmap", 6),
        226 => ("mprotect", 3),
        _ => return None,
    })
}

fn attach_linux_syscall_arguments(code: &mut ZirFunction, convention: CallingConvention) {
    let is_x64 = convention == CallingConvention::SysVAmd64
        && code.architecture == zeus_core::arch::Architecture::X86_64;
    let is_a64 = convention == CallingConvention::Aapcs64
        && code.architecture == zeus_core::arch::Architecture::Arm64;
    if !is_x64 && !is_a64 {
        return;
    }
    let has_syscall = code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        i.op == Op::CallOther
            && matches!(
                i.note.as_deref(),
                Some("pcodeop:x86_syscall" | "pcodeop:arm64_svc")
            )
    });
    if !has_syscall {
        return;
    }
    let nr_key = if is_x64 {
        VarNode::reg("rax", 8).base_key()
    } else {
        VarNode::reg("x8", 8).base_key()
    };
    let ret_name = if is_x64 { "rax" } else { "x0" };
    let ret_key = VarNode::reg(ret_name, 8).base_key();
    let arg_regs: &[&str] = if is_x64 {
        &["rdi", "rsi", "rdx", "r10", "r8", "r9"]
    } else {
        &["x0", "x1", "x2", "x3", "x4", "x5"]
    };

    let mut block_out: Vec<BTreeMap<(Space, u64), u64>> = vec![BTreeMap::new(); code.blocks.len()];
    let mut block_in: Vec<BTreeMap<(Space, u64), u64>> = vec![BTreeMap::new(); code.blocks.len()];
    let eval_const = |insn: &ZirInsn, env: &BTreeMap<(Space, u64), u64>| -> Option<u64> {
        let lookup = |v: &VarNode| -> Option<u64> {
            if v.space == Space::Constant {
                Some(v.offset)
            } else {
                env.get(&v.base_key()).copied()
            }
        };
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Copy | Op::ZExt, [a]) => lookup(a),
            (Op::SExt, [a]) => {
                let raw = lookup(a)?;
                let bits = u32::from(a.size.clamp(1, 8)) * 8;
                if bits >= 64 {
                    Some(raw)
                } else {
                    Some(((raw << (64 - bits)) as i64 >> (64 - bits)) as u64)
                }
            }
            (Op::Xor | Op::Sub, [a, b]) if a == b => Some(0),
            (Op::Xor, [a, b]) => Some(lookup(a)? ^ lookup(b)?),
            (Op::Sub, [a, b]) => Some(lookup(a)?.wrapping_sub(lookup(b)?)),
            (Op::Add, [a, b]) => Some(lookup(a)?.wrapping_add(lookup(b)?)),
            _ => None,
        }
    };

    // Two-pass forward constant propagation across single-predecessor / uniform-predecessor edges.
    for _pass in 0..2 {
        for bid in 0..code.blocks.len() {
            let preds = &code.blocks[bid].predecessors;
            let mut env = if preds.is_empty() {
                BTreeMap::new()
            } else if preds.len() == 1 {
                block_out.get(preds[0]).cloned().unwrap_or_default()
            } else {
                let mut merged = block_out.get(preds[0]).cloned().unwrap_or_default();
                for &p in &preds[1..] {
                    let other = block_out.get(p);
                    merged.retain(|k, v| other.and_then(|m| m.get(k)) == Some(v));
                }
                merged
            };
            block_in[bid] = env.clone();
            for insn in &code.blocks[bid].insns {
                if matches!(insn.op, Op::Call | Op::CallInd | Op::CallOther) {
                    env.remove(&ret_key);
                }
                if let Some(out) = &insn.output {
                    let k = out.base_key();
                    if let Some(val) = eval_const(insn, &env) {
                        env.insert(k, val);
                    } else {
                        env.remove(&k);
                    }
                }
            }
            block_out[bid] = env;
        }
    }

    for (bid, block) in code.blocks.iter_mut().enumerate() {
        let mut env = block_in[bid].clone();
        for insn in &mut block.insns {
            if insn.op == Op::CallOther {
                let matched = match insn.note.as_deref() {
                    Some("pcodeop:x86_syscall") if is_x64 => env
                        .get(&nr_key)
                        .copied()
                        .map(|nr| (nr, linux_x86_64_syscall(nr))),
                    Some("pcodeop:arm64_svc")
                        if is_a64
                            && insn
                                .inputs
                                .first()
                                .is_some_and(|v| v.space == Space::Constant && v.offset == 0) =>
                    {
                        env.get(&nr_key)
                            .copied()
                            .map(|nr| (nr, linux_arm64_syscall(nr)))
                    }
                    _ => None,
                };
                if let Some((nr, resolved)) = matched {
                    if let Some((name, arity)) = resolved {
                        let count = arity.min(arg_regs.len());
                        insn.inputs = arg_regs[..count]
                            .iter()
                            .map(|&r| VarNode::reg(r, 8))
                            .collect();
                        insn.output = Some(VarNode::reg(ret_name, 8));
                        insn.note = Some(format!("pcodeop:sys_{name}"));
                    } else if is_x64 {
                        insn.inputs = vec![VarNode::constant(nr, 8)];
                        insn.output = Some(VarNode::reg(ret_name, 8));
                    }
                }
            }
            if matches!(insn.op, Op::Call | Op::CallInd | Op::CallOther) {
                env.remove(&ret_key);
            }
            if let Some(out) = &insn.output {
                let k = out.base_key();
                if let Some(val) = eval_const(insn, &env) {
                    env.insert(k, val);
                } else {
                    env.remove(&k);
                }
            }
        }
    }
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
                    && !(matches!(
                        self.convention,
                        CallingConvention::SysVAmd64
                            | CallingConvention::Win64
                            | CallingConvention::Aapcs64
                    ) && code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
                        i.op == Op::Call
                            && i.inputs
                                .first()
                                .is_some_and(|v| v.space == Space::Constant && v.offset == *target)
                            && self.vararg_hints.contains_key(&i.address)
                    }))
            })
            .collect();
        if self.convention == CallingConvention::XtensaAbi {
            attach_xtensa_windowed_calls(code, self.arities, self.debug_void);
        } else if matches!(
            self.convention,
            CallingConvention::GoAbiX64 | CallingConvention::GoAbiArm64
        ) {
            attach_call_arguments_written_only(code, gp, self.arities, &legacy_variadic);
        } else {
            attach_call_arguments_with_varargs(code, gp, self.arities, &legacy_variadic);
        }
        attach_linux_syscall_arguments(code, self.convention);
        let declared = self.layouts.get(&address);
        let floating = floating_registers(self.convention);
        let fp_result = zeus_types::float_return_register(self.convention);
        let is_x86_32 = matches!(
            self.convention,
            CallingConvention::Cdecl
                | CallingConvention::Stdcall
                | CallingConvention::Fastcall
                | CallingConvention::Thiscall
        );
        let has_scalar_fp = fp_result.is_some()
            && code
                .blocks
                .iter()
                .flat_map(|block| &block.insns)
                .any(|insn| {
                    fp_producer(insn.op)
                        || fp_consumer(insn.op)
                        || (insn.op == Op::CallOther
                            && insn.note.as_deref().is_some_and(|n| {
                                matches!(n, "pcodeop:float2float" | "pcodeop:fabs" | "pcodeop:rint")
                            }))
                        || insn.output.as_ref().is_some_and(|out| {
                            (matches!(out.size, 4 | 8)
                                || (insn.op == Op::ZExt
                                    && insn
                                        .inputs
                                        .first()
                                        .is_some_and(|v| matches!(v.size, 4 | 8))))
                                && out.name.as_deref().is_some_and(|name| {
                                    floating.contains(&name) || (is_x86_32 && name == "st0")
                                })
                        })
                        || call_layout(insn, self.layouts).is_some_and(|layout| {
                            layout.arguments.iter().any(|slot| {
                                slot.location
                                    .register()
                                    .is_some_and(|name| floating.contains(&name))
                            }) || layout.result.is_some_and(|slot| {
                                floating.contains(&slot.name) || (is_x86_32 && slot.name == "st0")
                            })
                        })
                });
        let void_root = self.debug_void.contains(&address);
        let trial = infer_return && declared.is_none() && !void_root && has_scalar_fp;
        let has_indirect_stack_conv = matches!(
            self.convention,
            CallingConvention::Win64 | CallingConvention::SysVAmd64
        ) && code
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .any(|insn| insn.op == Op::CallInd);
        let has_x86_calls = is_x86_32
            && code
                .blocks
                .iter()
                .flat_map(|b| &b.insns)
                .any(|i| matches!(i.op, Op::Call | Op::CallInd));
        if self.convention != CallingConvention::XtensaAbi
            && !has_scalar_fp
            && !has_indirect_stack_conv
            && !has_x86_calls
            && declared.is_none()
            && self.layouts.is_empty()
            && self.stack_arguments.is_empty()
            && self.regparm_regs.is_empty()
            && self.debug_void.is_empty()
            && self.go_write_barriers.is_empty()
            && self.sret_x8.is_empty()
            && self.variadic.is_empty()
        {
            return false;
        }
        let has_stack = has_indirect_stack_conv
            || has_x86_calls
            || !self.variadic.is_empty()
            || self.layouts.values().any(|layout| {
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
        let read_reg_keys: std::collections::HashSet<(zeus_ir::Space, u64)> = code
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .flat_map(|insn| &insn.inputs)
            .filter(|v| v.space == zeus_ir::Space::Register)
            .map(zeus_ir::VarNode::base_key)
            .collect();
        let mut next_temp = u64::MAX;
        for block in &mut code.blocks {
            let block_has_preds = !block.predecessors.is_empty();
            let mut tail_void = None;
            let orig_len = block.insns.len();
            let orig_insns = std::mem::take(&mut block.insns);
            let mut prepared = Vec::with_capacity(orig_len);
            for (insn_pos, mut insn) in orig_insns.iter().cloned().enumerate() {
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
                        let fp_bytes = if self.convention == CallingConvention::TiC28xAbi {
                            4
                        } else {
                            8
                        };
                        insn.inputs.push(VarNode::reg(
                            fp_result.expect("supported result bank"),
                            fp_bytes,
                        ));
                    }
                }
                let layout = call_layout(&insn, self.layouts);
                let sp = insn
                    .note
                    .as_deref()
                    .and_then(|note| note.strip_prefix("call_sp:"))
                    .and_then(|value| value.parse::<i64>().ok());
                let ret_addr_bytes = if self.convention == CallingConvention::MipsO32 {
                    0
                } else if is_x86_32 {
                    4
                } else {
                    8
                };
                let stack_ptr_bytes = if is_x86_32 { 4 } else { 8 };
                if let Some(layout) = layout {
                    let dyn_cands = if is_x86_32 && sp.is_none() {
                        Some(collect_x86_32_call_candidates(&prepared, None))
                    } else {
                        None
                    };
                    if sp.is_some()
                        || dyn_cands.is_some()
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
                                    // The callee's entry SP includes the return address.
                                    let rel = offset - ret_addr_bytes;
                                    if let Some(cur_sp) = sp {
                                        let abs_off = cur_sp.saturating_add(rel);
                                        if let Some(value) = outgoing_stack_value_ext(
                                            &prepared, abs_off, slot.bytes, is_x86_32,
                                        ) {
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
                                            inputs: vec![VarNode::stack(abs_off, stack_ptr_bytes)],
                                            note: None,
                                        });
                                        value
                                    } else if let Some(cands) = dyn_cands.as_ref()
                                        && let Some(cand) = cands.iter().find(|c| {
                                            c.rel == rel
                                                && (c.val.size == slot.bytes
                                                    || (c.val.size <= 4 && slot.bytes < c.val.size))
                                        })
                                        && let Some(captured) = capture_or_reuse_candidate(
                                            &mut prepared,
                                            cand,
                                            &mut temporaries,
                                            &mut next_temp,
                                        )
                                    {
                                        insn.inputs.push(captured);
                                        continue;
                                    } else {
                                        // Dynamic ESP with no matching outgoing store; emit zero placeholder?
                                        // Better to load from [esp + rel] so semantics stay intact.
                                        while !temporaries.insert(next_temp) {
                                            next_temp -= 1;
                                        }
                                        let ptr_val = if rel == 0 {
                                            VarNode::reg("esp", stack_ptr_bytes)
                                        } else {
                                            let pt = VarNode::temp(next_temp, stack_ptr_bytes);
                                            next_temp -= 1;
                                            let (op, mag) = if rel >= 0 {
                                                (Op::Add, rel as u64)
                                            } else {
                                                (Op::Sub, rel.unsigned_abs())
                                            };
                                            prepared.push(ZirInsn {
                                                address: insn.address,
                                                op,
                                                output: Some(pt.clone()),
                                                inputs: vec![
                                                    VarNode::reg("esp", stack_ptr_bytes),
                                                    VarNode::constant(mag, stack_ptr_bytes),
                                                ],
                                                note: None,
                                            });
                                            pt
                                        };
                                        while !temporaries.insert(next_temp) {
                                            next_temp -= 1;
                                        }
                                        let value = VarNode::temp(next_temp, slot.bytes);
                                        next_temp -= 1;
                                        prepared.push(ZirInsn {
                                            address: insn.address,
                                            op: Op::Load,
                                            output: Some(value.clone()),
                                            inputs: vec![ptr_val],
                                            note: None,
                                        });
                                        value
                                    }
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
                                    &mut prepared,
                                    &mut insn,
                                    &mut temporaries,
                                    &mut next_temp,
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
                        &mut prepared,
                        &mut insn,
                        &mut temporaries,
                        &mut next_temp,
                    );
                } else if insn.op == Op::Call
                    && self.convention == CallingConvention::Win64
                    && let Some(target) = insn
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset)
                    && self.variadic.contains(&target)
                    && let Some(specs) = self.vararg_hints.get(&insn.address)
                {
                    let fixed_gp = self.fixed_vararg_arities.get(&target).copied().unwrap_or(1);
                    let mut stacked = Vec::new();
                    if let Some(sp) = sp {
                        for index in fixed_gp.max(4)..16 {
                            let offset = sp.saturating_add((index as i64) * 8);
                            let Some(value) = outgoing_stack_value(&prepared, offset, 8)
                                .or_else(|| outgoing_stack_value(&prepared, offset, 4))
                            else {
                                break;
                            };
                            stacked.push(value);
                        }
                    }
                    let mut varargs =
                        win64_variadic_slots(&prepared, fixed_gp, !stacked.is_empty());
                    varargs.extend(stacked);
                    varargs.truncate(specs.len());
                    insn.inputs.truncate(1);
                    for &greg in gp.iter().take(fixed_gp) {
                        insn.inputs.push(VarNode::reg(greg, 8));
                    }
                    insn.inputs.extend(varargs);
                } else if is_x86_32
                    && matches!(insn.op, Op::Call | Op::CallInd)
                    && insn.inputs.len() == gp.len() + 1
                {
                    let target_opt = insn
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset);
                    if let Some(target) = target_opt
                        && let Some(regs) = self.regparm_regs.get(&target)
                    {
                        for &r in regs {
                            insn.inputs.push(VarNode::reg(r, 4));
                        }
                    }
                    let has_preds_no_prior_call = block_has_preds
                        && !prepared
                            .iter()
                            .any(|p| matches!(p.op, Op::Call | Op::CallInd));
                    absorb_x86_32_call_stack_args(
                        &orig_insns[insn_pos + 1..],
                        sp,
                        ret_addr_bytes,
                        has_preds_no_prior_call,
                        target_opt.and_then(|t| self.stack_arguments.get(&t).map(Vec::as_slice)),
                        &mut prepared,
                        &mut insn,
                        &mut temporaries,
                        &mut next_temp,
                    );
                } else if let Some(sp) = sp
                    && insn.op == Op::Call
                    && insn.inputs.len() == gp.len() + 1
                    && let Some(slots) = self.stack_arguments.get(&insn.inputs[0].offset)
                {
                    insn.inputs
                        .extend(slots.iter().map_while(|&(offset, bytes)| {
                            outgoing_stack_value(
                                &prepared,
                                sp.saturating_add(offset - ret_addr_bytes),
                                bytes,
                            )
                        }));
                } else if insn.op == Op::CallInd
                    && matches!(
                        self.convention,
                        CallingConvention::Win64 | CallingConvention::SysVAmd64
                    )
                    && insn.inputs.len() == gp.len() + 1
                {
                    let base_off = if self.convention == CallingConvention::Win64 {
                        0x20i64
                    } else {
                        0i64
                    };
                    let mut stack_args: Vec<(i64, usize, VarNode)> = Vec::new();
                    let min_j = prepared.len().saturating_sub(48);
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
                        {
                            let rel_off = if let Some(cur_sp) = sp
                                && prev.inputs[0].space == Space::Stack
                            {
                                (prev.inputs[0].offset as i64).checked_sub(cur_sp)
                            } else {
                                prev.note
                                    .as_deref()
                                    .and_then(|n| n.strip_prefix("sp_arg:"))
                                    .and_then(|s| s.parse::<i64>().ok())
                            };
                            if let Some(off) = rel_off
                                && off >= base_off
                                && !stack_args.iter().any(|(o, _, _)| *o == off)
                            {
                                stack_args.push((off, j, prev.inputs[1].clone()));
                            }
                        }
                    }
                    stack_args.sort_by_key(|a| a.0);
                    let max_stack_args = self
                        .indirect_call_arities
                        .get(&insn.address)
                        .map(|&total| total.saturating_sub(gp.len()))
                        .unwrap_or(8);
                    let mut expected = base_off;
                    for (captured_count, (off, store_idx, val_var)) in
                        stack_args.into_iter().enumerate()
                    {
                        if off != expected || captured_count >= max_stack_args {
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
                    if let Some(&total_arity) = self.indirect_call_arities.get(&insn.address)
                        && insn.inputs.len() > 1 + total_arity
                    {
                        insn.inputs.truncate(1 + total_arity);
                    }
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
                    let is_go_barrier = self.convention == CallingConvention::GoAbiX64
                        && insn.op == Op::Call
                        && insn.inputs.first().is_some_and(|target| {
                            target.space == Space::Constant
                                && self.go_write_barriers.contains(&target.offset)
                        });
                    let debug_void = !is_go_barrier
                        && insn.op == Op::Call
                        && insn.inputs.first().is_some_and(|target| {
                            target.space == Space::Constant
                                && self.debug_void.contains(&target.offset)
                        });
                    let x86_st0_return = is_x86_32 && layout.is_none() && !debug_void && {
                        let tail = &orig_insns[insn_pos + 1..orig_insns.len().min(insn_pos + 32)];
                        let mut reads_st0 = false;
                        let mut reads_eax = false;
                        for after in tail {
                            if matches!(
                                after.op,
                                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::Return
                            ) {
                                break;
                            }
                            if after
                                .inputs
                                .iter()
                                .any(|v| v.name.as_deref() == Some("st0"))
                            {
                                reads_st0 = true;
                                break;
                            }
                            if after.output.as_ref().and_then(|o| o.name.as_deref()) == Some("st0")
                            {
                                break;
                            }
                            if after
                                .inputs
                                .iter()
                                .any(|v| v.name.as_deref() == Some("eax"))
                            {
                                reads_eax = true;
                            }
                        }
                        reads_st0 && !reads_eax
                    };
                    if is_go_barrier {
                        insn.output = Some(VarNode::reg("r11", 8));
                    } else if x86_st0_return {
                        insn.output = Some(VarNode::reg("st0", 8));
                    } else if layout.is_some() || debug_void {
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
                        if !read_reg_keys.contains(&reg.base_key()) {
                            continue;
                        }
                        prepared.push(ZirInsn {
                            address: call_address,
                            op: Op::Clobber,
                            output: Some(reg),
                            inputs: vec![],
                            note: Some("0 /* clobbered */".into()),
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

fn sanitize_uninit_volatile_scratch_push(prepared: &mut [ZirInsn], offset: i64) -> bool {
    let Some((store_idx, src)) = prepared
        .iter()
        .enumerate()
        .rev()
        .take(64)
        .take_while(|(_, prev)| {
            !matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            )
        })
        .find_map(|(i, prev)| {
            if prev.op == Op::Store
                && let [address, source] = prev.inputs.as_slice()
                && address.space == Space::Stack
                && address.offset as i64 == offset
            {
                Some((i, source))
            } else {
                None
            }
        })
    else {
        return false;
    };
    if src.space != Space::Register {
        return false;
    }
    let is_scratch = src.name.as_deref().is_some_and(|n| {
        matches!(
            n,
            "r10"
                | "r11"
                | "r10d"
                | "r11d"
                | "r10w"
                | "r11w"
                | "r10b"
                | "r11b"
                | "x9"
                | "x10"
                | "x11"
                | "x12"
                | "x13"
                | "x14"
                | "x15"
                | "x16"
                | "x17"
        )
    });
    if !is_scratch {
        return false;
    }
    let key = src.base_key();
    let is_uninit = !prepared[..store_idx]
        .iter()
        .rev()
        .take(64)
        .take_while(|prev| {
            !matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            )
        })
        .any(|prev| prev.output.as_ref().is_some_and(|o| o.base_key() == key));
    if is_uninit && let Some(src_mut) = prepared[store_idx].inputs.get_mut(1) {
        *src_mut = VarNode::constant(0, src_mut.size);
    }
    is_uninit
}

fn outgoing_stack_arg_or_load(
    prepared: &mut Vec<ZirInsn>,
    call_addr: u64,
    offset: i64,
    temporaries: &mut BTreeSet<u64>,
    next_temp: &mut u64,
) -> Option<VarNode> {
    if let Some(val) = outgoing_stack_value(prepared, offset, 8)
        .or_else(|| outgoing_stack_value(prepared, offset, 4))
    {
        return Some(val);
    }
    let size = prepared
        .iter()
        .rev()
        .take(64)
        .take_while(|prev| {
            !matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            )
        })
        .find_map(|prev| {
            if prev.op == Op::Store
                && let [address, source] = prev.inputs.as_slice()
                && address.space == Space::Stack
                && address.offset as i64 == offset
                && matches!(source.size, 4 | 8)
            {
                Some(source.size)
            } else {
                None
            }
        })?;
    while !temporaries.insert(*next_temp) {
        *next_temp -= 1;
    }
    let tmp = VarNode::temp(*next_temp, size);
    *next_temp -= 1;
    prepared.push(ZirInsn {
        address: call_addr,
        op: Op::Load,
        output: Some(tmp.clone()),
        inputs: vec![VarNode::stack(offset, 8)],
        note: None,
    });
    Some(tmp)
}

#[allow(clippy::too_many_arguments)]
fn apply_sysv_varargs(
    (fixed_gp, fixed_fp): (usize, usize),
    expected_specs: Option<&Vec<VarargKind>>,
    sp: Option<i64>,
    gp: &[&'static str],
    floating: &[&'static str],
    prepared: &mut Vec<ZirInsn>,
    insn: &mut ZirInsn,
    temporaries: &mut BTreeSet<u64>,
    next_temp: &mut u64,
) {
    let is_sysv_x64 = gp.len() == 6;
    let sysv_cands = if is_sysv_x64 {
        Some(collect_x86_stack_candidates(prepared, sp, "rsp"))
    } else {
        None
    };
    let take_stack_arg = |stack_idx: i64,
                          prepared: &mut Vec<ZirInsn>,
                          call_addr: u64,
                          temporaries: &mut BTreeSet<u64>,
                          next_temp: &mut u64|
     -> Option<VarNode> {
        let rel = stack_idx.saturating_mul(8);
        if let Some(cands) = sysv_cands.as_ref()
            && let Some(cand) = cands
                .iter()
                .find(|c| c.rel == rel && matches!(c.val.size, 4 | 8))
            && let Some(captured) =
                capture_or_reuse_candidate(prepared, cand, temporaries, next_temp)
        {
            return Some(captured);
        }
        if let Some(sp_off) = sp
            && let Some(val) = outgoing_stack_arg_or_load(
                prepared,
                call_addr,
                sp_off.saturating_add(rel),
                temporaries,
                next_temp,
            )
        {
            return Some(val);
        }
        let target_note = format!("sp_arg:{rel}");
        let min_j = prepared.len().saturating_sub(32);
        for j in (min_j..prepared.len()).rev() {
            let prev = &prepared[j];
            if matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            ) {
                break;
            }
            if prev.op == Op::Store
                && prev.inputs.len() >= 2
                && prev.note.as_deref() == Some(target_note.as_str())
            {
                let val_var = prev.inputs[1].clone();
                while !temporaries.insert(*next_temp) {
                    *next_temp -= 1;
                }
                let captured = VarNode::temp(*next_temp, val_var.size);
                *next_temp -= 1;
                let store = &mut prepared[j];
                store.op = Op::Copy;
                store.output = Some(captured.clone());
                store.inputs = vec![val_var];
                store.note = None;
                return Some(captured);
            }
        }
        None
    };
    if let Some(specs) = expected_specs {
        let mut gp_idx = fixed_gp;
        let mut fp_idx = fixed_fp;
        let mut stack_idx = 0i64;
        for spec in specs {
            if *spec == VarargKind::Double {
                if let Some(&freg) = floating.get(fp_idx) {
                    fp_idx += 1;
                    insn.inputs.push(VarNode::reg(freg, 8));
                } else if let Some(val) =
                    take_stack_arg(stack_idx, prepared, insn.address, temporaries, next_temp)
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
            } else if let Some(val) =
                take_stack_arg(stack_idx, prepared, insn.address, temporaries, next_temp)
            {
                stack_idx += 1;
                insn.inputs.push(val);
            }
        }
        if let Some(sp_off) = sp {
            for k in 0..8i64 {
                sanitize_uninit_volatile_scratch_push(prepared, sp_off.saturating_add(k * 8));
            }
        }
    } else {
        let mut last_written = None;
        for prev in prepared.iter().rev().take(24).take_while(|prev| {
            !matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            )
        }) {
            if let Some(out_name) = prev.output.as_ref().and_then(|v| v.name.as_deref())
                && let Some(i) = gp.iter().position(|&g| g == out_name)
                && i >= fixed_gp
            {
                last_written = Some(last_written.map_or(i, |cur: usize| cur.max(i)));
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
        if (fixed_gp >= gp.len() || last_written == Some(gp.len() - 1))
            && (sp.is_some() || sysv_cands.as_ref().is_some_and(|c| !c.is_empty()))
        {
            for stack_idx in 0..8i64 {
                if let Some(sp_off) = sp
                    && sanitize_uninit_volatile_scratch_push(
                        prepared,
                        sp_off.saturating_add(stack_idx * 8),
                    )
                {
                    break;
                }
                let Some(val) =
                    take_stack_arg(stack_idx, prepared, insn.address, temporaries, next_temp)
                else {
                    break;
                };
                insn.inputs.push(val);
            }
        }
    }
}

fn win64_variadic_slots(before: &[ZirInsn], fixed: usize, has_stack_slots: bool) -> Vec<VarNode> {
    let writes: Vec<_> = before
        .iter()
        .rev()
        .take(32)
        .take_while(|insn| {
            !matches!(
                insn.op,
                Op::Call | Op::CallInd | Op::Unimplemented | Op::Opaque
            )
        })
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

pub(crate) struct X86CallFrameInfo {
    pub deltas: BTreeMap<u64, i64>,
    pub noreturn: BTreeSet<u64>,
}

fn is_x86_padding_or_trap(row: &zeus_arch::decode::Instruction) -> (bool, bool) {
    let m = row.mnemonic.trim().to_ascii_lowercase();
    let is_pad = matches!(m.as_str(), "nop" | "nopw" | "nopl" | "endbr32" | "endbr64")
        || (m == "xchg" && row.operands.replace(' ', "") == "ax,ax");
    let is_trap = matches!(m.as_str(), "ud2" | "hlt" | "int3" | "int");
    (is_pad, is_trap)
}

/// Collect per-callee x86 `ret $N` (`sret`/`stdcall`) stack purge deltas (following
/// ELF `.plt*` stubs to local definitions) and stripped noreturn targets for `Frame`.
pub(crate) fn collect_x86_call_frame_info(
    analysis: &zeus_analysis::Analysis,
    raw_blocks: &[zeus_ir::frame::NativeBlock<'_>],
) -> X86CallFrameInfo {
    let mut info = X86CallFrameInfo {
        deltas: BTreeMap::new(),
        noreturn: analysis.noreturn_functions.clone(),
    };
    let mut targets = BTreeSet::new();
    for &(_, rows, _) in raw_blocks {
        for row in rows {
            if row.flow == zeus_arch::decode::Flow::Call
                && let Some(target) = row.target
            {
                targets.insert(target);
            }
        }
    }
    let summaries = analysis.interproc_summaries.as_deref();
    let is_plt_addr = |va: u64| {
        analysis
            .layout
            .section(va)
            .is_some_and(|s| s.name.starts_with(".plt") || s.name.contains("stubs"))
    };
    let resolve_local_func = |va: u64| -> Option<&zeus_analysis::analysis::Function> {
        if let Some(f) = analysis.function(va).filter(|f| f.start == va)
            && !is_plt_addr(va)
        {
            return Some(f);
        }
        let raw_name = analysis.display_name(va)?;
        let base_name = raw_name.strip_suffix("@plt").unwrap_or(raw_name);
        if base_name.is_empty() {
            return None;
        }
        analysis
            .functions
            .iter()
            .find(|f| f.name == base_name && !is_plt_addr(f.start))
    };
    let is_x86_32_mode = analysis.layout.architecture == zeus_core::arch::Architecture::X86;
    let is_known_nr_target = |va: u64| -> bool {
        analysis.noreturn_functions.contains(&va)
            || analysis
                .display_name(va)
                .or_else(|| analysis.layout.elf_got_imports.get(&va).map(String::as_str))
                .is_some_and(crate::call_graph::is_known_noreturn_name)
    };
    let mut visited_nr = BTreeSet::new();
    fn target_is_noreturn_local<'a>(
        analysis: &'a zeus_analysis::Analysis,
        va: u64,
        depth: usize,
        visited: &mut BTreeSet<u64>,
        is_plt_addr: &dyn Fn(u64) -> bool,
        resolve_local_func: &dyn Fn(u64) -> Option<&'a zeus_analysis::analysis::Function>,
        is_known_nr: &dyn Fn(u64) -> bool,
    ) -> bool {
        if is_known_nr(va) {
            return true;
        }
        if depth == 0 || is_plt_addr(va) || !visited.insert(va) {
            return false;
        }
        let Some(func) = resolve_local_func(va) else {
            return false;
        };
        let owned_body;
        let loaded_slice = (analysis.has_loaded_body(func.start)
            && !analysis.instructions.is_empty())
        .then(|| {
            let range = analysis.instruction_range(func.start, func.end);
            analysis.instructions.get(range)
        })
        .flatten()
        .filter(|s| !s.is_empty());
        let rows: &[zeus_arch::decode::Instruction] = if let Some(s) = loaded_slice {
            s
        } else if let Ok(body) = analysis.function_body(func, 1024) {
            owned_body = body;
            &owned_body.instructions
        } else {
            return false;
        };
        if rows.is_empty() || rows.len() >= 1024 {
            return false;
        }
        let has_ret_or_leaving_jmp = rows.iter().any(|r| {
            r.flow == zeus_arch::decode::Flow::Return
                || (r.flow == zeus_arch::decode::Flow::Jump
                    && r.target
                        .is_none_or(|t| !(func.start..func.end).contains(&t)))
        });
        if has_ret_or_leaving_jmp {
            return false;
        }
        let Some(last) = rows.iter().rev().find(|r| !is_x86_padding_or_trap(r).0) else {
            return false;
        };
        if is_x86_padding_or_trap(last).1 {
            return true;
        }
        if last.flow == zeus_arch::decode::Flow::Call
            && let Some(t) = last.target
        {
            return target_is_noreturn_local(
                analysis,
                t,
                depth - 1,
                visited,
                is_plt_addr,
                resolve_local_func,
                is_known_nr,
            );
        }
        false
    }
    for va in targets {
        if let Some(sum) = summaries.and_then(|map| map.get(&va)) {
            if is_x86_32_mode
                && sum.stack_delta > 0
                && sum.stack_delta <= 64
                && sum.stack_delta % 4 == 0
            {
                info.deltas.insert(va, i64::from(sum.stack_delta));
            }
            if sum.noreturn {
                info.noreturn.insert(va);
            }
            continue;
        }
        if is_known_nr_target(va) {
            info.noreturn.insert(va);
            continue;
        }
        if !is_x86_32_mode {
            visited_nr.clear();
            if target_is_noreturn_local(
                analysis,
                va,
                4,
                &mut visited_nr,
                &is_plt_addr,
                &resolve_local_func,
                &is_known_nr_target,
            ) {
                info.noreturn.insert(va);
            }
            continue;
        }
        let Some(func) = resolve_local_func(va) else {
            continue;
        };
        let owned_body;
        let loaded_slice = (analysis.has_loaded_body(func.start)
            && !analysis.instructions.is_empty())
        .then(|| {
            let range = analysis.instruction_range(func.start, func.end);
            analysis.instructions.get(range)
        })
        .flatten()
        .filter(|s| !s.is_empty());
        let rows: &[zeus_arch::decode::Instruction] = if let Some(s) = loaded_slice {
            s
        } else if let Ok(body) = analysis.function_body(func, 1024) {
            owned_body = body;
            &owned_body.instructions
        } else {
            continue;
        };
        let mut common_pop: Option<i64> = None;
        let mut consistent = true;
        let mut has_leaving_jump = false;
        for row in rows {
            if row.flow == zeus_arch::decode::Flow::Jump
                && row
                    .target
                    .is_none_or(|t| !(func.start..func.end).contains(&t))
            {
                has_leaving_jump = true;
            }
            if row.flow != zeus_arch::decode::Flow::Return {
                continue;
            }
            let pop = if let Some(s) = row.structured.as_ref() {
                match s.operands.first() {
                    Some(zeus_arch::structured::OpKind::Imm { value, .. }) => *value,
                    _ => 0,
                }
            } else {
                zeus_arch::decode::immediate(row.operands.trim()).map_or(0, |v| v as i64)
            };
            match common_pop {
                None => common_pop = Some(pop),
                Some(prev) if prev == pop => {}
                Some(_) => {
                    consistent = false;
                    break;
                }
            }
        }
        if consistent
            && let Some(pop) = common_pop
            && (1..=64).contains(&pop)
            && pop % 4 == 0
        {
            info.deltas.insert(va, pop);
        } else if common_pop.is_none()
            && !is_plt_addr(va)
            && !rows.is_empty()
            && rows.len() < 1024
            && !has_leaving_jump
            && let Some(last) = rows.iter().rev().find(|r| !is_x86_padding_or_trap(r).0)
            && (last.flow == zeus_arch::decode::Flow::Call || is_x86_padding_or_trap(last).1)
        {
            info.noreturn.insert(va);
        }
    }
    info
}

#[derive(Clone)]
struct X86StackCandidate {
    rel: i64,
    store_idx: usize,
    val: VarNode,
    has_later_load: bool,
    is_direct_sp_push: bool,
}

fn is_sp_reg(var: &VarNode, sp_name: &str) -> bool {
    var.space == Space::Register && var.name.as_deref() == Some(sp_name)
}

fn is_direct_sp_push_store(prepared: &[ZirInsn], store_idx: usize, sp_name: &str) -> bool {
    let Some(prev) = store_idx.checked_sub(1).and_then(|idx| prepared.get(idx)) else {
        return false;
    };
    prev.op == Op::Sub
        && prev.output.as_ref().is_some_and(|v| is_sp_reg(v, sp_name))
        && prev.inputs.len() == 2
        && is_sp_reg(&prev.inputs[0], sp_name)
        && prev.inputs[1].space == Space::Constant
}

fn resolve_sp_relative_addr(
    prepared: &[ZirInsn],
    idx: usize,
    addr: &VarNode,
    sp_name: &str,
) -> Option<i64> {
    if is_sp_reg(addr, sp_name) {
        return Some(0);
    }
    if addr.space != Space::Temp {
        return None;
    }
    let min_k = idx.saturating_sub(8);
    for k in (min_k..idx).rev() {
        let def = &prepared[k];
        if def.output.as_ref().is_some_and(|v| is_sp_reg(v, sp_name)) {
            return None;
        }
        if def
            .output
            .as_ref()
            .is_some_and(|o| o.base_key() == addr.base_key())
        {
            if def.inputs.len() == 2
                && is_sp_reg(&def.inputs[0], sp_name)
                && def.inputs[1].space == Space::Constant
            {
                let d = def.inputs[1].offset as i64;
                return match def.op {
                    Op::Add => Some(d),
                    Op::Sub => Some(-d),
                    _ => None,
                };
            }
            return None;
        }
    }
    None
}

fn collect_x86_32_call_candidates(
    prepared: &[ZirInsn],
    cur_sp: Option<i64>,
) -> Vec<X86StackCandidate> {
    collect_x86_stack_candidates(prepared, cur_sp, "esp")
}

fn collect_x86_stack_candidates(
    prepared: &[ZirInsn],
    cur_sp: Option<i64>,
    sp_name: &str,
) -> Vec<X86StackCandidate> {
    let mut candidates: Vec<X86StackCandidate> = Vec::new();
    let min_j = prepared.len().saturating_sub(96);
    if let Some(cur_sp) = cur_sp {
        let mut later_loads: Vec<(i64, u16)> = Vec::new();
        let mut saw_unknown_load = false;
        for j in (min_j..prepared.len()).rev() {
            let prev = &prepared[j];
            if matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            ) {
                break;
            }
            match prev.op {
                Op::Load => {
                    if let Some(ptr) = prev.inputs.first()
                        && ptr.space == Space::Stack
                    {
                        let lo = ptr.offset as i64;
                        let ls = prev.output.as_ref().map_or(4, |o| o.size);
                        later_loads.push((lo, ls));
                    } else {
                        saw_unknown_load = true;
                    }
                }
                Op::Store if prev.inputs.len() >= 2 && prev.inputs[0].space == Space::Stack => {
                    let val = &prev.inputs[1];
                    if !matches!(val.size, 1 | 2 | 4 | 8) {
                        continue;
                    }
                    let slot_off = prev.inputs[0].offset as i64;
                    let Some(rel) = slot_off.checked_sub(cur_sp) else {
                        continue;
                    };
                    if (0..64).contains(&rel) && !candidates.iter().any(|c| c.rel == rel) {
                        let end = slot_off.saturating_add(i64::from(val.size));
                        let is_direct_sp_push = is_direct_sp_push_store(prepared, j, sp_name);
                        let has_later_load = (!is_direct_sp_push && saw_unknown_load)
                            || later_loads.iter().any(|&(lo, ls)| {
                                slot_off < lo.saturating_add(i64::from(ls)) && lo < end
                            });
                        candidates.push(X86StackCandidate {
                            rel,
                            store_idx: j,
                            val: val.clone(),
                            has_later_load,
                            is_direct_sp_push,
                        });
                    }
                }
                _ => {}
            }
        }
    } else {
        let mut delta_from_call_sp = 0i64;
        let mut later_loads: Vec<(i64, u16)> = Vec::new();
        let mut saw_unknown_load = false;
        for j in (min_j..prepared.len()).rev() {
            let prev = &prepared[j];
            if matches!(
                prev.op,
                Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            ) {
                break;
            }
            if prev.output.as_ref().is_some_and(|v| is_sp_reg(v, sp_name)) {
                if prev.inputs.len() == 2
                    && is_sp_reg(&prev.inputs[0], sp_name)
                    && prev.inputs[1].space == Space::Constant
                {
                    let k = prev.inputs[1].offset as i64;
                    match prev.op {
                        Op::Sub => delta_from_call_sp = delta_from_call_sp.saturating_add(k),
                        Op::Add => delta_from_call_sp = delta_from_call_sp.saturating_sub(k),
                        _ => break,
                    }
                    continue;
                }
                break;
            }
            match prev.op {
                Op::Load => {
                    if let Some(ptr) = prev.inputs.first()
                        && let Some(off) = resolve_sp_relative_addr(prepared, j, ptr, sp_name)
                    {
                        let lo = delta_from_call_sp.saturating_add(off);
                        let ls = prev.output.as_ref().map_or(4, |o| o.size);
                        later_loads.push((lo, ls));
                    } else {
                        saw_unknown_load = true;
                    }
                }
                Op::Store if prev.inputs.len() >= 2 => {
                    let val = &prev.inputs[1];
                    if !matches!(val.size, 1 | 2 | 4 | 8) {
                        continue;
                    }
                    let Some(off) = resolve_sp_relative_addr(prepared, j, &prev.inputs[0], sp_name)
                    else {
                        continue;
                    };
                    let rel = delta_from_call_sp.saturating_add(off);
                    if (0..64).contains(&rel) && !candidates.iter().any(|c| c.rel == rel) {
                        let end = rel.saturating_add(i64::from(val.size));
                        let is_direct_sp_push = is_sp_reg(&prev.inputs[0], sp_name)
                            && is_direct_sp_push_store(prepared, j, sp_name);
                        let has_later_load = (!is_direct_sp_push && saw_unknown_load)
                            || later_loads.iter().any(|&(lo, ls)| {
                                rel < lo.saturating_add(i64::from(ls)) && lo < end
                            });
                        candidates.push(X86StackCandidate {
                            rel,
                            store_idx: j,
                            val: val.clone(),
                            has_later_load,
                            is_direct_sp_push,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    candidates
}

fn infer_x86_post_call_cleanup(tail: &[ZirInsn]) -> Option<i64> {
    let mut total = 0i64;
    for after in tail.iter().take(16) {
        if matches!(
            after.op,
            Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
        ) {
            break;
        }
        if after.op == Op::Store
            && after
                .inputs
                .first()
                .is_some_and(|p| p.space == Space::Stack || is_sp_reg(p, "esp"))
        {
            break;
        }
        if after.output.as_ref().is_some_and(|v| is_sp_reg(v, "esp")) {
            if after.op == Op::Add
                && after.inputs.len() == 2
                && is_sp_reg(&after.inputs[0], "esp")
                && after.inputs[1].space == Space::Constant
            {
                total = total.saturating_add(after.inputs[1].offset as i64);
                continue;
            }
            break;
        }
    }
    (4..=64).contains(&total).then_some(total)
}

fn capture_or_reuse_candidate(
    prepared: &mut [ZirInsn],
    cand: &X86StackCandidate,
    temporaries: &mut BTreeSet<u64>,
    next_temp: &mut u64,
) -> Option<VarNode> {
    if !cand.has_later_load {
        while !temporaries.insert(*next_temp) {
            *next_temp -= 1;
        }
        let captured = VarNode::temp(*next_temp, cand.val.size);
        *next_temp -= 1;
        let store = &mut prepared[cand.store_idx];
        store.op = Op::Copy;
        store.output = Some(captured.clone());
        store.inputs = vec![cand.val.clone()];
        store.note = None;
        Some(captured)
    } else if !prepared[cand.store_idx + 1..].iter().any(|later| {
        later
            .output
            .as_ref()
            .is_some_and(|o| o.base_key() == cand.val.base_key())
    }) {
        Some(cand.val.clone())
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn absorb_x86_32_call_stack_args(
    tail: &[ZirInsn],
    cur_sp: Option<i64>,
    ret_addr_bytes: i64,
    has_preds_no_prior_call: bool,
    known_slots: Option<&[(i64, u16)]>,
    prepared: &mut Vec<ZirInsn>,
    insn: &mut ZirInsn,
    temporaries: &mut BTreeSet<u64>,
    next_temp: &mut u64,
) {
    let post_call_cleanup = infer_x86_post_call_cleanup(tail);
    let mut candidates = collect_x86_32_call_candidates(prepared, cur_sp);
    let mut matched_stores = BTreeSet::new();
    if let Some(slots) = known_slots {
        let limit = post_call_cleanup.unwrap_or(32);
        for &(slot_off, slot_bytes) in slots {
            let want_rel = slot_off - ret_addr_bytes;
            if let Some(cand) = candidates.iter().find(|c| {
                c.rel == want_rel
                    && (c.val.size == slot_bytes || (c.val.size <= 4 && slot_bytes < c.val.size))
            }) {
                let Some(arg) = capture_or_reuse_candidate(prepared, cand, temporaries, next_temp)
                else {
                    break;
                };
                matched_stores.insert(cand.store_idx);
                insn.inputs.push(arg);
            } else if let Some(sp_off) = cur_sp
                && has_preds_no_prior_call
                && want_rel >= 0
                && want_rel < limit
            {
                while !temporaries.insert(*next_temp) {
                    *next_temp -= 1;
                }
                let loaded = VarNode::temp(*next_temp, slot_bytes);
                *next_temp -= 1;
                prepared.push(ZirInsn {
                    address: insn.address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![VarNode::stack(sp_off.saturating_add(want_rel), 4)],
                    note: None,
                });
                insn.inputs.push(loaded);
            } else {
                break;
            }
        }
        // Clean up unused direct `push` slots freed immediately by `add esp, N`
        // (e.g., struct-by-value arguments where callee only reads the first field).
        if let Some(cleanup) = post_call_cleanup {
            for cand in &candidates {
                if !matched_stores.contains(&cand.store_idx)
                    && cand.rel >= 0
                    && cand.rel < cleanup
                    && !cand.has_later_load
                    && cand.is_direct_sp_push
                {
                    let store = &mut prepared[cand.store_idx];
                    store.op = Op::Nop;
                    store.output = None;
                    store.inputs.clear();
                    store.note = None;
                }
            }
        }
    } else if !candidates.is_empty() {
        let limit = post_call_cleanup.unwrap_or(32);
        candidates.sort_by_key(|c| c.rel);
        let mut expected = 0i64;
        for (count, cand) in candidates.iter().enumerate() {
            if cand.rel >= limit || cand.rel != expected || count >= 8 {
                break;
            }
            let Some(arg) = capture_or_reuse_candidate(prepared, cand, temporaries, next_temp)
            else {
                break;
            };
            let step = i64::from(cand.val.size.max(4));
            insn.inputs.push(arg);
            expected += step;
        }
    }
}

/// Substitute a same-block stack store only when no later write can have
/// changed the slot or the physical value copied into it.
fn outgoing_stack_value(before: &[ZirInsn], offset: i64, bytes: u16) -> Option<VarNode> {
    outgoing_stack_value_ext(before, offset, bytes, false)
}

fn outgoing_stack_value_ext(
    before: &[ZirInsn],
    offset: i64,
    bytes: u16,
    allow_narrower_le: bool,
) -> Option<VarNode> {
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
            && (source.size == bytes
                || (allow_narrower_le && source.size <= 4 && bytes < source.size))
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
        Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::IntToFloat
            | Op::Vector(zeus_ir::simd::VectorOp::FSqrt(_))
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
                    Op::Call | Op::CallInd | Op::BranchInd | Op::Unimplemented | Op::Opaque
                ) || instruction
                    .inputs
                    .iter()
                    .any(|val| val.space == Space::Stack && (val.offset as i64) > 0)
                {
                    return None;
                }
                if instruction.op == Op::Return {
                    let fp_bytes = if convention == CallingConvention::TiC28xAbi {
                        4
                    } else {
                        8
                    };
                    instruction.inputs.push(VarNode::reg(fp, fp_bytes));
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
        if matches!(
            insn.op,
            Op::Call | Op::CallInd | Op::Unimplemented | Op::Opaque
        ) {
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
        if fp_live {
            let store_val = (insn.op == Op::Store).then(|| insn.inputs.get(1)).flatten();
            let direct_fp = if fp_consumer(insn.op) {
                insn.inputs
                    .iter()
                    .find(|value| value.name.as_deref() == Some(fp))
            } else if insn.op == Op::Copy {
                insn.inputs
                    .first()
                    .filter(|value| value.name.as_deref() == Some(fp))
            } else {
                store_val.filter(|value| value.name.as_deref() == Some(fp))
            };
            if let Some(input) = direct_fp {
                if width.is_some_and(|prior| prior != input.size) {
                    return None;
                }
                width = Some(input.size);
            }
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
    fn is_fp_reg_node(v: &VarNode) -> bool {
        v.space == Space::Register
            && v.name.as_deref().is_some_and(|n| {
                n.starts_with("xmm")
                    || n.starts_with("ymm")
                    || n.starts_with("st")
                    || n.starts_with('v')
                    || n.starts_with('d')
                    || n.starts_with('s')
                    || matches!(n, "r0h" | "r1h" | "r2h" | "r3h")
            })
    }
    fn fp_width(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        from_st: bool,
        remaining: &mut usize,
    ) -> Option<u16> {
        *remaining = remaining.checked_sub(1)?;
        let insn = definitions.get(&key(value))?;
        let out = insn.output.as_ref()?;
        let is_st = from_st || value.name.as_deref().is_some_and(|n| n.starts_with("st"));
        if matches!(out.size, 4 | 8)
            && (fp_producer(insn.op)
                || insn.op == Op::Call
                || (insn.op == Op::CallOther
                    && insn.note.as_deref().is_some_and(|n| {
                        matches!(n, "pcodeop:float2float" | "pcodeop:fabs" | "pcodeop:rint")
                    }))
                || (insn.op == Op::Load && (is_fp_reg_node(out) || is_st))
                || (is_st && out.size == 8 && insn.op == Op::Or))
        {
            return Some(out.size);
        }
        if insn.op == Op::ZExt
            && is_fp_reg_node(out)
            && let [src] = insn.inputs.as_slice()
            && matches!(src.size, 4 | 8)
        {
            if let Some(src_def) = definitions.get(&key(src))
                && (src_def.op == Op::Load || fp_producer(src_def.op) || src_def.op == Op::Call)
            {
                return Some(src.size);
            }
            if let Some(w) = fp_width(src, definitions, is_st, remaining) {
                return Some(w);
            }
        }
        let inputs = match insn.op {
            Op::Copy if insn.note.is_none() => insn.inputs.as_slice(),
            Op::Phi => insn.inputs.as_slice(),
            Op::Select => insn.inputs.get(1..)?,
            _ => return None,
        };
        let (first, rest) = inputs.split_first()?;
        let width = fp_width(first, definitions, is_st, remaining)?;
        if (out.size != width && !(out.size == 16 && is_fp_reg_node(out)))
            || rest
                .iter()
                .any(|value| fp_width(value, definitions, is_st, remaining) != Some(width))
        {
            return None;
        }
        Some(width)
    }
    fn gp_is_non_return(
        value: &VarNode,
        definitions: &BTreeMap<Key, &ZirInsn>,
        non_chain_uses: &BTreeSet<Key>,
        remaining: &mut usize,
    ) -> bool {
        if *remaining == 0 || value.space != Space::Register {
            return false;
        }
        *remaining -= 1;
        if value.version == 0 {
            return true;
        }
        if non_chain_uses.contains(&key(value)) {
            return true;
        }
        match definitions
            .get(&key(value))
            .map(|insn| (insn.op, insn.inputs.as_slice()))
        {
            Some((Op::Clobber | Op::Call | Op::CallInd, _)) => true,
            Some((Op::Sub | Op::Xor, [a, b])) => {
                // Epilogue stack-canary check (`sub/xor eax, gs:[0x14]` / `fs:[0x28]`)
                // leaves the return register holding a dead canary difference.
                let is_tls_canary = |v: &VarNode| -> bool {
                    if v.version == 0 {
                        return false;
                    }
                    let Some(ld) = definitions.get(&key(v)) else {
                        return false;
                    };
                    if ld.op != Op::Load {
                        return false;
                    }
                    let Some(ptr) = ld.inputs.first() else {
                        return false;
                    };
                    if ptr.version == 0 {
                        return false;
                    }
                    let Some(add) = definitions.get(&key(ptr)) else {
                        return false;
                    };
                    add.op == Op::Add
                        && add.inputs.len() == 2
                        && ((add.inputs[0].name.as_deref() == Some("gs_base")
                            && add.inputs[1].space == Space::Constant
                            && add.inputs[1].offset == 0x14)
                            || (add.inputs[1].name.as_deref() == Some("gs_base")
                                && add.inputs[0].space == Space::Constant
                                && add.inputs[0].offset == 0x14)
                            || (add.inputs[0].name.as_deref() == Some("fs_base")
                                && add.inputs[1].space == Space::Constant
                                && add.inputs[1].offset == 0x28)
                            || (add.inputs[1].name.as_deref() == Some("fs_base")
                                && add.inputs[0].space == Space::Constant
                                && add.inputs[0].offset == 0x28))
                };
                is_tls_canary(a) || is_tls_canary(b) || non_chain_uses.contains(&key(value))
            }
            Some((Op::Phi | Op::Copy, inputs)) => {
                !inputs.is_empty()
                    && inputs.iter().all(|input| {
                        input.base_key() == value.base_key()
                            && gp_is_non_return(input, definitions, non_chain_uses, remaining)
                    })
            }
            _ => non_chain_uses.contains(&key(value)),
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
    let non_chain_uses = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter(|insn| !matches!(insn.op, Op::Return | Op::Phi | Op::Copy))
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
        .all(|insn| !matches!(insn.op, Op::Unimplemented | Op::Opaque));
    for ret in code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter(|insn| insn.op == Op::Return)
    {
        if let [gp, fp] = ret.inputs.as_slice()
            && (gp_is_non_return(gp, &definitions, &non_chain_uses, &mut 64)
                || other_uses.contains(&key(gp)))
            && (fp.name.as_deref() == Some("st0") || !other_uses.contains(&key(fp)))
            && let Some(width) = fp_width(fp, &definitions, false, &mut 64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysv_varargs_recovers_pushed_stack_arg_after_reg_clobber() {
        let mut prepared = vec![
            ZirInsn {
                address: 0x810ae,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::stack(-0x10, 8), VarNode::reg("rax", 8)],
                note: None,
            },
            ZirInsn {
                address: 0x810b5,
                op: Op::Copy,
                output: Some(VarNode::reg("rax", 4)),
                inputs: vec![VarNode::constant(0, 4)],
                note: None,
            },
        ];
        let mut insn = ZirInsn {
            address: 0x810ca,
            op: Op::Call,
            output: Some(VarNode::reg("rax", 8)),
            inputs: vec![
                VarNode::constant(0x5b700, 8),
                VarNode::reg("rdi", 8),
                VarNode::reg("rsi", 8),
                VarNode::reg("rdx", 8),
                VarNode::reg("rcx", 8),
                VarNode::reg("r8", 8),
                VarNode::reg("r9", 8),
            ],
            note: Some("call_sp:-16".into()),
        };
        let mut temps = BTreeSet::new();
        let mut next_temp = u64::MAX;
        apply_sysv_varargs(
            (6, 0),
            None,
            Some(-0x10),
            param_registers(CallingConvention::SysVAmd64),
            floating_registers(CallingConvention::SysVAmd64),
            &mut prepared,
            &mut insn,
            &mut temps,
            &mut next_temp,
        );
        assert_eq!(insn.inputs.len(), 8);
        assert_eq!(insn.inputs[7].space, Space::Temp);
        assert_eq!(prepared[0].op, Op::Copy);
        assert_eq!(prepared[0].output.as_ref(), Some(&insn.inputs[7]));
        assert_eq!(prepared[0].inputs[0].name.as_deref(), Some("rax"));
    }

    #[test]
    fn sysv_varargs_skips_uninit_volatile_scratch_alignment_push() {
        let mut prepared = vec![
            ZirInsn {
                address: 0x81776,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::stack(-0x08, 8), VarNode::reg("r11", 8)],
                note: None,
            },
            ZirInsn {
                address: 0x81781,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::stack(-0x10, 8), VarNode::reg("rax", 8)],
                note: None,
            },
            ZirInsn {
                address: 0x81787,
                op: Op::Copy,
                output: Some(VarNode::reg("rax", 4)),
                inputs: vec![VarNode::constant(0, 4)],
                note: None,
            },
        ];
        let mut insn = ZirInsn {
            address: 0x8179c,
            op: Op::Call,
            output: Some(VarNode::reg("rax", 8)),
            inputs: vec![
                VarNode::constant(0x5b700, 8),
                VarNode::reg("rdi", 8),
                VarNode::reg("rsi", 8),
                VarNode::reg("rdx", 8),
                VarNode::reg("rcx", 8),
                VarNode::reg("r8", 8),
                VarNode::reg("r9", 8),
            ],
            note: Some("call_sp:-16".into()),
        };
        let mut temps = BTreeSet::new();
        let mut next_temp = u64::MAX;
        apply_sysv_varargs(
            (6, 0),
            None,
            Some(-0x10),
            param_registers(CallingConvention::SysVAmd64),
            floating_registers(CallingConvention::SysVAmd64),
            &mut prepared,
            &mut insn,
            &mut temps,
            &mut next_temp,
        );
        assert_eq!(insn.inputs.len(), 8);
        assert_eq!(insn.inputs[7].space, Space::Temp);
    }

    #[test]
    fn choose_scalar_return_handles_movss_load_zext_xmm0() {
        let mut func = ZirFunction {
            name: "get_opacity".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(VarNode::temp(1, 4)),
                        inputs: vec![VarNode::reg("rcx", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1000,
                        op: Op::ZExt,
                        output: Some(VarNode::reg("xmm0", 16)),
                        inputs: vec![VarNode::temp(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rax", 8), VarNode::reg("xmm0", 8)],
                        note: None,
                    },
                ],
            }],
        };
        zeus_ir::to_ssa(&mut func);
        assert_eq!(choose_scalar_return(&mut func), Some(4));
        let ret = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Return)
            .expect("return");
        assert_eq!(ret.inputs.len(), 1);
        assert_eq!(ret.inputs[0].name.as_deref(), Some("xmm0"));
        assert_eq!(ret.inputs[0].size, 4);
    }

    #[test]
    fn choose_scalar_return_handles_narrow_gp_call_merged_via_phi() {
        let mut func = ZirFunction {
            name: "get_opacity_phi".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                zeus_ir::ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: Vec::new(),
                    successors: vec![1, 2],
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::constant(1, 1), VarNode::constant(0x1020, 8)],
                        note: None,
                    }],
                },
                zeus_ir::ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Call,
                            output: Some(VarNode::reg("rax", 1).with_version(1)),
                            inputs: vec![VarNode::constant(0x2000, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1015,
                            op: Op::Load,
                            output: Some(VarNode::reg("xmm0", 4).with_version(1)),
                            inputs: vec![VarNode::constant(0x3000, 8)],
                            note: None,
                        },
                    ],
                },
                zeus_ir::ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![ZirInsn {
                        address: 0x1020,
                        op: Op::Load,
                        output: Some(VarNode::reg("xmm0", 4).with_version(2)),
                        inputs: vec![VarNode::constant(0x3004, 8)],
                        note: None,
                    }],
                },
                zeus_ir::ZirBlock {
                    id: 3,
                    start_address: 0x1030,
                    predecessors: vec![1, 2],
                    successors: Vec::new(),
                    insns: vec![
                        ZirInsn {
                            address: 0x1030,
                            op: Op::Phi,
                            output: Some(VarNode::reg("rax", 8).with_version(2)),
                            inputs: vec![
                                VarNode::reg("rax", 1).with_version(1),
                                VarNode::reg("rax", 8).with_version(0),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1030,
                            op: Op::Phi,
                            output: Some(VarNode::reg("xmm0", 4).with_version(3)),
                            inputs: vec![
                                VarNode::reg("xmm0", 4).with_version(1),
                                VarNode::reg("xmm0", 4).with_version(2),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1034,
                            op: Op::Return,
                            output: None,
                            inputs: vec![
                                VarNode::reg("rax", 8).with_version(2),
                                VarNode::reg("xmm0", 4).with_version(3),
                            ],
                            note: None,
                        },
                    ],
                },
            ],
        };
        assert_eq!(choose_scalar_return(&mut func), Some(4));
    }

    #[test]
    fn choose_scalar_return_handles_gp_copy_scratch_used_in_non_chain() {
        let mut func = ZirFunction {
            name: "get_opacity_copy_scratch".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(VarNode::temp(1, 8).with_version(1)),
                        inputs: vec![VarNode::constant(0x4000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rax", 8).with_version(1)),
                        inputs: vec![VarNode::temp(1, 8).with_version(1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Load,
                        output: Some(VarNode::temp(2, 1).with_version(1)),
                        inputs: vec![VarNode::reg("rax", 8).with_version(1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Load,
                        output: Some(VarNode::reg("xmm0", 4).with_version(1)),
                        inputs: vec![VarNode::constant(0x3000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![
                            VarNode::reg("rax", 8).with_version(1),
                            VarNode::reg("xmm0", 8).with_version(1),
                        ],
                        note: None,
                    },
                ],
            }],
        };
        assert_eq!(choose_scalar_return(&mut func), Some(4));
    }

    #[test]
    fn x86_32_absorbs_narrower_le_stack_arg_and_cleans_unused_pushes() {
        let mut stack_args = BTreeMap::new();
        stack_args.insert(0x805a280, vec![(4i64, 1u16)]);
        let empty_layouts = BTreeMap::new();
        let empty_regparm = BTreeMap::new();
        let empty_arities = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_hints = BTreeMap::new();
        let bindings = CallBindings {
            convention: CallingConvention::Cdecl,
            is_darwin: false,
            layouts: &empty_layouts,
            stack_arguments: &stack_args,
            regparm_regs: &empty_regparm,
            arities: &empty_arities,
            variadic: &empty_set,
            fixed_vararg_arities: &empty_arities,
            sret_x8: &empty_set,
            go_write_barriers: &empty_set,
            debug_void: &empty_set,
            vararg_hints: &empty_hints,
            indirect_call_arities: &empty_arities,
        };
        let mut func = ZirFunction {
            name: "caller".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-20, 4), VarNode::reg("edi", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1001,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1001,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-24, 4), VarNode::reg("ecx", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-28, 4), VarNode::reg("edx", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1003,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1003,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-32, 4), VarNode::reg("eax", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Call,
                        output: Some(VarNode::reg("eax", 4)),
                        inputs: vec![VarNode::constant(0x805a280, 4)],
                        note: Some("call_sp:-32".into()),
                    },
                    ZirInsn {
                        address: 0x1009,
                        op: Op::Add,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(16, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("eax", 4)],
                        note: None,
                    },
                ],
            }],
        };
        bindings.prepare(0x1000, &mut func, false);
        let call = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call.inputs.len(), 2, "expected callee + 1 absorbed arg");
        let stores_left = func.blocks[0]
            .insns
            .iter()
            .filter(|i| i.op == Op::Store)
            .count();
        assert_eq!(
            stores_left, 0,
            "expected unused direct pushes to be cleaned"
        );
    }

    #[test]
    fn x86_32_absorbs_dynamic_esp_push_sequence_and_folds_sp() {
        let empty_layouts = BTreeMap::new();
        let empty_stack = BTreeMap::new();
        let empty_regparm = BTreeMap::new();
        let empty_arities = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_hints = BTreeMap::new();
        let bindings = CallBindings {
            convention: CallingConvention::Cdecl,
            is_darwin: false,
            layouts: &empty_layouts,
            stack_arguments: &empty_stack,
            regparm_regs: &empty_regparm,
            arities: &empty_arities,
            variadic: &empty_set,
            fixed_vararg_arities: &empty_arities,
            sret_x8: &empty_set,
            go_write_barriers: &empty_set,
            debug_void: &empty_set,
            vararg_hints: &empty_hints,
            indirect_call_arities: &empty_arities,
        };
        let mut func = ZirFunction {
            name: "dyn_caller".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("esp", 4), VarNode::reg("ebx", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2001,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2001,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("esp", 4), VarNode::reg("esi", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2002,
                        op: Op::Call,
                        output: Some(VarNode::reg("eax", 4)),
                        inputs: vec![VarNode::constant(0x8050000, 4)],
                        note: None, // sp = None (dynamic esp)
                    },
                    ZirInsn {
                        address: 0x2007,
                        op: Op::Add,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(8, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200a,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("eax", 4)],
                        note: None,
                    },
                ],
            }],
        };
        bindings.prepare(0x2000, &mut func, false);
        zeus_ir::to_ssa(&mut func);
        zeus_ir::optimize(&mut func);
        let call = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call.inputs.len(), 3, "expected callee + 2 dynamic args");
        assert!(
            !func.blocks[0].insns.iter().any(|i| i.op == Op::Store),
            "expected all dynamic push stores absorbed: {:?}",
            func.blocks[0].insns
        );
        assert!(
            !func.blocks[0]
                .insns
                .iter()
                .any(|i| matches!(i.op, Op::Add | Op::Sub)),
            "expected esp adjustment chain folded away: {:?}",
            func.blocks[0].insns
        );
    }

    #[test]
    fn x86_32_absorbs_loop_phi_esp_load_push_pattern() {
        let empty_layouts = BTreeMap::new();
        let empty_stack = BTreeMap::new();
        let empty_regparm = BTreeMap::new();
        let empty_arities = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_hints = BTreeMap::new();
        let bindings = CallBindings {
            convention: CallingConvention::Cdecl,
            is_darwin: false,
            layouts: &empty_layouts,
            stack_arguments: &empty_stack,
            regparm_regs: &empty_regparm,
            arities: &empty_arities,
            variadic: &empty_set,
            fixed_vararg_arities: &empty_arities,
            sret_x8: &empty_set,
            go_write_barriers: &empty_set,
            debug_void: &empty_set,
            vararg_hints: &empty_hints,
            indirect_call_arities: &empty_arities,
        };
        let mut insns = Vec::new();
        for k in 0..4u64 {
            let addr_tmp = VarNode::temp(10 + k, 4);
            let val_tmp = VarNode::temp(20 + k, 4);
            insns.push(ZirInsn {
                address: 0x3000 + k * 4,
                op: Op::Add,
                output: Some(addr_tmp.clone()),
                inputs: vec![VarNode::reg("esp", 4), VarNode::constant(0x11c, 4)],
                note: None,
            });
            insns.push(ZirInsn {
                address: 0x3000 + k * 4,
                op: Op::Load,
                output: Some(val_tmp.clone()),
                inputs: vec![addr_tmp],
                note: None,
            });
            insns.push(ZirInsn {
                address: 0x3000 + k * 4,
                op: Op::Sub,
                output: Some(VarNode::reg("esp", 4)),
                inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                note: None,
            });
            insns.push(ZirInsn {
                address: 0x3000 + k * 4,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::reg("esp", 4), val_tmp],
                note: None,
            });
        }
        insns.push(ZirInsn {
            address: 0x3020,
            op: Op::Call,
            output: Some(VarNode::reg("eax", 4)),
            inputs: vec![VarNode::constant(0x805ba80, 4)],
            note: None,
        });
        insns.push(ZirInsn {
            address: 0x3025,
            op: Op::Add,
            output: Some(VarNode::reg("esp", 4)),
            inputs: vec![VarNode::reg("esp", 4), VarNode::constant(0x10, 4)],
            note: None,
        });
        insns.push(ZirInsn {
            address: 0x3028,
            op: Op::Return,
            output: None,
            inputs: vec![VarNode::reg("eax", 4)],
            note: None,
        });
        let mut func = ZirFunction {
            name: "loop_phi_push".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x3000,
                predecessors: vec![],
                successors: vec![],
                insns,
            }],
        };
        bindings.prepare(0x3000, &mut func, false);
        zeus_ir::to_ssa(&mut func);
        zeus_ir::optimize(&mut func);
        let call = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call.inputs.len(), 5, "expected callee + 4 loop-phi args");
        assert!(
            !func.blocks[0].insns.iter().any(|i| i.op == Op::Store),
            "expected all 4 loop-phi push stores absorbed: {:?}",
            func.blocks[0].insns
        );
    }

    #[test]
    fn x86_32_direct_push_ignores_unrelated_struct_load() {
        let empty_layouts = BTreeMap::new();
        let empty_stack = BTreeMap::new();
        let empty_regparm = BTreeMap::new();
        let empty_arities = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_hints = BTreeMap::new();
        let bindings = CallBindings {
            convention: CallingConvention::Cdecl,
            is_darwin: false,
            layouts: &empty_layouts,
            stack_arguments: &empty_stack,
            regparm_regs: &empty_regparm,
            arities: &empty_arities,
            variadic: &empty_set,
            fixed_vararg_arities: &empty_arities,
            sret_x8: &empty_set,
            go_write_barriers: &empty_set,
            debug_void: &empty_set,
            vararg_hints: &empty_hints,
            indirect_call_arities: &empty_arities,
        };
        let p0 = VarNode::temp(1, 4);
        let v0 = VarNode::temp(2, 4);
        let p1 = VarNode::temp(3, 4);
        let v1 = VarNode::temp(4, 4);
        let mut func = ZirFunction {
            name: "heap_push".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x4000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Add,
                        output: Some(p0.clone()),
                        inputs: vec![VarNode::reg("eax", 4), VarNode::constant(0x1c, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Load,
                        output: Some(v0.clone()),
                        inputs: vec![p0],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("esp", 4), v0],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4003,
                        op: Op::Add,
                        output: Some(p1.clone()),
                        inputs: vec![VarNode::reg("eax", 4), VarNode::constant(0x18, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4003,
                        op: Op::Load,
                        output: Some(v1.clone()),
                        inputs: vec![p1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4003,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4003,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("esp", 4), v1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4006,
                        op: Op::Sub,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4006,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("esp", 4), VarNode::reg("edx", 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4007,
                        op: Op::Call,
                        output: Some(VarNode::reg("eax", 4)),
                        inputs: vec![VarNode::constant(0x805ba00, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x400c,
                        op: Op::Add,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(12, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x400f,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("eax", 4)],
                        note: None,
                    },
                ],
            }],
        };
        bindings.prepare(0x4000, &mut func, false);
        zeus_ir::to_ssa(&mut func);
        zeus_ir::optimize(&mut func);
        let call = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call.inputs.len(), 4, "expected callee + 3 absorbed args");
        assert!(
            !func.blocks[0].insns.iter().any(|i| i.op == Op::Store),
            "expected 0 stores remaining: {:?}",
            func.blocks[0].insns
        );
    }

    #[test]
    fn sysv_x86_64_absorbs_variadic_stack_pushes_static_and_dynamic() {
        let mut variadic = BTreeSet::new();
        variadic.insert(0x5b270);
        let mut fixed = BTreeMap::new();
        fixed.insert(0x5b270, 6);
        let empty_layouts = BTreeMap::new();
        let empty_stack = BTreeMap::new();
        let empty_regparm = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_hints = BTreeMap::new();
        let bindings = CallBindings {
            convention: CallingConvention::SysVAmd64,
            is_darwin: false,
            layouts: &empty_layouts,
            stack_arguments: &empty_stack,
            regparm_regs: &empty_regparm,
            arities: &fixed,
            variadic: &variadic,
            fixed_vararg_arities: &fixed,
            sret_x8: &empty_set,
            go_write_barriers: &empty_set,
            debug_void: &empty_set,
            vararg_hints: &empty_hints,
            indirect_call_arities: &empty_layouts
                .keys()
                .map(|&k| (k, 0))
                .collect::<BTreeMap<_, _>>(),
        };
        // Dynamic-rsp push sequence (sp = None) before a 6-fixed-GP variadic call
        let mut dyn_fn = ZirFunction {
            name: "vararg_dyn".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x4a840,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x4a840,
                        op: Op::Sub,
                        output: Some(VarNode::reg("rsp", 8)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(8, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a840,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::reg("r12", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a844,
                        op: Op::Sub,
                        output: Some(VarNode::reg("rsp", 8)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(8, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a844,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(0xdead, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a848,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x5b270, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a84d,
                        op: Op::Add,
                        output: Some(VarNode::reg("rsp", 8)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(16, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4a851,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rax", 8)],
                        note: None,
                    },
                ],
            }],
        };
        bindings.prepare(0x4a840, &mut dyn_fn, false);
        zeus_ir::to_ssa(&mut dyn_fn);
        zeus_ir::optimize(&mut dyn_fn);
        let call = dyn_fn.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(
            call.inputs.len(),
            9,
            "expected callee + 6 GP + 2 stack args"
        );
        assert!(
            !dyn_fn.blocks[0].insns.iter().any(|i| i.op == Op::Store),
            "expected all dynamic rsp pushes absorbed: {:?}",
            dyn_fn.blocks[0].insns
        );

        // Static-rsp stack slots (call_sp:-64) before a 6-fixed-GP variadic call
        let mut static_fn = ZirFunction {
            name: "vararg_static".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x5000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x5000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-56, 8), VarNode::reg("r13", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x5004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-64, 8), VarNode::constant(0xbeef, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x5008,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x5b270, 8)],
                        note: Some("call_sp:-64".into()),
                    },
                    ZirInsn {
                        address: 0x500d,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rax", 8)],
                        note: None,
                    },
                ],
            }],
        };
        bindings.prepare(0x5000, &mut static_fn, false);
        zeus_ir::to_ssa(&mut static_fn);
        zeus_ir::optimize(&mut static_fn);
        let scall = static_fn.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(
            scall.inputs.len(),
            9,
            "expected callee + 6 GP + 2 static stack args"
        );
        assert!(
            !static_fn.blocks[0].insns.iter().any(|i| i.op == Op::Store),
            "expected all static stack pushes absorbed: {:?}",
            static_fn.blocks[0].insns
        );
    }
}
