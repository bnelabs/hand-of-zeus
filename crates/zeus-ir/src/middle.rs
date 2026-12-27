#![forbid(unsafe_code)]
//! Lower lifted native operations to value SSA with a partitioned memory SSA graph.

mod reaching;

pub use reaching::{MemoryDefinitions, ReachingStore};

use crate::ir::{AtomicOp, Op, Space, VarNode, ZirFunction, ZirInsn};
use crate::lift::attach_call_arguments_with_varargs;
use crate::ssa::{DomTree, compute_rpo, to_ssa};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Native middle IR before the optimizer or the pseudocode structurer rewrites it.
pub struct MiddleIr {
    pub values: ZirFunction,
    pub memory: MemorySsa,
}

impl MiddleIr {
    pub fn lower(
        lifted: ZirFunction,
        abi_registers: &[&str],
        callee_arities: &BTreeMap<u64, usize>,
        variadic_targets: &BTreeSet<u64>,
    ) -> Self {
        Self::lower_with_abi(lifted, |code| {
            attach_call_arguments_with_varargs(
                code,
                abi_registers,
                callee_arities,
                variadic_targets,
            );
        })
    }

    pub fn lower_with_abi(mut lifted: ZirFunction, prepare: impl FnOnce(&mut ZirFunction)) -> Self {
        // ABI preparation can fold outgoing stack stores into call arguments. Retain the
        // memory effects and original locations before that rewrite.
        let memory = MemorySsa::build(&lifted);
        prepare(&mut lifted);
        to_ssa(&mut lifted);
        Self {
            values: lifted,
            memory,
        }
    }
}

pub type MemoryVersion = usize;

/// Partitioned memory alias bucket with exact byte-interval bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryPartition {
    FrameSlot {
        offset: i64,
        size: u16,
    },
    GlobalRegion {
        address: u64,
        size: u16,
    },
    PointerBase {
        base_space: Space,
        base_offset: u64,
        base_version: u32,
        offset: i64,
        size: u16,
    },
    HeapIndirect,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PartDef {
    Entry,
    Phi(Vec<MemoryVersion>),
    Access {
        block_id: usize,
        access_idx: usize,
        prev: MemoryVersion,
    },
}

/// Partitioned Memory SSA graph tracking `FrameSlot`, `GlobalRegion`, `PointerBase`, and
/// `HeapIndirect` effects together with per-slot stack escape intervals.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemorySsa {
    /// Reachable blocks in reverse postorder. Version zero is the function's input memory.
    pub blocks: Vec<MemoryBlock>,
    address_bits: u8,
    pub escaped_frame_min: Option<i64>,
    pub escaped_nonneg_min: Option<i64>,
    pub frame_fully_escaped: bool,
    pub(crate) escaped_ranges: Vec<(i64, i64)>,
    pub(crate) open_neg_escape_min: Option<i64>,
    pub(crate) open_nonneg_escape_min: Option<i64>,
    pub(crate) part_defs: Vec<PartDef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryBlock {
    pub id: usize,
    pub address: u64,
    pub entry: MemoryVersion,
    pub exit: MemoryVersion,
    /// Incoming versions for a memory phi defining `entry`. Empty for a single input.
    pub phi_inputs: Vec<MemoryPhiInput>,
    pub accesses: Vec<MemoryAccess>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryPhiInput {
    /// No predecessor means the call into this function, even if its entry has a backedge.
    pub predecessor: Option<usize>,
    pub version: MemoryVersion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryAccess {
    pub address: u64,
    /// Index in the lifted block before argument recovery or scalar SSA inserts instructions.
    pub lifted_instruction: usize,
    pub input: MemoryVersion,
    /// Version defined by a store or clobber. A read only consumes the incoming version.
    pub output: Option<MemoryVersion>,
    pub effect: MemoryEffect,
    pub partition: MemoryPartition,
    pub(crate) part_input: MemoryVersion,
    pub(crate) part_output: Option<MemoryVersion>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryEffect {
    Load {
        location: MemoryLocation,
        lifted_bytes: Option<u16>,
    },
    Store {
        location: MemoryLocation,
        lifted_bytes: Option<u16>,
    },
    Atomic {
        location: MemoryLocation,
        lifted_bytes: Option<u16>,
        op: AtomicOp,
    },
    Call {
        target: Option<u64>,
    },
    Unlifted,
}

/// The operand as represented by the native lifter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryLocation {
    LiftedFrame { offset: i64 },
    Absolute { address: u64 },
    Indirect,
}

pub fn frame_intervals_overlap(o1: i64, s1: u16, o2: i64, s2: u16) -> bool {
    if s1 == 0 || s2 == 0 {
        return true;
    }
    let a1 = i128::from(o1);
    let b1 = a1 + i128::from(s1);
    let a2 = i128::from(o2);
    let b2 = a2 + i128::from(s2);
    a1 < b2 && a2 < b1
}

pub fn global_intervals_overlap(a1: u64, s1: u16, a2: u64, s2: u16) -> bool {
    if s1 == 0 || s2 == 0 {
        return true;
    }
    let s1_start = u128::from(a1);
    let s1_end = s1_start + u128::from(s1);
    let s2_start = u128::from(a2);
    let s2_end = s2_start + u128::from(s2);
    s1_start < s2_end && s2_start < s1_end
}

fn is_frame_pointer_reg(name: &str) -> bool {
    matches!(
        name,
        "sp" | "rsp"
            | "esp"
            | "rbp"
            | "ebp"
            | "x29"
            | "fp"
            | "$sp"
            | "$fp"
            | "r1"
            | "r13"
            | "r15"
            | "wsp"
            | "w29"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrameOrigin {
    Exact(i64),
    UntrackedSp,
}

#[derive(Default)]
struct FrameEscapeAnalysis {
    escaped_frame_min: Option<i64>,
    escaped_nonneg_min: Option<i64>,
    frame_fully_escaped: bool,
    escaped_ranges: Vec<(i64, i64)>,
    open_neg_escape_min: Option<i64>,
    open_nonneg_escape_min: Option<i64>,
}

type SsaVarKey = (Space, u64, u32);
type VarOriginMap = HashMap<SsaVarKey, FrameOrigin>;
type PointerBaseMap = HashMap<SsaVarKey, (Space, u64, u32, i64)>;

fn clobber_partition_bucket(
    part_defs: &mut Vec<PartDef>,
    slot: &mut MemoryVersion,
    block_id: usize,
    access_idx: usize,
) {
    let prev = *slot;
    let ver = part_defs.len();
    part_defs.push(PartDef::Access {
        block_id,
        access_idx,
        prev,
    });
    *slot = ver;
}

impl FrameEscapeAnalysis {
    fn mark_range(&mut self, lo: i64, hi: i64) {
        if lo < 0 {
            let clamped_hi = hi.max(lo.saturating_add(1)).min(0);
            self.escaped_ranges.push((lo, clamped_hi));
            self.escaped_frame_min = Some(self.escaped_frame_min.map_or(lo, |cur| cur.min(lo)));
        } else {
            self.escaped_nonneg_min = Some(self.escaped_nonneg_min.map_or(lo, |cur| cur.min(lo)));
            self.open_nonneg_escape_min =
                Some(self.open_nonneg_escape_min.map_or(lo, |cur| cur.min(lo)));
        }
    }

    fn mark_open(&mut self, off: i64) {
        if off < 0 {
            self.open_neg_escape_min =
                Some(self.open_neg_escape_min.map_or(off, |cur| cur.min(off)));
            self.escaped_frame_min = Some(self.escaped_frame_min.map_or(off, |cur| cur.min(off)));
        } else {
            self.open_nonneg_escape_min =
                Some(self.open_nonneg_escape_min.map_or(off, |cur| cur.min(off)));
            self.escaped_nonneg_min = Some(self.escaped_nonneg_min.map_or(off, |cur| cur.min(off)));
        }
    }
}

fn sign_extend_imm(value: u64, bytes: u16) -> i64 {
    match bytes {
        1 => i64::from(value as i8),
        2 => i64::from(value as i16),
        4 => i64::from(value as i32),
        _ => value as i64,
    }
}

fn is_callee_saved_reg_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "rbx"
            | "ebx"
            | "rbp"
            | "ebp"
            | "r12"
            | "r12d"
            | "r13"
            | "r13d"
            | "r14"
            | "r14d"
            | "r15"
            | "r15d"
            | "x19"
            | "x20"
            | "x21"
            | "x22"
            | "x23"
            | "x24"
            | "x25"
            | "x26"
            | "x27"
            | "x28"
            | "x29"
            | "x30"
            | "w19"
            | "w20"
            | "w21"
            | "w22"
            | "w23"
            | "w24"
            | "w25"
            | "w26"
            | "w27"
            | "w28"
            | "w29"
            | "w30"
            | "d8"
            | "d9"
            | "d10"
            | "d11"
            | "d12"
            | "d13"
            | "d14"
            | "d15"
            | "s0"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "s5"
            | "s6"
            | "s7"
            | "s8"
            | "s9"
            | "s10"
            | "s11"
            | "r4"
            | "r5"
            | "r6"
            | "r7"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "lr"
    )
}

fn var_lookup_key(v: &VarNode) -> (Space, u64, u32) {
    (v.space, v.offset, v.version)
}

fn analyze_frame_escapes(function: &ZirFunction, rpo: &[usize]) -> FrameEscapeAnalysis {
    let mut out = FrameEscapeAnalysis::default();

    // 1. Collect candidate callee-save spill slots (stored directly from an entry callee-save
    //    register and never referenced by address-of).
    let mut addr_taken_slots = BTreeSet::new();
    let mut candidate_callee_saves = BTreeSet::new();
    for block in &function.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Load | Op::Store => {
                    for node in insn.inputs.iter().skip(1) {
                        if node.space == Space::Stack {
                            addr_taken_slots.insert(node.offset as i64);
                        }
                    }
                    if insn.op == Op::Store
                        && insn.inputs.len() >= 2
                        && insn.inputs[0].space == Space::Stack
                        && (insn.inputs[0].offset as i64) < 0
                    {
                        let val = &insn.inputs[1];
                        if val.space == Space::Register
                            && val.version == 0
                            && val.name.as_deref().is_some_and(is_callee_saved_reg_name)
                        {
                            candidate_callee_saves.insert(insn.inputs[0].offset as i64);
                        }
                    }
                }
                Op::X86Flags(_) | Op::Arm64Flags(_) => {}
                _ => {
                    for node in insn.inputs.iter().chain(insn.output.iter()) {
                        if node.space == Space::Stack {
                            addr_taken_slots.insert(node.offset as i64);
                        }
                    }
                }
            }
        }
    }
    let callee_save_slots: BTreeSet<i64> = candidate_callee_saves
        .difference(&addr_taken_slots)
        .copied()
        .collect();

    let upper_bound_from = |start: i64| -> i64 {
        if start >= -1 {
            return 0;
        }
        callee_save_slots
            .range((start + 1)..0)
            .next()
            .copied()
            .unwrap_or(0)
    };

    // 2. Track canonical SP/FP offsets in RPO across blocks so `lea reg, [rsp + disp]`
    //    resolves to exact per-slot intervals instead of setting `frame_fully_escaped`.
    let mut exit_origins: Vec<Option<VarOriginMap>> = vec![None; function.blocks.len()];
    let ptr_bytes = u16::from(function.architecture.bits() / 8).max(4);

    for &bid in rpo {
        let block = &function.blocks[bid];
        let mut origins: VarOriginMap = if bid == function.entry && block.predecessors.is_empty() {
            HashMap::new()
        } else {
            let mut merged: Option<VarOriginMap> = None;
            for &pred in &block.predecessors {
                let Some(pred_map) = &exit_origins[pred] else {
                    continue;
                };
                match &mut merged {
                    None => merged = Some(pred_map.clone()),
                    Some(cur) => {
                        cur.retain(|k, v| pred_map.get(k) == Some(v));
                    }
                }
            }
            merged.unwrap_or_default()
        };

        let lookup_origin = |v: &VarNode, map: &VarOriginMap| {
            if v.space == Space::Stack {
                return Some(FrameOrigin::Exact(v.offset as i64));
            }
            if let Some(orig) = map.get(&var_lookup_key(v)).copied() {
                return Some(orig);
            }
            if v.space == Space::Register
                && v.version == 0
                && v.name.as_deref().is_some_and(is_frame_pointer_reg)
            {
                return Some(FrameOrigin::UntrackedSp);
            }
            None
        };

        for insn in &block.insns {
            match insn.op {
                Op::Load | Op::Store => {
                    if let Some(ptr) = insn.inputs.first()
                        && ptr.space != Space::Stack
                    {
                        match lookup_origin(ptr, &origins) {
                            Some(FrameOrigin::Exact(off)) => {
                                let acc_sz = if insn.op == Op::Load {
                                    insn.output.as_ref().map_or(8, |o| i64::from(o.size.max(1)))
                                } else {
                                    insn.inputs.get(1).map_or(8, |v| i64::from(v.size.max(1)))
                                };
                                out.mark_range(off, off.saturating_add(acc_sz));
                            }
                            Some(FrameOrigin::UntrackedSp) => {
                                out.frame_fully_escaped = true;
                            }
                            None => {}
                        }
                    }
                    for node in insn.inputs.iter().skip(1) {
                        if insn.op == Op::Store
                            && insn.inputs.first().is_some_and(|p| p.space == Space::Stack)
                            && node.space == Space::Register
                            && node.name.as_deref().is_some_and(is_frame_pointer_reg)
                        {
                            continue;
                        }
                        if node.space == Space::Stack {
                            let off = node.offset as i64;
                            out.mark_range(off, upper_bound_from(off));
                        } else {
                            match lookup_origin(node, &origins) {
                                Some(FrameOrigin::Exact(off)) => {
                                    out.mark_range(off, upper_bound_from(off));
                                }
                                Some(FrameOrigin::UntrackedSp) => {
                                    out.frame_fully_escaped = true;
                                }
                                None => {}
                            }
                        }
                    }
                    if insn.op == Op::Load
                        && let Some(dst) = &insn.output
                        && dst.is_ssa_trackable()
                    {
                        origins.remove(&var_lookup_key(dst));
                    }
                }
                Op::X86Flags(_) | Op::Arm64Flags(_) => {}
                Op::Copy if insn.inputs.len() == 1 => {
                    let src = &insn.inputs[0];
                    let src_orig = lookup_origin(src, &origins);
                    if src.space == Space::Stack {
                        let off = src.offset as i64;
                        out.mark_range(off, upper_bound_from(off));
                    } else if let Some(out_v) = &insn.output
                        && !(out_v.space == Space::Register
                            && out_v.name.as_deref().is_some_and(is_frame_pointer_reg))
                    {
                        match src_orig {
                            Some(FrameOrigin::Exact(off)) => {
                                if out_v.space == Space::Register {
                                    out.mark_range(off, upper_bound_from(off));
                                }
                            }
                            Some(FrameOrigin::UntrackedSp)
                                if out_v.space == Space::Register || out_v.space == Space::Temp =>
                            {
                                out.frame_fully_escaped = true;
                            }
                            Some(FrameOrigin::UntrackedSp) | None => {}
                        }
                    }
                    if let Some(dst) = &insn.output {
                        if dst.space == Space::Stack {
                            let off = dst.offset as i64;
                            out.mark_range(off, upper_bound_from(off));
                        } else if dst.is_ssa_trackable() {
                            if let Some(orig) = src_orig {
                                origins.insert(var_lookup_key(dst), orig);
                            } else {
                                origins.remove(&var_lookup_key(dst));
                            }
                        }
                    }
                }
                Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                    let lhs = &insn.inputs[0];
                    let rhs = &insn.inputs[1];
                    let lhs_orig = lookup_origin(lhs, &origins);
                    let rhs_orig = lookup_origin(rhs, &origins);

                    let resolved = if rhs.space == Space::Constant
                        && let Some(orig) = lhs_orig
                    {
                        let disp = sign_extend_imm(rhs.offset, lhs.size.max(ptr_bytes));
                        let delta = if insn.op == Op::Add {
                            disp
                        } else {
                            disp.saturating_neg()
                        };
                        match orig {
                            FrameOrigin::Exact(base) => {
                                Some(FrameOrigin::Exact(base.saturating_add(delta)))
                            }
                            FrameOrigin::UntrackedSp => {
                                if delta < 0 {
                                    Some(FrameOrigin::Exact(delta))
                                } else {
                                    None
                                }
                            }
                        }
                    } else if insn.op == Op::Add
                        && lhs.space == Space::Constant
                        && let Some(orig) = rhs_orig
                    {
                        let delta = sign_extend_imm(lhs.offset, rhs.size.max(ptr_bytes));
                        match orig {
                            FrameOrigin::Exact(base) => {
                                Some(FrameOrigin::Exact(base.saturating_add(delta)))
                            }
                            FrameOrigin::UntrackedSp => {
                                if delta < 0 {
                                    Some(FrameOrigin::Exact(delta))
                                } else {
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    };

                    if lhs.space == Space::Stack {
                        let off = lhs.offset as i64;
                        if resolved.is_none() {
                            out.mark_open(off);
                        }
                    }
                    if rhs.space == Space::Stack {
                        let off = rhs.offset as i64;
                        if resolved.is_none() {
                            out.mark_open(off);
                        }
                    }

                    let dst_is_fp = insn.output.as_ref().is_some_and(|d| {
                        d.space == Space::Register
                            && d.name.as_deref().is_some_and(is_frame_pointer_reg)
                    });

                    if resolved.is_none() {
                        for orig in [lhs_orig, rhs_orig].into_iter().flatten() {
                            match orig {
                                FrameOrigin::Exact(off) => {
                                    if !dst_is_fp {
                                        out.mark_open(off);
                                    }
                                }
                                FrameOrigin::UntrackedSp => {
                                    if !dst_is_fp {
                                        out.frame_fully_escaped = true;
                                    }
                                }
                            }
                        }
                    } else if let (Some(FrameOrigin::Exact(off)), Some(dst)) =
                        (resolved, &insn.output)
                        && !dst_is_fp
                        && dst.space == Space::Register
                    {
                        out.mark_range(off, upper_bound_from(off));
                    }

                    if let Some(dst) = &insn.output {
                        if dst.space == Space::Stack {
                            let off = dst.offset as i64;
                            out.mark_range(off, upper_bound_from(off));
                        } else if dst.is_ssa_trackable() {
                            if let Some(orig) = resolved {
                                origins.insert(var_lookup_key(dst), orig);
                            } else {
                                origins.remove(&var_lookup_key(dst));
                            }
                        }
                    }
                }
                _ => {
                    for node in &insn.inputs {
                        if node.space == Space::Stack {
                            let off = node.offset as i64;
                            out.mark_range(off, upper_bound_from(off));
                        } else if matches!(
                            insn.op,
                            Op::Call
                                | Op::CallInd
                                | Op::Return
                                | Op::CallOther
                                | Op::Atomic(_)
                                | Op::Branch
                                | Op::CBranch
                        ) {
                            match lookup_origin(node, &origins) {
                                Some(FrameOrigin::Exact(off)) => {
                                    out.mark_range(off, upper_bound_from(off));
                                }
                                Some(FrameOrigin::UntrackedSp) => {
                                    out.frame_fully_escaped = true;
                                }
                                None => {}
                            }
                        }
                    }
                    if let Some(out_v) = &insn.output {
                        if out_v.space == Space::Stack {
                            let off = out_v.offset as i64;
                            out.mark_range(off, upper_bound_from(off));
                        } else if (out_v.space == Space::Temp
                            || (out_v.space == Space::Register
                                && !out_v.name.as_deref().is_some_and(is_frame_pointer_reg)))
                            && insn.inputs.iter().any(|inp| {
                                matches!(
                                    lookup_origin(inp, &origins),
                                    Some(FrameOrigin::UntrackedSp)
                                )
                            })
                        {
                            out.frame_fully_escaped = true;
                        } else if out_v.space == Space::Register {
                            for inp in &insn.inputs {
                                if let Some(FrameOrigin::Exact(off)) = lookup_origin(inp, &origins)
                                {
                                    out.mark_range(off, upper_bound_from(off));
                                }
                            }
                        }
                        if out_v.is_ssa_trackable() {
                            origins.remove(&var_lookup_key(out_v));
                        }
                    }
                }
            }
        }

        exit_origins[bid] = Some(origins);
    }

    // Coalesce sorted escaped ranges for fast overlap tests.
    if out.escaped_ranges.len() > 1 {
        out.escaped_ranges.sort_unstable();
        let mut coalesced: Vec<(i64, i64)> = Vec::with_capacity(out.escaped_ranges.len());
        for (lo, hi) in out.escaped_ranges {
            if let Some(last) = coalesced.last_mut()
                && lo <= last.1
            {
                last.1 = last.1.max(hi);
            } else {
                coalesced.push((lo, hi));
            }
        }
        out.escaped_ranges = coalesced;
    }

    out
}

pub(crate) fn is_frame_slot_escaped_with_ranges(
    frame_fully_escaped: bool,
    escaped_ranges: &[(i64, i64)],
    open_neg_escape_min: Option<i64>,
    offset: i64,
    size: u16,
) -> bool {
    if frame_fully_escaped || size == 0 || offset >= 0 {
        return true;
    }
    let start = i128::from(offset);
    let end = start + i128::from(size);
    if open_neg_escape_min.is_some_and(|min_off| end > i128::from(min_off)) {
        return true;
    }
    escaped_ranges
        .iter()
        .any(|&(lo, hi)| start < i128::from(hi) && i128::from(lo) < end)
}

fn collect_pointer_bases(function: &ZirFunction) -> PointerBaseMap {
    let mut bases: PointerBaseMap = HashMap::new();
    if !function.is_ssa {
        return bases;
    }
    let ptr_bytes = u16::from(function.architecture.bits() / 8).max(4);
    for bid in compute_rpo(function) {
        let block = &function.blocks[bid];
        for insn in &block.insns {
            let Some(out) = &insn.output else {
                continue;
            };
            if !out.is_ssa_trackable() || out.version == 0 {
                continue;
            }
            let out_key = var_lookup_key(out);
            match insn.op {
                Op::Copy if insn.inputs.len() == 1 => {
                    let src = &insn.inputs[0];
                    if matches!(src.space, Space::Register | Space::Temp)
                        && (src.version > 0 || src.space == Space::Register)
                        && !src.name.as_deref().is_some_and(is_frame_pointer_reg)
                    {
                        if let Some(&(bs, bo, bv, boff)) = bases.get(&var_lookup_key(src)) {
                            bases.insert(out_key, (bs, bo, bv, boff));
                        } else {
                            bases.insert(out_key, (src.space, src.offset, src.version, 0));
                        }
                    }
                }
                Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                    let lhs = &insn.inputs[0];
                    let rhs = &insn.inputs[1];
                    let pair = if rhs.space == Space::Constant {
                        let d = sign_extend_imm(rhs.offset, lhs.size.max(ptr_bytes));
                        Some((
                            lhs,
                            if insn.op == Op::Add {
                                d
                            } else {
                                d.saturating_neg()
                            },
                        ))
                    } else if insn.op == Op::Add && lhs.space == Space::Constant {
                        Some((rhs, sign_extend_imm(lhs.offset, rhs.size.max(ptr_bytes))))
                    } else {
                        None
                    };
                    if let Some((base_node, delta)) = pair
                        && matches!(base_node.space, Space::Register | Space::Temp)
                        && (base_node.version > 0 || base_node.space == Space::Register)
                        && !base_node.name.as_deref().is_some_and(is_frame_pointer_reg)
                    {
                        if let Some(&(bs, bo, bv, boff)) = bases.get(&var_lookup_key(base_node)) {
                            bases.insert(out_key, (bs, bo, bv, boff.saturating_add(delta)));
                        } else {
                            bases.insert(
                                out_key,
                                (base_node.space, base_node.offset, base_node.version, delta),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
    bases
}

impl MemorySsa {
    pub fn build(function: &ZirFunction) -> Self {
        if function.blocks.is_empty() {
            return Self::default();
        }
        let order = compute_rpo(function);
        let escapes = analyze_frame_escapes(function, &order);
        let ptr_bases = collect_pointer_bases(function);
        let mut reachable = vec![false; function.blocks.len()];
        for &id in &order {
            reachable[id] = true;
        }
        let mut exits = vec![None; function.blocks.len()];
        let mut blocks = Vec::with_capacity(order.len());
        let mut last_version = 0;
        let mut define = || {
            last_version += 1;
            last_version
        };

        // Pass 1: build canonical MemoryBlock structure and collect interval components for
        // partitioned FrameSlot / GlobalRegion streams.
        let mut frame_intervals: Vec<(i64, u16)> = Vec::new();
        let mut global_intervals: Vec<(u64, u16)> = Vec::new();

        for &id in &order {
            let block = &function.blocks[id];
            let predecessors = block
                .predecessors
                .iter()
                .copied()
                .filter(|&predecessor| reachable[predecessor]);
            let incoming: Vec<_> = (id == function.entry)
                .then_some(None)
                .into_iter()
                .chain(predecessors.map(Some))
                .collect();
            let (entry, phi_inputs) = match incoming.as_slice() {
                [None] => (0, Vec::new()),
                [Some(predecessor)] => (
                    exits[*predecessor].expect("a sole reachable predecessor is earlier in RPO"),
                    Vec::new(),
                ),
                _ => (
                    define(),
                    incoming
                        .into_iter()
                        .map(|predecessor| MemoryPhiInput {
                            predecessor,
                            version: 0,
                        })
                        .collect(),
                ),
            };
            let mut current = entry;
            let mut accesses = Vec::new();
            for (index, insn) in block.insns.iter().enumerate() {
                let Some(effect) = MemoryEffect::for_instruction(insn) else {
                    continue;
                };
                let partition = effect.partition_with_bases(insn, &ptr_bases);
                match partition {
                    MemoryPartition::FrameSlot { offset, size } if offset < 0 && size > 0 => {
                        frame_intervals.push((offset, size));
                    }
                    MemoryPartition::GlobalRegion { address, size } if size > 0 => {
                        global_intervals.push((address, size));
                    }
                    _ => {}
                }
                let output = insn.op.may_write_memory().then(&mut define);
                accesses.push(MemoryAccess {
                    address: insn.address,
                    lifted_instruction: index,
                    input: current,
                    output,
                    effect,
                    partition,
                    part_input: 0,
                    part_output: None,
                });
                current = output.unwrap_or(current);
            }
            exits[id] = Some(current);
            blocks.push(MemoryBlock {
                id,
                address: block.start_address,
                entry,
                exit: current,
                phi_inputs,
                accesses,
            });
        }

        // Loop edges may refer to memory defined later in reverse postorder.
        for block in &mut blocks {
            for input in &mut block.phi_inputs {
                if let Some(predecessor) = input.predecessor {
                    input.version = exits[predecessor].expect("reachable predecessor has an exit");
                }
            }
        }

        // Pass 2: Assign connected interval component buckets and build disjoint Partitioned
        // Memory SSA version chains (`part_defs`) so `reaching_store` walks only matching chains.
        let mut frame_comps: Vec<(i128, i128, usize)> = Vec::new(); // (lo, hi, bucket_idx)
        frame_intervals.sort_unstable();
        frame_intervals.dedup();
        let mut frame_has_write = Vec::new();
        let mut cur_comp_start = 0i128;
        let mut cur_comp_end = i128::MIN;
        let mut has_cur_frame = false;
        for (off, sz) in &frame_intervals {
            let lo = i128::from(*off);
            let hi = lo + i128::from(*sz);
            if !has_cur_frame || lo >= cur_comp_end {
                if has_cur_frame {
                    let bidx = frame_has_write.len();
                    frame_comps.push((cur_comp_start, cur_comp_end, bidx));
                    frame_has_write.push(false);
                }
                cur_comp_start = lo;
                cur_comp_end = hi;
                has_cur_frame = true;
            } else {
                cur_comp_end = cur_comp_end.max(hi);
            }
        }
        if has_cur_frame {
            let bidx = frame_has_write.len();
            frame_comps.push((cur_comp_start, cur_comp_end, bidx));
            frame_has_write.push(false);
        }

        let lookup_frame_comp = |off: i64| -> Option<usize> {
            let off_wide = i128::from(off);
            let pos = frame_comps.partition_point(|&(lo, _, _)| lo <= off_wide);
            if pos == 0 {
                return None;
            }
            let (lo, hi, idx) = frame_comps[pos - 1];
            (off_wide >= lo && off_wide < hi).then_some(idx)
        };

        let mut global_comps: Vec<(u128, u128, usize)> = Vec::new();
        global_intervals.sort_unstable();
        global_intervals.dedup();
        let mut global_has_write = Vec::new();
        let mut g_start = 0u128;
        let mut g_end = 0u128;
        let mut has_cur_global = false;
        for (addr, sz) in &global_intervals {
            let lo = u128::from(*addr);
            let hi = lo + u128::from(*sz);
            if !has_cur_global || lo >= g_end {
                if has_cur_global {
                    let bidx = global_has_write.len();
                    global_comps.push((g_start, g_end, bidx));
                    global_has_write.push(false);
                }
                g_start = lo;
                g_end = hi;
                has_cur_global = true;
            } else {
                g_end = g_end.max(hi);
            }
        }
        if has_cur_global {
            let bidx = global_has_write.len();
            global_comps.push((g_start, g_end, bidx));
            global_has_write.push(false);
        }

        let lookup_global_comp = |addr: u64| -> Option<usize> {
            let addr_wide = u128::from(addr);
            let pos = global_comps.partition_point(|&(lo, _, _)| lo <= addr_wide);
            if pos == 0 {
                return None;
            }
            let (lo, hi, idx) = global_comps[pos - 1];
            (addr_wide >= lo && addr_wide < hi).then_some(idx)
        };

        for block in &blocks {
            for access in &block.accesses {
                if matches!(
                    access.effect,
                    MemoryEffect::Store { .. } | MemoryEffect::Atomic { .. }
                ) {
                    match access.partition {
                        MemoryPartition::FrameSlot { offset, size } if offset < 0 && size > 0 => {
                            if let Some(ci) = lookup_frame_comp(offset) {
                                frame_has_write[ci] = true;
                            }
                        }
                        MemoryPartition::GlobalRegion { address, size } if size > 0 => {
                            if let Some(gi) = lookup_global_comp(address) {
                                global_has_write[gi] = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // Bucket 0 = HeapBucket (calls, unlifted, atomics, indirect/pointerbase writes).
        // Buckets 1.. = writable FrameComponents (non-escaping ones never clobbered by HeapBucket),
        // then writable GlobalComponents (clobbered by HeapBucket writes).
        let mut frame_comp_to_bucket: Vec<Option<usize>> = vec![None; frame_comps.len()];
        let mut escaped_frame_buckets = Vec::new();
        let mut active_buckets = 1usize;
        for (ci, &(lo, hi, _)) in frame_comps.iter().enumerate() {
            if frame_has_write[ci] {
                let sz_u16 =
                    u16::try_from((hi - lo).clamp(1, i128::from(u16::MAX))).unwrap_or(u16::MAX);
                let lo_i64 = lo.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                let is_esc = is_frame_slot_escaped_with_ranges(
                    escapes.frame_fully_escaped,
                    &escapes.escaped_ranges,
                    escapes.open_neg_escape_min,
                    lo_i64,
                    sz_u16,
                );
                let b = active_buckets;
                active_buckets += 1;
                frame_comp_to_bucket[ci] = Some(b);
                if is_esc {
                    escaped_frame_buckets.push(b);
                }
            }
        }
        let first_global_bucket = active_buckets;
        let mut global_comp_to_bucket: Vec<Option<usize>> = vec![None; global_comps.len()];
        for (gi, _) in global_comps.iter().enumerate() {
            if global_has_write[gi] {
                let b = active_buckets;
                active_buckets += 1;
                global_comp_to_bucket[gi] = Some(b);
            }
        }

        let mut part_defs = vec![PartDef::Entry];
        let mut part_exits: Vec<Option<Vec<MemoryVersion>>> = vec![None; function.blocks.len()];
        let mut pending_part_phis: Vec<(MemoryVersion, usize, Vec<Option<usize>>)> = Vec::new();

        for block_ref in &mut blocks {
            let bid = block_ref.id;
            let preds = &block_ref.phi_inputs;
            let mut cur = if preds.is_empty() {
                let sole_pred = function.blocks[bid]
                    .predecessors
                    .iter()
                    .copied()
                    .find(|&p| reachable[p]);
                if let Some(p) = sole_pred {
                    part_exits[p]
                        .clone()
                        .unwrap_or_else(|| vec![0; active_buckets])
                } else {
                    vec![0; active_buckets]
                }
            } else {
                let mut merged = vec![0; active_buckets];
                for (b, slot) in merged.iter_mut().enumerate() {
                    let all_ready = preds
                        .iter()
                        .all(|inp| inp.predecessor.is_none_or(|p| part_exits[p].is_some()));
                    if all_ready {
                        let first = preds[0]
                            .predecessor
                            .and_then(|p| part_exits[p].as_ref())
                            .map_or(0, |ex| ex[b]);
                        let all_same = preds.iter().all(|inp| {
                            inp.predecessor
                                .and_then(|p| part_exits[p].as_ref())
                                .map_or(0, |ex| ex[b])
                                == first
                        });
                        if all_same {
                            *slot = first;
                            continue;
                        }
                    }
                    let phi_id = part_defs.len();
                    part_defs.push(PartDef::Phi(Vec::new()));
                    pending_part_phis.push((
                        phi_id,
                        b,
                        preds.iter().map(|inp| inp.predecessor).collect(),
                    ));
                    *slot = phi_id;
                }
                merged
            };

            for (ai, access) in block_ref.accesses.iter_mut().enumerate() {
                match access.effect {
                    MemoryEffect::Load { .. } => {
                        let b = match access.partition {
                            MemoryPartition::FrameSlot { offset, size }
                                if offset < 0 && size > 0 =>
                            {
                                lookup_frame_comp(offset).and_then(|ci| frame_comp_to_bucket[ci])
                            }
                            MemoryPartition::GlobalRegion { address, size } if size > 0 => {
                                lookup_global_comp(address).and_then(|gi| global_comp_to_bucket[gi])
                            }
                            _ => Some(0),
                        };
                        access.part_input = b.map_or(0, |bucket| cur[bucket]);
                    }
                    MemoryEffect::Store { .. } => {
                        let resolved_bucket = match access.partition {
                            MemoryPartition::FrameSlot { offset, size }
                                if offset < 0 && size > 0 =>
                            {
                                lookup_frame_comp(offset).and_then(|ci| frame_comp_to_bucket[ci])
                            }
                            MemoryPartition::GlobalRegion { address, size } if size > 0 => {
                                lookup_global_comp(address).and_then(|gi| global_comp_to_bucket[gi])
                            }
                            _ => None,
                        };
                        if let Some(bucket) = resolved_bucket {
                            let prev = cur[bucket];
                            let ver = part_defs.len();
                            part_defs.push(PartDef::Access {
                                block_id: bid,
                                access_idx: ai,
                                prev,
                            });
                            access.part_input = prev;
                            access.part_output = Some(ver);
                            cur[bucket] = ver;
                        } else {
                            // Indirect or PointerBase store (or extreme fallback) aliases HeapBucket,
                            // GlobalComponents, and any escaped FrameComponents, while leaving
                            // non-escaping FrameComponents untouched.
                            let prev0 = cur[0];
                            let ver0 = part_defs.len();
                            part_defs.push(PartDef::Access {
                                block_id: bid,
                                access_idx: ai,
                                prev: prev0,
                            });
                            access.part_input = prev0;
                            access.part_output = Some(ver0);
                            cur[0] = ver0;
                            for &b in &escaped_frame_buckets {
                                clobber_partition_bucket(&mut part_defs, &mut cur[b], bid, ai);
                            }
                            for slot in cur
                                .iter_mut()
                                .take(active_buckets)
                                .skip(first_global_bucket)
                            {
                                clobber_partition_bucket(&mut part_defs, slot, bid, ai);
                            }
                        }
                    }
                    MemoryEffect::Atomic { .. } => {
                        let own_frame_bucket = match access.partition {
                            MemoryPartition::FrameSlot { offset, size }
                                if offset < 0 && size > 0 =>
                            {
                                lookup_frame_comp(offset).and_then(|ci| frame_comp_to_bucket[ci])
                            }
                            _ => None,
                        };
                        let prev0 = cur[0];
                        let ver0 = part_defs.len();
                        part_defs.push(PartDef::Access {
                            block_id: bid,
                            access_idx: ai,
                            prev: prev0,
                        });
                        access.part_input = own_frame_bucket.map_or(prev0, |b| cur[b]);
                        access.part_output = Some(ver0);
                        cur[0] = ver0;
                        if let Some(ob) = own_frame_bucket {
                            clobber_partition_bucket(&mut part_defs, &mut cur[ob], bid, ai);
                        }
                        for &b in &escaped_frame_buckets {
                            if Some(b) == own_frame_bucket {
                                continue;
                            }
                            clobber_partition_bucket(&mut part_defs, &mut cur[b], bid, ai);
                        }
                        for slot in cur
                            .iter_mut()
                            .take(active_buckets)
                            .skip(first_global_bucket)
                        {
                            clobber_partition_bucket(&mut part_defs, slot, bid, ai);
                        }
                    }
                    MemoryEffect::Call { .. } | MemoryEffect::Unlifted => {
                        let prev0 = cur[0];
                        let ver0 = part_defs.len();
                        part_defs.push(PartDef::Access {
                            block_id: bid,
                            access_idx: ai,
                            prev: prev0,
                        });
                        access.part_input = prev0;
                        access.part_output = Some(ver0);
                        cur[0] = ver0;
                        for &b in &escaped_frame_buckets {
                            clobber_partition_bucket(&mut part_defs, &mut cur[b], bid, ai);
                        }
                        for slot in cur
                            .iter_mut()
                            .take(active_buckets)
                            .skip(first_global_bucket)
                        {
                            clobber_partition_bucket(&mut part_defs, slot, bid, ai);
                        }
                    }
                }
            }
            part_exits[bid] = Some(cur);
        }

        for (phi_id, b, pred_ids) in pending_part_phis {
            let inputs: Vec<MemoryVersion> = pred_ids
                .into_iter()
                .map(|pred| {
                    pred.and_then(|p| part_exits[p].as_ref())
                        .map_or(0, |ex| ex[b])
                })
                .collect();
            part_defs[phi_id] = PartDef::Phi(inputs);
        }

        let address_bits = function.architecture.bits();
        Self {
            blocks,
            address_bits,
            escaped_frame_min: escapes.escaped_frame_min,
            escaped_nonneg_min: escapes.escaped_nonneg_min,
            frame_fully_escaped: escapes.frame_fully_escaped,
            escaped_ranges: escapes.escaped_ranges,
            open_neg_escape_min: escapes.open_neg_escape_min,
            open_nonneg_escape_min: escapes.open_nonneg_escape_min,
            part_defs,
        }
    }

    pub fn is_frame_slot_escaped(&self, offset: i64, size: u16) -> bool {
        is_frame_slot_escaped_with_ranges(
            self.frame_fully_escaped,
            &self.escaped_ranges,
            self.open_neg_escape_min,
            offset,
            size,
        )
    }
}

impl MemoryEffect {
    pub fn partition(self) -> MemoryPartition {
        match self {
            Self::Load {
                location,
                lifted_bytes,
            }
            | Self::Store {
                location,
                lifted_bytes,
            }
            | Self::Atomic {
                location,
                lifted_bytes,
                ..
            } => {
                let size = lifted_bytes.unwrap_or(0);
                match location {
                    MemoryLocation::LiftedFrame { offset } if size > 0 => {
                        MemoryPartition::FrameSlot { offset, size }
                    }
                    MemoryLocation::Absolute { address } if size > 0 => {
                        MemoryPartition::GlobalRegion { address, size }
                    }
                    _ => MemoryPartition::HeapIndirect,
                }
            }
            Self::Call { .. } | Self::Unlifted => MemoryPartition::HeapIndirect,
        }
    }

    fn partition_with_bases(self, insn: &ZirInsn, ptr_bases: &PointerBaseMap) -> MemoryPartition {
        let base_part = self.partition();
        if !matches!(base_part, MemoryPartition::HeapIndirect) {
            return base_part;
        }
        let size = match self {
            Self::Load { lifted_bytes, .. } | Self::Store { lifted_bytes, .. } => {
                lifted_bytes.unwrap_or(0)
            }
            _ => 0,
        };
        if size == 0 {
            return base_part;
        }
        let Some(ptr) = insn.inputs.first() else {
            return base_part;
        };
        if let Some(&(bs, bo, bv, off)) = ptr_bases.get(&var_lookup_key(ptr)) {
            return MemoryPartition::PointerBase {
                base_space: bs,
                base_offset: bo,
                base_version: bv,
                offset: off,
                size,
            };
        }
        if matches!(ptr.space, Space::Register | Space::Temp)
            && (ptr.version > 0 || ptr.space == Space::Register)
            && !ptr.name.as_deref().is_some_and(is_frame_pointer_reg)
        {
            return MemoryPartition::PointerBase {
                base_space: ptr.space,
                base_offset: ptr.offset,
                base_version: ptr.version,
                offset: 0,
                size,
            };
        }
        base_part
    }

    fn for_instruction(insn: &ZirInsn) -> Option<Self> {
        let operand = insn.inputs.first();
        let width =
            |value: Option<&VarNode>| value.map(|value| value.size).filter(|&size| size > 0);
        let location = |operand: Option<&VarNode>| match operand {
            Some(var) if var.space == Space::Stack => MemoryLocation::LiftedFrame {
                offset: var.offset as i64,
            },
            Some(var) if matches!(var.space, Space::Constant | Space::Ram) => {
                MemoryLocation::Absolute {
                    address: var.offset,
                }
            }
            _ => MemoryLocation::Indirect,
        };

        match insn.op {
            Op::Load => Some(Self::Load {
                location: location(operand),
                lifted_bytes: width(insn.output.as_ref()),
            }),
            Op::Store => Some(Self::Store {
                location: location(operand),
                lifted_bytes: width(insn.inputs.get(1)),
            }),
            Op::Atomic(op) => Some(Self::Atomic {
                location: if op == AtomicOp::Fence {
                    MemoryLocation::Indirect
                } else {
                    location(operand)
                },
                lifted_bytes: if op == AtomicOp::Fence {
                    None
                } else {
                    width(insn.output.as_ref()).or_else(|| width(insn.inputs.get(1)))
                },
                op,
            }),
            Op::Call | Op::CallInd => Some(Self::Call {
                target: operand
                    .filter(|target| target.space == Space::Constant)
                    .map(|target| target.offset),
            }),
            Op::Unimplemented | Op::Opaque => Some(Self::Unlifted),
            _ => None,
        }
    }
}

fn alloc_fresh_temp(func: &ZirFunction, used: &mut BTreeSet<u64>) -> u64 {
    if used.is_empty() {
        for block in &func.blocks {
            for insn in &block.insns {
                for node in insn.inputs.iter().chain(insn.output.iter()) {
                    if node.space == Space::Temp {
                        used.insert(node.offset);
                    }
                }
            }
        }
    }
    let mut cand = 0x7800_0000_0000_0000_u64;
    while !used.insert(cand) {
        cand = cand.wrapping_add(1);
    }
    cand
}

pub fn forward_non_escaping_stack_loads(func: &mut ZirFunction) -> (usize, usize) {
    if !func.is_ssa || func.blocks.is_empty() || func.entry >= func.blocks.len() {
        return (0, 0);
    }
    let dom = DomTree::compute(func);
    forward_non_escaping_stack_loads_with_dom(func, &dom)
}

/// Forward non-escaping negative `FrameSlot` loads from their unique dominating reaching store
/// (including across `Op::Call`, `Op::Atomic`, and unrelated `HeapIndirect`/`GlobalRegion` stores),
/// and delete dead non-escaping negative frame stores once no loads overlap them.
pub fn forward_non_escaping_stack_loads_with_dom(
    func: &mut ZirFunction,
    dom: &DomTree,
) -> (usize, usize) {
    if !func.is_ssa || func.blocks.is_empty() || func.entry >= func.blocks.len() {
        return (0, 0);
    }

    let mem = MemorySsa::build(func);
    if mem.blocks.is_empty() {
        return (0, 0);
    }
    let defs = mem.definitions();

    #[derive(Clone, Copy)]
    struct Fwd {
        load_bid: usize,
        load_idx: usize,
        store_bid: usize,
        store_idx: usize,
    }

    let mut forwards = Vec::new();
    for mblock in &mem.blocks {
        for access in &mblock.accesses {
            let MemoryPartition::FrameSlot { offset, size } = access.partition else {
                continue;
            };
            if offset >= 0 || mem.is_frame_slot_escaped(offset, size) {
                continue;
            }
            if !matches!(access.effect, MemoryEffect::Load { .. }) {
                continue;
            }
            let Some((store_bid, store)) = defs.reaching_store_with_block(access) else {
                continue;
            };
            if !dom.dominates(store_bid, mblock.id)
                || (store_bid == mblock.id && store.lifted_instruction >= access.lifted_instruction)
            {
                continue;
            }
            let store_insn = &func.blocks[store_bid].insns[store.lifted_instruction];
            let load_insn = &func.blocks[mblock.id].insns[access.lifted_instruction];
            if store_insn.op != Op::Store || load_insn.op != Op::Load || store_insn.inputs.len() < 2
            {
                continue;
            }
            let store_val = &store_insn.inputs[1];
            let Some(load_dst) = &load_insn.output else {
                continue;
            };
            if store_val.size != load_dst.size || load_dst.size == 0 || load_dst.size > 8 {
                continue;
            }
            if store_val.space == Space::Constant || store_val.is_ssa_trackable() {
                forwards.push(Fwd {
                    load_bid: mblock.id,
                    load_idx: access.lifted_instruction,
                    store_bid,
                    store_idx: store.lifted_instruction,
                });
            }
        }
    }

    let mut forwarded = 0usize;
    if !forwards.is_empty() {
        let mut used_temps = BTreeSet::new();
        let mut snapshots: BTreeMap<(usize, usize), VarNode> = BTreeMap::new();
        let mut replacements: Vec<(usize, usize, VarNode)> = Vec::with_capacity(forwards.len());

        for f in &forwards {
            let store_val = func.blocks[f.store_bid].insns[f.store_idx].inputs[1].clone();
            let repl = if store_val.space == Space::Register && store_val.version == 0 {
                if let Some(existing) = snapshots.get(&(f.store_bid, f.store_idx)) {
                    existing.clone()
                } else {
                    let tid = alloc_fresh_temp(func, &mut used_temps);
                    let snap = VarNode::temp(tid, store_val.size).with_version(1);
                    snapshots.insert((f.store_bid, f.store_idx), snap.clone());
                    snap
                }
            } else {
                store_val
            };
            replacements.push((f.load_bid, f.load_idx, repl));
        }

        for (bid, idx, repl) in replacements {
            let insn = &mut func.blocks[bid].insns[idx];
            if insn.op == Op::Load {
                insn.op = Op::Copy;
                insn.inputs = vec![repl];
                insn.note = None;
                forwarded += 1;
            }
        }

        // Insert version-0 register snapshots immediately BEFORE each snapshotted Store,
        // grouped descending by instruction index per block so earlier indices stay valid.
        let mut by_block: BTreeMap<usize, Vec<(usize, VarNode)>> = BTreeMap::new();
        for ((bid, idx), snap) in snapshots {
            by_block.entry(bid).or_default().push((idx, snap));
        }
        for (bid, mut items) in by_block {
            items.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
            for (idx, snap) in items {
                let store_insn = &func.blocks[bid].insns[idx];
                let addr = store_insn.address;
                let orig = store_insn.inputs[1].clone();
                func.blocks[bid].insns.insert(
                    idx,
                    ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(snap),
                        inputs: vec![orig],
                        note: None,
                    },
                );
            }
        }
    }

    // Dead store elimination for non-escaping negative frame slots when no Opaque/Unimplemented
    // effects or frame-wide escapes exist.
    let mut dead_stores = 0usize;
    let has_opaque = func
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .any(|i| matches!(i.op, Op::Opaque | Op::Unimplemented));
    if !mem.frame_fully_escaped && !has_opaque {
        let mut live_frame_loads: Vec<(i64, u16)> = Vec::new();
        for block in &func.blocks {
            for insn in &block.insns {
                if (insn.op == Op::Load || matches!(insn.op, Op::Atomic(_)))
                    && let Some(ptr) = insn.inputs.first()
                    && ptr.space == Space::Stack
                    && let Some(out) = insn.output.as_ref().or_else(|| insn.inputs.get(1))
                {
                    live_frame_loads.push((ptr.offset as i64, out.size));
                }
            }
        }
        for block in &mut func.blocks {
            let before = block.insns.len();
            block.insns.retain(|insn| {
                if insn.op != Op::Store || insn.inputs.len() < 2 {
                    return true;
                }
                let ptr = &insn.inputs[0];
                if ptr.space != Space::Stack {
                    return true;
                }
                let off = ptr.offset as i64;
                let sz = insn.inputs[1].size;
                if off >= 0
                    || sz == 0
                    || mem.is_frame_slot_escaped(off, sz)
                    || insn
                        .note
                        .as_deref()
                        .is_some_and(|n| n.starts_with("sp_arg:"))
                {
                    return true;
                }
                live_frame_loads
                    .iter()
                    .any(|&(lo, ls)| frame_intervals_overlap(off, sz, lo, ls))
            });
            dead_stores += before - block.insns.len();
        }
    }

    (forwarded, dead_stores)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ZirBlock;
    use zeus_core::arch::Architecture;

    #[test]
    fn entry_phi_merges_invocation_with_backedge_and_skips_unreachable_predecessors() {
        let block = |id, predecessors, successors| ZirBlock {
            id,
            start_address: 0x1000 + id as u64 * 4,
            insns: Vec::new(),
            predecessors,
            successors,
        };
        let mut body = block(1, vec![0], vec![0]);
        body.insns.push(ZirInsn {
            address: 0x1004,
            op: Op::Unimplemented,
            output: None,
            inputs: Vec::new(),
            note: None,
        });
        let function = ZirFunction {
            name: "entry_loop".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![
                block(0, vec![1, 2], vec![1]),
                body,
                block(2, vec![], vec![0]),
            ],
            is_ssa: false,
        };
        let middle = MiddleIr::lower(function, &[], &BTreeMap::new(), &BTreeSet::new());
        assert!(middle.values.is_ssa);
        let [entry, body] = middle.memory.blocks.as_slice() else {
            panic!("only the loop's two blocks are reachable");
        };
        let access = &body.accesses[0];
        assert_eq!(access.effect, MemoryEffect::Unlifted);
        assert_eq!(access.input, entry.entry);
        assert_eq!(access.output, Some(body.exit));
        assert_ne!(body.exit, entry.entry);
        assert_eq!(
            entry.phi_inputs,
            [
                MemoryPhiInput {
                    predecessor: None,
                    version: 0
                },
                MemoryPhiInput {
                    predecessor: Some(1),
                    version: body.exit
                },
            ]
        );
    }

    #[test]
    fn non_escaping_stack_local_survives_call_and_heap_store_while_escaped_does_not() {
        let mut kept_val = VarNode::reg("rdi", 8);
        kept_val.version = 0;
        let mut esc_ptr = VarNode::reg("r12", 8);
        esc_ptr.version = 0;
        let mut rbx = VarNode::reg("rbx", 8);
        rbx.version = 0;
        let mut rcx = VarNode::reg("rcx", 8);
        rcx.version = 0;
        let mut rax = VarNode::reg("rax", 8);
        rax.version = 0;

        let mut func = ZirFunction {
            name: "escape_partition".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x4000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    // Non-escaping slot [-32, -24)
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-32, 8), kept_val.clone()],
                        note: None,
                    },
                    // Escaping slot [-16, -8) via addr_of
                    ZirInsn {
                        address: 0x4004,
                        op: Op::Copy,
                        output: Some(esc_ptr.clone()),
                        inputs: vec![VarNode::stack(-16, 8)],
                        note: Some("addr_of".into()),
                    },
                    ZirInsn {
                        address: 0x4008,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-16, 8), VarNode::constant(55, 8)],
                        note: None,
                    },
                    // Heap/Global stores + external call must NOT clobber [-32, -24)
                    ZirInsn {
                        address: 0x400c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(0x6000_0000, 8), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4010,
                        op: Op::Store,
                        output: None,
                        inputs: vec![esc_ptr, VarNode::constant(99, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4014,
                        op: Op::Call,
                        output: Some(rax.clone()),
                        inputs: vec![VarNode::constant(0x5000, 8)],
                        note: None,
                    },
                    // Load non-escaping [-32, -24) -> reaches store at 0x4000!
                    ZirInsn {
                        address: 0x4018,
                        op: Op::Load,
                        output: Some(rbx),
                        inputs: vec![VarNode::stack(-32, 8)],
                        note: None,
                    },
                    // Load escaping [-16, -8) -> blocked by Call/HeapIndirect!
                    ZirInsn {
                        address: 0x401c,
                        op: Op::Load,
                        output: Some(rcx),
                        inputs: vec![VarNode::stack(-16, 8)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        assert!(!mem.is_frame_slot_escaped(-32, 8));
        assert!(mem.is_frame_slot_escaped(-16, 8));
        let defs = mem.definitions();
        let accesses = &mem.blocks[0].accesses;
        let load_kept = accesses.iter().find(|a| a.address == 0x4018).unwrap();
        let load_esc = accesses.iter().find(|a| a.address == 0x401c).unwrap();
        assert_eq!(defs.reaching_store(load_kept).unwrap().address, 0x4000);
        assert!(defs.reaching_store(load_esc).is_none());

        to_ssa(&mut func);
        let (forwarded, dead_stores) = forward_non_escaping_stack_loads(&mut func);
        assert_eq!(forwarded, 1);
        assert_eq!(dead_stores, 1);
        assert!(
            !func.blocks[0]
                .insns
                .iter()
                .any(|i| i.address == 0x4000 && i.op == Op::Store)
        );
    }

    #[test]
    fn frame_vs_global_partitions_do_not_alias_and_partial_overlap_stops() {
        let func = ZirFunction {
            name: "global_vs_frame".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x5000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x5000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![
                            VarNode::constant(0x6000_0000, 8),
                            VarNode::constant(0x1122, 4),
                        ],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x5004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-24, 8), VarNode::constant(7, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x5008,
                        op: Op::Load,
                        output: Some(VarNode::reg("eax", 4)),
                        inputs: vec![VarNode::constant(0x6000_0000, 8)],
                        note: None,
                    },
                    // Overlapping global read [0x6000_0002, 0x6000_0006)
                    ZirInsn {
                        address: 0x500c,
                        op: Op::Load,
                        output: Some(VarNode::reg("ecx", 4)),
                        inputs: vec![VarNode::constant(0x6000_0002, 8)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        let defs = mem.definitions();
        let load_exact = &mem.blocks[0].accesses[2];
        let load_partial = &mem.blocks[0].accesses[3];
        assert_eq!(defs.reaching_store(load_exact).unwrap().address, 0x5000);
        assert!(defs.reaching_store(load_partial).is_none());
    }

    #[test]
    fn indexed_stack_temp_access_marks_frame_escaped_and_keeps_stores() {
        let mut func = ZirFunction {
            name: "indexed_stack_arr".to_owned(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x7000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x7000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-32, 8), VarNode::constant(93, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x7004,
                        op: Op::Add,
                        output: Some(VarNode::temp(1, 8).with_version(1)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(16, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x7008,
                        op: Op::Load,
                        output: Some(VarNode::reg("edi", 4).with_version(1)),
                        inputs: vec![VarNode::temp(1, 8).with_version(1)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        assert!(mem.frame_fully_escaped);
        let (_forwarded, dead_stores) = forward_non_escaping_stack_loads(&mut func);
        assert_eq!(dead_stores, 0);
        assert!(
            func.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::Store && i.address == 0x7000)
        );
    }

    #[test]
    fn lea_in_tracked_frame_escapes_only_its_range_leaving_spill_slot_intact() {
        let mut func = ZirFunction {
            name: "per_slot_escape".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x8000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    // Prologue: sub rsp, 0x40 -> canonical sp = -64
                    ZirInsn {
                        address: 0x8000,
                        op: Op::Sub,
                        output: Some(VarNode::reg("rsp", 8)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(0x40, 8)],
                        note: None,
                    },
                    // Spill slot at -64 (0x40 below entry): store 42
                    ZirInsn {
                        address: 0x8004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-64, 8), VarNode::constant(42, 8)],
                        note: None,
                    },
                    // Escaping local at [rsp + 0x20] => canonical -32 via `add rdi, rsp, 0x20`
                    ZirInsn {
                        address: 0x8008,
                        op: Op::Add,
                        output: Some(VarNode::reg("rdi", 8)),
                        inputs: vec![VarNode::reg("rsp", 8), VarNode::constant(0x20, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x800c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-32, 8), VarNode::constant(99, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x8010,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x9000, 8)],
                        note: None,
                    },
                    // Load spill slot [-64, -56) across call -> still forwards!
                    ZirInsn {
                        address: 0x8014,
                        op: Op::Load,
                        output: Some(VarNode::reg("rcx", 8)),
                        inputs: vec![VarNode::stack(-64, 8)],
                        note: None,
                    },
                    // Load escaped slot [-32, -24) across call -> blocked!
                    ZirInsn {
                        address: 0x8018,
                        op: Op::Load,
                        output: Some(VarNode::reg("rdx", 8)),
                        inputs: vec![VarNode::stack(-32, 8)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        assert!(
            !mem.frame_fully_escaped,
            "tracked lea [rsp+0x20] must not trigger frame_fully_escaped"
        );
        assert!(!mem.is_frame_slot_escaped(-64, 8));
        assert!(mem.is_frame_slot_escaped(-32, 8));

        let defs = mem.definitions();
        let load_spill = mem.blocks[0]
            .accesses
            .iter()
            .find(|a| a.address == 0x8014)
            .unwrap();
        let load_esc = mem.blocks[0]
            .accesses
            .iter()
            .find(|a| a.address == 0x8018)
            .unwrap();
        assert_eq!(defs.reaching_store(load_spill).unwrap().address, 0x8004);
        assert!(defs.reaching_store(load_esc).is_none());

        to_ssa(&mut func);
        let (forwarded, _dead) = forward_non_escaping_stack_loads(&mut func);
        assert_eq!(forwarded, 1);
    }

    #[test]
    fn atomic_and_barrier_partitions_clobber_globals_and_escaped_slots_not_unaliased_frame() {
        let func = ZirFunction {
            name: "atomic_partition".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x9000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x9000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-16, 8), VarNode::constant(7, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x9004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(0x6000_0000, 8), VarNode::constant(11, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x9008,
                        op: Op::Atomic(AtomicOp::Fence),
                        output: None,
                        inputs: vec![],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x900c,
                        op: Op::Load,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::stack(-16, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x9010,
                        op: Op::Load,
                        output: Some(VarNode::reg("rcx", 8)),
                        inputs: vec![VarNode::constant(0x6000_0000, 8)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        let defs = mem.definitions();
        let load_frame = mem.blocks[0]
            .accesses
            .iter()
            .find(|a| a.address == 0x900c)
            .unwrap();
        let load_global = mem.blocks[0]
            .accesses
            .iter()
            .find(|a| a.address == 0x9010)
            .unwrap();
        assert_eq!(defs.reaching_store(load_frame).unwrap().address, 0x9000);
        assert!(defs.reaching_store(load_global).is_none());
    }

    #[test]
    fn memory_ssa_handles_max_global_address_without_panicking() {
        let func = ZirFunction {
            name: "max_global_store".into(),
            architecture: Architecture::RiscV64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0xA000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0xA000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(u64::MAX, 8), VarNode::reg("a0", 1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0xA004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(u64::MAX, 8), VarNode::reg("a1", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0xA008,
                        op: Op::Load,
                        output: Some(VarNode::reg("a2", 8)),
                        inputs: vec![VarNode::constant(u64::MAX, 8)],
                        note: None,
                    },
                ],
            }],
        };

        let mem = MemorySsa::build(&func);
        assert_eq!(mem.blocks[0].accesses.len(), 3);
        let load = &mem.blocks[0].accesses[2];
        let defs = mem.definitions();
        assert_eq!(defs.reaching_store(load).unwrap().address, 0xA004);
    }
}
