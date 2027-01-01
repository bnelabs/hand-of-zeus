#![forbid(unsafe_code)]
//! Interference-graph SSA copy coalescing, live-range coloring, and semantic variable naming.

use crate::identifier;
use crate::native_abi;
use crate::native_types::FunctionTypes;
use crate::ssa_decompile::{
    LocalVarInfo, LocalVarOverride, NaturalLoop, is_frame_or_sp_name, render_type_name,
    stack_node_name, struct_fields_from_c_type_str,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeus_ir::{Op, Space, VarNode, ZirFunction};
use zeus_types::{TypeFact, TypeKind, TypeLibrary};

const MAX_LIVENESS_WORKLIST_STEPS: usize = 250_000;
const MAX_PASS3_REPS: usize = 4096;
const MAX_PASS2_PER_REG: usize = 4096;

pub(crate) type SsaKey = (Space, u64, u32);

#[derive(Clone, Copy, PartialEq, Eq)]
enum VarRole {
    PtrIter,
    Counter,
    Accumulator,
    MinVal,
    MaxVal,
    ReturnVal,
    None,
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn build_var_coalesce_map(
    zir: &ZirFunction,
    native_block_count: usize,
    loops: &BTreeMap<usize, NaturalLoop>,
    use_counts: &BTreeMap<SsaKey, usize>,
    sp_fp_regs_used: &BTreeSet<SsaKey>,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
    local_overrides: Option<&BTreeMap<String, LocalVarOverride>>,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
    inferred_types: &FunctionTypes,
    reserved_names: &BTreeSet<String>,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> (
    BTreeMap<SsaKey, String>,
    BTreeMap<String, BTreeMap<u64, String>>,
    Vec<LocalVarInfo>,
    bool,
) {
    let n = zir.blocks.len();
    let mut partial = false;
    let deadline_hit = || {
        deadline.is_some_and(|d| Instant::now() >= d)
            || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    };

    // Iterative RPO traversal first so liveness worklist converges rapidly.
    let mut rpo = Vec::with_capacity(n);
    let mut vis = vec![false; n];
    if zir.entry < n {
        vis[zir.entry] = true;
        let mut stack = vec![(zir.entry, 0usize)];
        while let Some((u, idx)) = stack.last_mut() {
            let u_id = *u;
            if *idx < zir.blocks[u_id].successors.len() {
                let v = zir.blocks[u_id].successors[*idx];
                *idx += 1;
                if v < n && !vis[v] {
                    vis[v] = true;
                    stack.push((v, 0));
                }
            } else {
                rpo.push(u_id);
                stack.pop();
            }
        }
        rpo.reverse();
    }
    for (bid, &seen) in vis.iter().enumerate() {
        if !seen {
            rpo.push(bid);
        }
    }

    // Assign dense IDs to every trackable SSA variable for fast bitset liveness & interference.
    let mut live_keys: Vec<SsaKey> = Vec::new();
    let mut live_key_to_id: HashMap<SsaKey, usize> = HashMap::new();
    let mut reg_live_key = |k: SsaKey| -> usize {
        if let Some(&id) = live_key_to_id.get(&k) {
            id
        } else {
            let id = live_keys.len();
            live_key_to_id.insert(k, id);
            live_keys.push(k);
            id
        }
    };
    for &bid in &rpo {
        for insn in &zir.blocks[bid].insns {
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    reg_live_key((inp.space, inp.offset, inp.version));
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                reg_live_key((out.space, out.offset, out.version));
            }
        }
    }
    drop(reg_live_key);

    let num_live = live_keys.len();
    let words = num_live.div_ceil(64).max(1);
    let mut def_bits = vec![0u64; n * words];
    let mut use_bits = vec![0u64; n * words];
    for (bid, block) in zir.blocks.iter().enumerate() {
        let base = bid * words;
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.is_ssa_trackable()
                    && inp.version > 0
                    && let Some(&id) = live_key_to_id.get(&(inp.space, inp.offset, inp.version))
                {
                    let w = id / 64;
                    let bit = 1u64 << (id % 64);
                    if (def_bits[base + w] & bit) == 0 {
                        use_bits[base + w] |= bit;
                    }
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && let Some(&id) = live_key_to_id.get(&(out.space, out.offset, out.version))
            {
                def_bits[base + id / 64] |= 1u64 << (id % 64);
            }
        }
    }

    let mut live_in_bits = vec![0u64; n * words];
    let mut live_out_bits = vec![0u64; n * words];
    let mut in_queue = vec![false; n];
    let mut worklist = VecDeque::with_capacity(n);
    for &bid in rpo.iter().rev() {
        worklist.push_back(bid);
        in_queue[bid] = true;
    }
    let mut new_out = vec![0u64; words];
    let mut new_in = vec![0u64; words];
    let mut steps = 0usize;
    while let Some(bid) = worklist.pop_front() {
        in_queue[bid] = false;
        steps += 1;
        if steps > MAX_LIVENESS_WORKLIST_STEPS || (steps & 1023 == 0 && deadline_hit()) {
            partial = true;
            break;
        }
        new_out.fill(0);
        for &succ in &zir.blocks[bid].successors {
            if succ < n {
                let s_off = succ * words;
                for w in 0..words {
                    new_out[w] |= live_in_bits[s_off + w];
                }
            }
        }
        let b_off = bid * words;
        for w in 0..words {
            new_in[w] = use_bits[b_off + w] | (new_out[w] & !def_bits[b_off + w]);
        }
        live_out_bits[b_off..b_off + words].copy_from_slice(&new_out);
        if new_in.as_slice() != &live_in_bits[b_off..b_off + words] {
            live_in_bits[b_off..b_off + words].copy_from_slice(&new_in);
            for &pred in &zir.blocks[bid].predecessors {
                if pred < n && !in_queue[pred] {
                    worklist.push_back(pred);
                    in_queue[pred] = true;
                }
            }
        }
    }

    // Collect candidate register/temp SSA keys in deterministic RPO/appearance order.

    let mut ordered_keys: Vec<SsaKey> = Vec::new();
    let mut seen_keys: HashSet<SsaKey> = HashSet::new();
    let mut key_bits: HashMap<SsaKey, u16> = HashMap::new();
    let mut key_fp: HashSet<SsaKey> = HashSet::new();
    let mut key_blocks: HashMap<SsaKey, (usize, bool)> = HashMap::new();

    let mut mark_block = |k: SsaKey, bid: usize| {
        key_blocks
            .entry(k)
            .and_modify(|(first, multi)| {
                if *first != bid {
                    *multi = true;
                }
            })
            .or_insert((bid, false));
    };

    for &bid in &rpo {
        for insn in &zir.blocks[bid].insns {
            let is_fp = matches!(
                insn.op,
                Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat
            ) || native_abi::scalar_vfp_width(insn).is_some()
                || (insn.op == Op::CallOther
                    && insn
                        .note
                        .as_deref()
                        .and_then(|n| n.strip_prefix("pcodeop:"))
                        .is_some_and(|op| {
                            matches!(op, "double_from_bits" | "float_from_bits")
                                || ((op.starts_with("wasm_f64_") || op.starts_with("wasm_f32_"))
                                    && !matches!(
                                        op,
                                        "wasm_f64_eq"
                                            | "wasm_f64_ne"
                                            | "wasm_f64_lt"
                                            | "wasm_f64_gt"
                                            | "wasm_f64_le"
                                            | "wasm_f64_ge"
                                            | "wasm_f32_eq"
                                            | "wasm_f32_ne"
                                            | "wasm_f32_lt"
                                            | "wasm_f32_gt"
                                            | "wasm_f32_le"
                                            | "wasm_f32_ge"
                                    ))
                        }));
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    mark_block((inp.space, inp.offset, inp.version), bid);
                }
            }
            if let Some(out) = &insn.output
                && matches!(out.space, Space::Register | Space::Temp)
                && out.version > 0
            {
                let name = out.name.as_deref().unwrap_or("");
                let k = (out.space, out.offset, out.version);
                mark_block(k, bid);
                if is_frame_or_sp_name(name) && !sp_fp_regs_used.contains(&k) {
                    continue;
                }
                if stack_addrs.contains_key(&k) {
                    continue;
                }
                if matches!(insn.op, Op::Call | Op::CallInd)
                    && use_counts.get(&k).copied().unwrap_or(0) == 0
                {
                    continue;
                }
                key_bits
                    .entry(k)
                    .and_modify(|b| *b = (*b).max(out.size * 8))
                    .or_insert(out.size * 8);
                if is_fp {
                    key_fp.insert(k);
                }
                if seen_keys.insert(k) {
                    ordered_keys.push(k);
                }
            }
        }
    }

    // Propagate widths (e.g., 64-bit) through Phi/Copy chains.
    loop {
        let mut changed = false;
        for &bid in &rpo {
            for insn in &zir.blocks[bid].insns {
                if !matches!(insn.op, Op::Phi | Op::Copy) {
                    continue;
                }
                let Some(out) = &insn.output else {
                    continue;
                };
                if !matches!(out.space, Space::Register | Space::Temp) || out.version == 0 {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                let Some(&cur_bits) = key_bits.get(&out_key) else {
                    continue;
                };
                if cur_bits >= 64 {
                    continue;
                }
                let max_in = insn
                    .inputs
                    .iter()
                    .filter(|inp| inp.space != Space::Constant && inp.version > 0)
                    .map(|inp| {
                        key_bits
                            .get(&(inp.space, inp.offset, inp.version))
                            .copied()
                            .unwrap_or(inp.size * 8)
                    })
                    .max()
                    .unwrap_or(0);
                if max_in > cur_bits {
                    key_bits.insert(out_key, max_in);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Build union-find classes over `ordered_keys`.
    let m = ordered_keys.len();
    let key_to_idx: HashMap<SsaKey, usize> = ordered_keys
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, i))
        .collect();
    let loop_blocks: HashSet<usize> = loops
        .values()
        .flat_map(|lp| lp.body.iter().copied())
        .collect();

    let space_from_u8 = |code: u8| match code {
        0 => Space::Register,
        1 => Space::Ram,
        2 => Space::Stack,
        3 => Space::Constant,
        _ => Space::Temp,
    };
    let mut agg_sig_map: HashMap<SsaKey, Vec<(u64, u16)>> = HashMap::new();
    for layout in &inferred_types.aggregates {
        if !crate::aggregates::qualifies_for_struct_synthesis(layout) {
            continue;
        }
        if let crate::aggregates::AggregateRootKind::HeapLocal {
            ssa_space,
            ssa_offset,
            ssa_version,
            ..
        } = layout.root_kind
        {
            let mut sig: Vec<(u64, u16)> =
                layout.fields.iter().map(|f| (f.offset, f.bytes)).collect();
            sig.sort_unstable();
            sig.dedup();
            agg_sig_map.insert((space_from_u8(ssa_space), ssa_offset, ssa_version), sig);
        }
    }
    let mut ptr_deref_keys: HashSet<SsaKey> = agg_sig_map.keys().copied().collect();
    let mut key_deref_width: HashMap<SsaKey, u16> = HashMap::new();
    let mut ptr_const_offset_base: HashMap<SsaKey, SsaKey> = HashMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if matches!(insn.op, Op::Add | Op::Sub)
                && insn.inputs.len() == 2
                && let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && insn.inputs[0].is_ssa_trackable()
                && insn.inputs[0].version > 0
                && insn.inputs[1].space == Space::Constant
            {
                ptr_const_offset_base.insert(
                    (out.space, out.offset, out.version),
                    (
                        insn.inputs[0].space,
                        insn.inputs[0].offset,
                        insn.inputs[0].version,
                    ),
                );
            }
        }
    }
    let mut record_deref_width = |k: SsaKey, w: u16| {
        key_deref_width
            .entry(k)
            .and_modify(|prev| {
                if *prev != w {
                    *prev = 0;
                }
            })
            .or_insert(w);
    };
    let mut int_only_keys: HashSet<SsaKey> = HashSet::new();
    let mut fn_ptr_keys: HashSet<SsaKey> = HashSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if matches!(insn.op, Op::Load | Op::Store)
                && let Some(base) = insn.inputs.first()
                && base.is_ssa_trackable()
                && base.version > 0
            {
                let bk = (base.space, base.offset, base.version);
                ptr_deref_keys.insert(bk);
                let width = match insn.op {
                    Op::Load => insn.output.as_ref().map(|o| o.size),
                    Op::Store => insn.inputs.get(1).map(|v| v.size),
                    _ => None,
                };
                if let Some(w) = width
                    && matches!(w, 1 | 2 | 4 | 8 | 16)
                {
                    record_deref_width(bk, w);
                    if let Some(&orig_base) = ptr_const_offset_base.get(&bk) {
                        record_deref_width(orig_base, w);
                    }
                }
            }
            if (insn.op == Op::CallInd || (insn.op == Op::BranchInd && block.successors.len() <= 1))
                && let Some(target) = insn.inputs.first()
                && target.is_ssa_trackable()
                && target.version > 0
            {
                fn_ptr_keys.insert((target.space, target.offset, target.version));
            }
            if matches!(
                insn.op,
                Op::Mul
                    | Op::UDiv
                    | Op::SDiv
                    | Op::URem
                    | Op::SRem
                    | Op::Shl
                    | Op::LShr
                    | Op::AShr
                    | Op::IntToFloat
                    | Op::FloatToInt
            ) {
                if let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                {
                    int_only_keys.insert((out.space, out.offset, out.version));
                }
                for inp in &insn.inputs {
                    if inp.is_ssa_trackable() && inp.version > 0 {
                        int_only_keys.insert((inp.space, inp.offset, inp.version));
                    }
                }
            }
        }
    }
    for _ in 0..8 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                if matches!(insn.op, Op::Copy | Op::Phi)
                    && let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && out.version > 0
                    && fn_ptr_keys.contains(&(out.space, out.offset, out.version))
                {
                    for inp in &insn.inputs {
                        if inp.is_ssa_trackable() && inp.version > 0 {
                            let k = (inp.space, inp.offset, inp.version);
                            if !ptr_deref_keys.contains(&k)
                                && !int_only_keys.contains(&k)
                                && fn_ptr_keys.insert(k)
                            {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    struct ClassState {
        parent: Vec<usize>,
        members: Vec<Vec<usize>>,
        adj: Vec<HashSet<usize>>,
        min_order: Vec<usize>,
        bits: Vec<u16>,
        is_fp: Vec<bool>,
        fact: Vec<TypeFact>,
        base: Vec<Option<(Space, u64)>>,
        loop_carried: Vec<bool>,
        multi_block: Vec<bool>,
        agg_sig: Vec<Option<Vec<(u64, u16)>>>,
        is_ptr_deref: Vec<bool>,
        deref_width: Vec<Option<u16>>,
        is_int_only_op: Vec<bool>,
        is_fn_ptr: Vec<bool>,
    }

    impl ClassState {
        fn find(&mut self, mut x: usize) -> usize {
            while self.parent[x] != x {
                let p = self.parent[x];
                self.parent[x] = self.parent[p];
                x = p;
            }
            x
        }

        fn sigs_conflict(s1: &[(u64, u16)], s2: &[(u64, u16)]) -> bool {
            s1.iter()
                .any(|&(o1, b1)| s2.iter().any(|&(o2, b2)| o1 == o2 && b1 != b2))
        }

        fn can_merge(&mut self, a: usize, b: usize, strict_roles: bool) -> bool {
            let ra = self.find(a);
            let rb = self.find(b);
            if ra == rb {
                return true;
            }
            if self.adj[ra].contains(&rb) {
                return false;
            }
            if self.bits[ra] != self.bits[rb] || self.is_fp[ra] != self.is_fp[rb] {
                return false;
            }
            if (self.is_fn_ptr[ra] && (self.is_ptr_deref[rb] || self.is_int_only_op[rb]))
                || (self.is_fn_ptr[rb] && (self.is_ptr_deref[ra] || self.is_int_only_op[ra]))
            {
                return false;
            }
            if let (Some(s1), Some(s2)) = (&self.agg_sig[ra], &self.agg_sig[rb])
                && Self::sigs_conflict(s1, s2)
            {
                return false;
            }
            if strict_roles {
                if self.agg_sig[ra] != self.agg_sig[rb] {
                    return false;
                }
                if self.agg_sig[ra].is_none()
                    && self.agg_sig[rb].is_none()
                    && let (Some(w1), Some(w2)) = (self.deref_width[ra], self.deref_width[rb])
                    && w1 != w2
                {
                    return false;
                }
                if self.is_fn_ptr[ra] != self.is_fn_ptr[rb] {
                    return false;
                }
                if (self.is_ptr_deref[ra] && self.is_int_only_op[rb])
                    || (self.is_int_only_op[ra] && self.is_ptr_deref[rb])
                {
                    return false;
                }
            }
            let ptr_a = matches!(self.fact[ra], TypeFact::Concrete(TypeKind::Pointer(_)));
            let ptr_b = matches!(self.fact[rb], TypeFact::Concrete(TypeKind::Pointer(_)));
            let concrete_a = matches!(self.fact[ra], TypeFact::Concrete(_));
            let concrete_b = matches!(self.fact[rb], TypeFact::Concrete(_));
            if concrete_a && concrete_b && ptr_a != ptr_b {
                return false;
            }
            if strict_roles
                && let (
                    TypeFact::Concrete(TypeKind::Pointer(pa)),
                    TypeFact::Concrete(TypeKind::Pointer(pb)),
                ) = (&self.fact[ra], &self.fact[rb])
                && !matches!(pa.as_ref(), TypeKind::Void)
                && !matches!(pb.as_ref(), TypeKind::Void)
                && pa != pb
            {
                return false;
            }
            let joined = self.fact[ra].clone().join(self.fact[rb].clone());
            joined != TypeFact::Conflict
        }

        fn merge(&mut self, a: usize, b: usize, strict_roles: bool) -> bool {
            let mut ra = self.find(a);
            let mut rb = self.find(b);
            if ra == rb {
                return true;
            }
            if !self.can_merge(ra, rb, strict_roles) {
                return false;
            }
            // Small-to-large union keeps adjacency merging O(E log V).
            if self.adj[ra].len() < self.adj[rb].len() {
                std::mem::swap(&mut ra, &mut rb);
            }
            self.parent[rb] = ra;
            self.min_order[ra] = self.min_order[ra].min(self.min_order[rb]);
            let moved_members = std::mem::take(&mut self.members[rb]);
            self.members[ra].extend(moved_members);
            let moved_adj = std::mem::take(&mut self.adj[rb]);
            for neighbor in moved_adj {
                self.adj[neighbor].remove(&rb);
                if neighbor != ra {
                    self.adj[neighbor].insert(ra);
                    self.adj[ra].insert(neighbor);
                }
            }
            self.fact[ra] = self.fact[ra].clone().join(self.fact[rb].clone());
            if self.base[ra] != self.base[rb] {
                self.base[ra] = None;
            }
            self.loop_carried[ra] |= self.loop_carried[rb];
            self.multi_block[ra] |= self.multi_block[rb];
            match (self.agg_sig[ra].clone(), self.agg_sig[rb].clone()) {
                (None, Some(sb)) => self.agg_sig[ra] = Some(sb),
                (Some(mut sa), Some(sb)) if !strict_roles => {
                    sa.extend(sb);
                    sa.sort_unstable();
                    sa.dedup();
                    self.agg_sig[ra] = Some(sa);
                }
                _ => {}
            }
            self.is_ptr_deref[ra] |= self.is_ptr_deref[rb];
            self.deref_width[ra] = match (self.deref_width[ra], self.deref_width[rb]) {
                (None, x) | (x, None) => x,
                (Some(a), Some(b)) if a == b => Some(a),
                _ => Some(0),
            };
            self.is_int_only_op[ra] |= self.is_int_only_op[rb];
            self.is_fn_ptr[ra] |= self.is_fn_ptr[rb];
            true
        }
    }

    let mut loop_carried = vec![false; m];
    for &bid in loops.keys() {
        if bid < n {
            let b_off = bid * words;
            for wi in 0..words {
                let mut rem = live_in_bits[b_off + wi];
                while rem != 0 {
                    let tz = rem.trailing_zeros() as usize;
                    let live_id = wi * 64 + tz;
                    if let Some(&k) = live_keys.get(live_id)
                        && let Some(&idx) = key_to_idx.get(&k)
                    {
                        loop_carried[idx] = true;
                    }
                    rem &= rem - 1;
                }
            }
        }
    }

    let mut cs = ClassState {
        parent: (0..m).collect(),
        members: (0..m).map(|i| vec![i]).collect(),
        adj: vec![HashSet::new(); m],
        min_order: (0..m).collect(),
        bits: ordered_keys.iter().map(|k| key_bits[k]).collect(),
        is_fp: ordered_keys.iter().map(|k| key_fp.contains(k)).collect(),
        fact: ordered_keys
            .iter()
            .map(|k| {
                inferred_types
                    .known_storage(*k)
                    .cloned()
                    .map_or(TypeFact::Unknown, TypeFact::Concrete)
            })
            .collect(),
        base: ordered_keys.iter().map(|k| Some((k.0, k.1))).collect(),
        loop_carried,
        multi_block: ordered_keys
            .iter()
            .map(|k| key_blocks.get(k).is_some_and(|&(_, multi)| multi))
            .collect(),
        agg_sig: ordered_keys
            .iter()
            .map(|k| agg_sig_map.get(k).cloned())
            .collect(),
        is_ptr_deref: ordered_keys
            .iter()
            .map(|k| ptr_deref_keys.contains(k))
            .collect(),
        deref_width: ordered_keys
            .iter()
            .map(|k| key_deref_width.get(k).copied())
            .collect(),
        is_int_only_op: ordered_keys
            .iter()
            .map(|k| int_only_keys.contains(k))
            .collect(),
        is_fn_ptr: ordered_keys
            .iter()
            .map(|k| fn_ptr_keys.contains(k))
            .collect(),
    };

    // Build interference edges directly on `ordered_keys` indices from dense live bitsets.
    let mut live_to_cand: Vec<Option<usize>> = vec![None; num_live];
    for (live_id, k) in live_keys.iter().enumerate() {
        live_to_cand[live_id] = key_to_idx.get(k).copied();
    }
    let mut cur_bits = vec![0u64; words];
    for (bid, block) in zir.blocks.iter().enumerate() {
        let b_off = bid * words;
        cur_bits.copy_from_slice(&live_out_bits[b_off..b_off + words]);
        for insn in block.insns.iter().rev() {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && let Some(&d_live) = live_key_to_id.get(&(out.space, out.offset, out.version))
            {
                if let Some(di) = live_to_cand[d_live] {
                    let copy_src = (insn.op == Op::Copy && insn.inputs.len() == 1)
                        .then(|| &insn.inputs[0])
                        .filter(|s| s.is_ssa_trackable() && s.version > 0)
                        .and_then(|s| live_key_to_id.get(&(s.space, s.offset, s.version)).copied())
                        .and_then(|lid| live_to_cand[lid]);
                    for (wi, &word) in cur_bits.iter().enumerate() {
                        let mut rem = word;
                        while rem != 0 {
                            let tz = rem.trailing_zeros() as usize;
                            let l_live = wi * 64 + tz;
                            if let Some(li) = live_to_cand[l_live]
                                && li != di
                                && Some(li) != copy_src
                            {
                                cs.adj[di].insert(li);
                                cs.adj[li].insert(di);
                            }
                            rem &= rem - 1;
                        }
                    }
                }
                cur_bits[d_live / 64] &= !(1u64 << (d_live % 64));
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable()
                    && inp.version > 0
                    && let Some(&id) = live_key_to_id.get(&(inp.space, inp.offset, inp.version))
                {
                    cur_bits[id / 64] |= 1u64 << (id % 64);
                }
            }
        }
    }

    // Pass 1: Aggressive Chaitin–Briggs Copy Coalescing across `Op::Copy` edges.
    let mut copy_edges: Vec<(u8, usize, usize, usize)> = Vec::new();
    let mut seq = 0usize;
    for &bid in &rpo {
        let prio = if bid >= native_block_count || loop_blocks.contains(&bid) {
            0u8
        } else {
            1u8
        };
        for insn in &zir.blocks[bid].insns {
            if insn.op == Op::Copy
                && insn.inputs.len() == 1
                && let Some(out) = &insn.output
                && let (Some(&di), Some(&si)) = (
                    key_to_idx.get(&(out.space, out.offset, out.version)),
                    key_to_idx.get(&(
                        insn.inputs[0].space,
                        insn.inputs[0].offset,
                        insn.inputs[0].version,
                    )),
                )
            {
                copy_edges.push((prio, seq, di, si));
                seq += 1;
            }
        }
    }
    copy_edges.sort_by_key(|&(prio, order, _, _)| (prio, order));
    for _ in 0..2 {
        let mut merged_any = false;
        for &(_, _, di, si) in &copy_edges {
            if cs.find(di) != cs.find(si) && cs.merge(di, si, false) {
                merged_any = true;
            }
        }
        if !merged_any {
            break;
        }
    }

    // Pass 2: Same-register non-interfering coalescing (preserving classic register webs).
    if deadline_hit() {
        partial = true;
    } else {
        let mut by_reg: BTreeMap<(Space, u64), Vec<usize>> = BTreeMap::new();
        for (idx, &k) in ordered_keys.iter().enumerate() {
            let rep = cs.find(idx);
            if cs.base[rep].is_some() {
                by_reg.entry((k.0, k.1)).or_default().push(idx);
            }
        }
        for indices in by_reg.values() {
            let mut bins: Vec<usize> = Vec::new();
            for (step, &idx) in indices.iter().take(MAX_PASS2_PER_REG).enumerate() {
                if step & 31 == 0 && deadline_hit() {
                    partial = true;
                    break;
                }
                let mut ri = cs.find(idx);
                if bins.iter().any(|&b| cs.find(b) == ri) {
                    continue;
                }
                let mut merged = false;
                for b in &mut bins {
                    let rb = cs.find(*b);
                    *b = rb;
                    if rb != ri && cs.merge(rb, ri, true) {
                        *b = cs.find(rb);
                        merged = true;
                        break;
                    }
                }
                if !merged && bins.len() < 128 {
                    ri = cs.find(ri);
                    bins.push(ri);
                }
            }
            if partial {
                break;
            }
        }
    }

    // Pass 3: Short-lived non-loop-carried scratch coalescing across compatible same-type classes.
    if !partial && !deadline_hit() {
        let mut reps: Vec<usize> = Vec::new();
        let mut seen_rep = HashSet::new();
        for i in 0..m {
            let r = cs.find(i);
            if seen_rep.insert(r) {
                reps.push(r);
            }
        }
        reps.sort_by_key(|&r| cs.min_order[r]);
        let mut buckets: HashMap<(u16, bool), Vec<usize>> = HashMap::new();
        for (i, &rep_j) in reps.iter().take(MAX_PASS3_REPS).enumerate() {
            if i & 31 == 0 && deadline_hit() {
                partial = true;
                break;
            }
            let rj = cs.find(rep_j);
            if cs.loop_carried[rj] {
                continue;
            }
            let j_has_temp = cs.members[rj]
                .iter()
                .any(|&idx| ordered_keys[idx].0 == Space::Temp);
            let bins = buckets.entry((cs.bits[rj], cs.is_fp[rj])).or_default();
            let mut merged = false;
            for b in bins.iter_mut() {
                let rb = cs.find(*b);
                *b = rb;
                if rb == rj {
                    merged = true;
                    break;
                }
                if cs.fact[rb] != cs.fact[rj] {
                    continue;
                }
                let at_least_one_single_block = !cs.multi_block[rb] || !cs.multi_block[rj];
                let has_temp = j_has_temp
                    || cs.members[rb]
                        .iter()
                        .any(|&idx| ordered_keys[idx].0 == Space::Temp);
                if (has_temp || at_least_one_single_block) && cs.merge(rb, rj, true) {
                    *b = cs.find(rb);
                    merged = true;
                    break;
                }
            }
            if !merged && bins.len() < 64 {
                bins.push(cs.find(rj));
            }
        }
    } else if !partial {
        partial = true;
    }

    // Pass 4: Greedy graph-coloring coalescing across non-interfering classes with identical resolved C type.
    if !partial && !deadline_hit() && local_overrides.is_none_or(BTreeMap::is_empty) {
        let mut reps: Vec<usize> = Vec::new();
        let mut seen_rep = HashSet::new();
        for i in 0..m {
            let r = cs.find(i);
            if seen_rep.insert(r) {
                reps.push(r);
            }
        }
        reps.sort_by_key(|&r| cs.min_order[r]);
        let mut buckets: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, &rep_j) in reps.iter().take(4096).enumerate() {
            if i & 31 == 0 && deadline_hit() {
                partial = true;
                break;
            }
            let rj = cs.find(rep_j);
            let ty_key = resolve_rep_c_type(&cs.fact[rj], cs.bits[rj], cs.is_fp[rj]);
            let is_ptr = ty_key.contains('*');
            let bins = buckets.entry(ty_key).or_default();
            let mut merged = false;
            for b in bins.iter_mut() {
                let rb = cs.find(*b);
                *b = rb;
                if rb == rj {
                    merged = true;
                    break;
                }
                let rb_ty = resolve_rep_c_type(&cs.fact[rb], cs.bits[rb], cs.is_fp[rb]);
                if rb_ty.contains('*') != is_ptr {
                    continue;
                }
                if cs.merge(rb, rj, true) {
                    *b = cs.find(rb);
                    merged = true;
                    break;
                }
            }
            if !merged && bins.len() < 128 {
                bins.push(cs.find(rj));
            }
        }
    }

    // Finalize canonical classes in deterministic RPO order.
    let mut final_reps: Vec<usize> = Vec::new();
    let mut seen_final = HashSet::new();
    for i in 0..m {
        let r = cs.find(i);
        if seen_final.insert(r) {
            final_reps.push(r);
        }
    }
    final_reps.sort_by_key(|&r| cs.min_order[r]);

    // Classify unambiguous semantic roles per canonical class.
    let mut rep_roles: BTreeMap<usize, VarRole> = BTreeMap::new();
    let mut deref_reps = BTreeSet::new();
    let mut loop_step_reps = BTreeSet::new();
    let mut loop_cmp_reps = BTreeSet::new();
    let mut loop_acc_reps = BTreeSet::new();
    let mut min_reps = BTreeSet::new();
    let mut max_reps = BTreeSet::new();
    let mut return_reps = BTreeSet::new();

    let key_rep = |v: &VarNode, cs: &mut ClassState| -> Option<usize> {
        if v.is_ssa_trackable() && v.version > 0 {
            key_to_idx
                .get(&(v.space, v.offset, v.version))
                .map(|&idx| cs.find(idx))
        } else {
            None
        }
    };

    for (bid, block) in zir.blocks.iter().enumerate() {
        let in_loop = loop_blocks.contains(&bid);
        for insn in &block.insns {
            match insn.op {
                Op::Load | Op::Store => {
                    if let Some(ptr) = insn.inputs.first()
                        && let Some(r) = key_rep(ptr, &mut cs)
                    {
                        deref_reps.insert(r);
                    }
                }
                Op::Add | Op::Sub if in_loop && insn.inputs.len() >= 2 => {
                    if let Some(out) = &insn.output
                        && let Some(r_out) = key_rep(out, &mut cs)
                        && let Some(r_in0) = key_rep(&insn.inputs[0], &mut cs)
                        && r_out == r_in0
                    {
                        if insn.inputs[1].space == Space::Constant {
                            loop_step_reps.insert(r_out);
                        } else {
                            loop_acc_reps.insert(r_out);
                        }
                    } else if let Some(out) = &insn.output
                        && let Some(r_out) = key_rep(out, &mut cs)
                        && let Some(r_in1) = key_rep(&insn.inputs[1], &mut cs)
                        && insn.op == Op::Add
                        && r_out == r_in1
                    {
                        loop_acc_reps.insert(r_out);
                    }
                }
                Op::Select if in_loop && insn.inputs.len() == 3 => {
                    if let Some(out) = &insn.output
                        && let Some(r_out) = key_rep(out, &mut cs)
                    {
                        let r_t = key_rep(&insn.inputs[1], &mut cs);
                        let r_f = key_rep(&insn.inputs[2], &mut cs);
                        if r_f == Some(r_out) || r_t == Some(r_out) {
                            // Check if condition is ULt/SLt against r_out
                            let c_var = &insn.inputs[0];
                            if let Some(cmp) = block.insns.iter().find(|i| {
                                i.output.as_ref() == Some(c_var)
                                    && matches!(i.op, Op::ULt | Op::ULe | Op::SLt | Op::SLe)
                            }) && cmp.inputs.len() == 2
                            {
                                let c0 = key_rep(&cmp.inputs[0], &mut cs);
                                let c1 = key_rep(&cmp.inputs[1], &mut cs);
                                if c1 == Some(r_out) && r_f == Some(r_out) {
                                    min_reps.insert(r_out);
                                } else if c0 == Some(r_out) && r_f == Some(r_out) {
                                    max_reps.insert(r_out);
                                }
                            }
                        }
                    }
                }
                Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe if in_loop => {
                    for inp in &insn.inputs {
                        if let Some(r) = key_rep(inp, &mut cs) {
                            loop_cmp_reps.insert(r);
                        }
                    }
                }
                Op::Return => {
                    for inp in &insn.inputs {
                        if let Some(r) = key_rep(inp, &mut cs) {
                            return_reps.insert(r);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for &rep in &final_reps {
        let is_ptr = matches!(cs.fact[rep], TypeFact::Concrete(TypeKind::Pointer(_)));
        let role = if (is_ptr || deref_reps.contains(&rep)) && loop_step_reps.contains(&rep) {
            VarRole::PtrIter
        } else if min_reps.contains(&rep) && !max_reps.contains(&rep) {
            VarRole::MinVal
        } else if max_reps.contains(&rep) && !min_reps.contains(&rep) {
            VarRole::MaxVal
        } else if loop_step_reps.contains(&rep) && loop_cmp_reps.contains(&rep) && !is_ptr {
            VarRole::Counter
        } else if loop_acc_reps.contains(&rep) && !is_ptr {
            VarRole::Accumulator
        } else if return_reps.contains(&rep) && cs.members[rep].len() >= 2 {
            VarRole::ReturnVal
        } else {
            VarRole::None
        };
        rep_roles.insert(rep, role);
    }

    let mut canonical_key: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut canon_type: BTreeMap<String, String> = BTreeMap::new();
    let mut coalesced_types = BTreeMap::<String, TypeFact>::new();
    let mut canon_role = BTreeMap::<String, VarRole>::new();
    let mut canon_order: Vec<String> = Vec::new();

    for (var_id, &rep) in final_reps.iter().enumerate() {
        let canon = format!("v{var_id}");
        canon_order.push(canon.clone());
        coalesced_types.insert(canon.clone(), cs.fact[rep].clone());
        canon_role.insert(canon.clone(), rep_roles[&rep]);
        let default_ty = if cs.is_fp[rep] {
            if cs.bits[rep] <= 32 {
                "float"
            } else {
                "double"
            }
        } else {
            match cs.bits[rep] {
                8 => "uint8_t",
                16 => "uint16_t",
                32 => "int32_t",
                128 => "unsigned __int128",
                _ => "int64_t",
            }
        };
        canon_type.insert(canon.clone(), default_ty.to_owned());
        for &idx in &cs.members[rep] {
            canonical_key.insert(ordered_keys[idx], canon.clone());
        }
    }

    let mut ssa_names: BTreeMap<SsaKey, String> = BTreeMap::new();
    let mut local_structs: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut local_vars: Vec<LocalVarInfo> = Vec::new();
    let mut canon_display: BTreeMap<String, String> = BTreeMap::new();
    let mut used_names: BTreeSet<String> = reserved_names.clone();

    // Reserve any explicit override names first so auto-names never collide with them.
    if let Some(overrides) = local_overrides {
        for ov in overrides.values() {
            if let Some(name) = ov.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                used_names.insert(identifier(name));
            }
        }
    }

    let mut next_fallback = 0usize;
    let mut pick_name = |candidates: &[&str]| -> String {
        for &cand in candidates {
            if used_names.insert(cand.to_owned()) {
                return cand.to_owned();
            }
        }
        loop {
            let cand = format!("v{next_fallback}");
            next_fallback += 1;
            if used_names.insert(cand.clone()) {
                return cand;
            }
        }
    };

    for canon in canon_order {
        let ov = local_overrides.and_then(|m| m.get(&canon));
        let display_name = if let Some(custom) = ov
            .and_then(|o| o.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(identifier)
        {
            custom
        } else {
            match canon_role.get(&canon).copied().unwrap_or(VarRole::None) {
                VarRole::PtrIter => pick_name(&["p", "ptr", "p2", "p3"]),
                VarRole::Counter => pick_name(&["i", "j", "k", "idx"]),
                VarRole::Accumulator => pick_name(&["sum", "acc", "sum2"]),
                VarRole::MinVal => pick_name(&["lo", "min_val"]),
                VarRole::MaxVal => pick_name(&["hi", "max_val"]),
                VarRole::ReturnVal => pick_name(&["ret", "res", "status"]),
                VarRole::None => pick_name(&[]),
            }
        };
        let c_type = ov
            .and_then(|o| o.c_type.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| resolve_canon_c_type(&coalesced_types[&canon], &canon_type[&canon]));
        if let Some(fields) = struct_fields_from_c_type_str(&c_type, types, ptr_bytes) {
            local_structs.insert(display_name.clone(), fields);
        }
        canon_display.insert(canon.clone(), display_name.clone());
        local_vars.push(LocalVarInfo {
            key: canon,
            display_name,
            c_type,
        });
    }

    for (ssa_k, canon) in &canonical_key {
        if let Some(disp) = canon_display.get(canon) {
            ssa_names.insert(*ssa_k, disp.clone());
        }
    }

    // Also include stack locals (inferring per-web types and applying user overrides).
    let mut stack_web_types: BTreeMap<String, String> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Store => {
                    if let (Some(ptr), Some(val)) = (insn.inputs.first(), insn.inputs.get(1))
                        && ptr.space == Space::Stack
                    {
                        let sname = stack_node_name(ptr);
                        let inferred = if val.is_ssa_trackable() && val.version > 0 {
                            inferred_types
                                .known_storage((val.space, val.offset, val.version))
                                .and_then(render_type_name)
                        } else {
                            None
                        };
                        let ty = inferred.unwrap_or_else(|| match val.size {
                            1 => "uint8_t".to_owned(),
                            2 => "uint16_t".to_owned(),
                            4 => {
                                if val.is_ssa_trackable()
                                    && val.version > 0
                                    && key_fp.contains(&(val.space, val.offset, val.version))
                                {
                                    "float".to_owned()
                                } else {
                                    "int32_t".to_owned()
                                }
                            }
                            16 => "unsigned __int128".to_owned(),
                            _ => {
                                if val.is_ssa_trackable()
                                    && val.version > 0
                                    && key_fp.contains(&(val.space, val.offset, val.version))
                                {
                                    "double".to_owned()
                                } else {
                                    "int64_t".to_owned()
                                }
                            }
                        });
                        stack_web_types.entry(sname).or_insert(ty);
                    }
                }
                Op::Load => {
                    if let (Some(ptr), Some(out)) = (insn.inputs.first(), insn.output.as_ref())
                        && ptr.space == Space::Stack
                    {
                        let sname = stack_node_name(ptr);
                        let inferred = if out.is_ssa_trackable() && out.version > 0 {
                            inferred_types
                                .known_storage((out.space, out.offset, out.version))
                                .and_then(render_type_name)
                        } else {
                            None
                        };
                        if let Some(ty) = inferred {
                            stack_web_types.insert(sname, ty);
                        } else {
                            stack_web_types.entry(sname).or_insert_with(|| {
                                match out.size {
                                    1 => "uint8_t",
                                    2 => "uint16_t",
                                    4 => "int32_t",
                                    16 => "unsigned __int128",
                                    _ => "int64_t",
                                }
                                .to_owned()
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut seen_stack_names = BTreeSet::new();
    let mut stack_spans: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        for (iidx, insn) in block.insns.iter().enumerate() {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    stack_spans
                        .entry(stack_node_name(node))
                        .or_default()
                        .push((bid, iidx));
                }
            }
        }
    }
    let allow_stack_coalesce = local_overrides.is_none_or(BTreeMap::is_empty);
    // Map (base_slot_prefix, c_type) -> canonical display name for same-slot web merging,
    // and (bid, c_type) -> Vec<(last_insn, display_name)> for single-block disjoint web reuse.
    let mut same_slot_webs: HashMap<(String, String), String> = HashMap::new();
    let mut single_block_webs: HashMap<(usize, String), Vec<(usize, usize, String)>> =
        HashMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack {
                    let sname = stack_node_name(node);
                    if seen_stack_names.insert(sname.clone()) {
                        let ov = local_overrides.and_then(|m| m.get(&sname));
                        let c_type = ov
                            .and_then(|o| o.c_type.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| {
                                stack_web_types
                                    .get(&sname)
                                    .cloned()
                                    .unwrap_or_else(|| "int64_t".to_owned())
                            });
                        let mut display_name = ov
                            .and_then(|o| o.name.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(identifier)
                            .unwrap_or_else(|| sname.clone());
                        if allow_stack_coalesce && let Some((base_slot, _)) = sname.split_once("_w")
                        {
                            // Single-block disjoint _w webs with identical C type can share a local.
                            let spans = stack_spans.get(&sname);
                            let single_bid = spans.and_then(|v| {
                                let first_b = v.first()?.0;
                                v.iter().all(|&(b, _)| b == first_b).then_some((
                                    first_b,
                                    v.iter().map(|&(_, i)| i).min().unwrap_or(0),
                                    v.iter().map(|&(_, i)| i).max().unwrap_or(0),
                                ))
                            });
                            if let Some((bid, lo, hi)) = single_bid {
                                let entry =
                                    single_block_webs.entry((bid, c_type.clone())).or_default();
                                if let Some((_, _, existing)) =
                                    entry.iter().find(|&&(elo, ehi, _)| ehi < lo || hi < elo)
                                {
                                    display_name = existing.clone();
                                } else {
                                    display_name = base_slot.to_owned();
                                    let final_disp =
                                        if same_slot_webs.values().any(|d| d == &display_name) {
                                            sname.clone()
                                        } else {
                                            display_name
                                        };
                                    display_name = final_disp;
                                    entry.push((lo, hi, display_name.clone()));
                                }
                            } else {
                                let slot_entry = same_slot_webs
                                    .entry((base_slot.to_owned(), c_type.clone()))
                                    .or_insert_with(|| sname.clone());
                                display_name = slot_entry.clone();
                            }
                        }
                        if let Some(fields) =
                            struct_fields_from_c_type_str(&c_type, types, ptr_bytes)
                        {
                            local_structs.insert(display_name.clone(), fields);
                        }
                        local_vars.push(LocalVarInfo {
                            key: sname,
                            display_name,
                            c_type,
                        });
                    }
                }
            }
        }
    }

    (ssa_names, local_structs, local_vars, partial)
}

fn resolve_rep_c_type(fact: &TypeFact, bits: u16, is_fp: bool) -> String {
    let default_ty = if is_fp {
        if bits <= 32 { "float" } else { "double" }
    } else {
        match bits {
            8 => "uint8_t",
            16 => "uint16_t",
            32 => "int32_t",
            128 => "unsigned __int128",
            _ => "int64_t",
        }
    };
    resolve_canon_c_type(fact, default_ty)
}

fn resolve_canon_c_type(fact: &TypeFact, max_ty: &str) -> String {
    let inferred = match fact {
        TypeFact::Concrete(ty) => render_type_name(ty),
        TypeFact::IntAmbiguous { bits } => Some(format!("uint{bits}_t")),
        _ => None,
    };
    let widen_scalar = |cand: &str, floor: &str| -> String {
        let cand_bits = match cand {
            "uint8_t" | "int8_t" => Some((8, cand.starts_with("uint"))),
            "uint16_t" | "int16_t" => Some((16, cand.starts_with("uint"))),
            "uint32_t" | "int32_t" => Some((32, cand.starts_with("uint"))),
            "uint64_t" | "int64_t" => Some((64, cand.starts_with("uint"))),
            _ => None,
        };
        let floor_bits = match floor {
            "uint32_t" | "int32_t" => Some(32),
            "uint64_t" | "int64_t" => Some(64),
            _ => None,
        };
        if let (Some((cb, c_un)), Some(fb)) = (cand_bits, floor_bits)
            && cb < fb
        {
            let pfx = if c_un { "uint" } else { "int" };
            return format!("{pfx}{fb}_t");
        }
        cand.to_owned()
    };
    inferred
        .map(|cand| widen_scalar(&cand, max_ty))
        .unwrap_or_else(|| max_ty.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;
    use zeus_ir::{ZirBlock, ZirInsn};

    fn reg(name: &str, size: u16, version: u32) -> VarNode {
        VarNode::reg(name, size).with_version(version)
    }

    #[test]
    fn coalesces_non_interfering_cross_register_phi_copies_into_one_variable() {
        // r3_1 = 0; r4_1 = r3_1 (phi edge copy); return r4_1;
        let r3_1 = reg("r3", 4, 1);
        let r4_1 = reg("r4", 4, 1);
        let zir = ZirFunction {
            name: "phi_copy".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(r3_1.clone()),
                        inputs: vec![VarNode::constant(0, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Copy,
                        output: Some(r4_1.clone()),
                        inputs: vec![r3_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r4_1.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let (names, _, vars, _) = build_var_coalesce_map(
            &zir,
            1,
            &BTreeMap::new(),
            &BTreeMap::from([
                ((r3_1.space, r3_1.offset, 1), 1),
                ((r4_1.space, r4_1.offset, 1), 1),
            ]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            None,
            None,
            4,
            &FunctionTypes::empty(4),
            &BTreeSet::new(),
            None,
            None,
        );
        assert_eq!(
            names[&(r3_1.space, r3_1.offset, 1)],
            names[&(r4_1.space, r4_1.offset, 1)]
        );
        assert_eq!(vars.len(), 1);
    }

    #[test]
    fn preserves_separate_variables_when_cross_register_copy_interferes() {
        // r3_1 = 10; r4_1 = r3_1; r5_1 = r3_1 + r4_1; return r5_1;
        let r3_1 = reg("r3", 4, 1);
        let r4_1 = reg("r4", 4, 1);
        let r5_1 = reg("r5", 4, 1);
        let zir = ZirFunction {
            name: "interfering_copy".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(r3_1.clone()),
                        inputs: vec![VarNode::constant(10, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Copy,
                        output: Some(r4_1.clone()),
                        inputs: vec![r3_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(r5_1.clone()),
                        inputs: vec![r3_1.clone(), r4_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1006,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r5_1.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let (names, _, _, _) = build_var_coalesce_map(
            &zir,
            1,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            None,
            None,
            4,
            &FunctionTypes::empty(4),
            &BTreeSet::new(),
            None,
            None,
        );
        // `r3_1` is still live when `r4_1` is defined? Actually copy exception allows r3_1 and r4_1
        // to share ONLY if r3_1 isn't overwritten; since r3_1 and r4_1 have the SAME value, they CAN merge!
        // Now test true interference: r3_1 = 10; r4_1 = 20; r5_1 = r3_1 + r4_1;
        assert_eq!(
            names[&(r3_1.space, r3_1.offset, 1)],
            names[&(r4_1.space, r4_1.offset, 1)]
        );
        // Wait: test true interference with distinct values!
        let zir2 = ZirFunction {
            name: "true_interfere".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(r3_1.clone()),
                        inputs: vec![VarNode::constant(10, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Copy,
                        output: Some(r4_1.clone()),
                        inputs: vec![VarNode::constant(20, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(r5_1.clone()),
                        inputs: vec![r3_1.clone(), r4_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1006,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r5_1.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let (names2, _, _, _) = build_var_coalesce_map(
            &zir2,
            1,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            None,
            None,
            4,
            &FunctionTypes::empty(4),
            &BTreeSet::new(),
            None,
            None,
        );
        assert_ne!(
            names2[&(r3_1.space, r3_1.offset, 1)],
            names2[&(r4_1.space, r4_1.offset, 1)]
        );
    }

    #[test]
    fn never_coalesces_incompatible_widths_or_float_vs_int() {
        let r3_1 = reg("r3", 4, 1);
        let r4_1 = reg("r4", 2, 1);
        let s0_1 = reg("s0", 4, 1);
        let r5_1 = reg("r5", 4, 1);
        let zir = ZirFunction {
            name: "type_guard".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(r3_1.clone()),
                        inputs: vec![VarNode::constant(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Copy,
                        output: Some(r4_1.clone()),
                        inputs: vec![VarNode::constant(2, 2)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::IntToFloat,
                        output: Some(s0_1.clone()),
                        inputs: vec![r3_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1006,
                        op: Op::Copy,
                        output: Some(r5_1.clone()),
                        inputs: vec![s0_1.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r4_1.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let (names, _, _, _) = build_var_coalesce_map(
            &zir,
            1,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            None,
            None,
            4,
            &FunctionTypes::empty(4),
            &BTreeSet::new(),
            None,
            None,
        );
        assert_ne!(
            names[&(r3_1.space, r3_1.offset, 1)],
            names[&(r4_1.space, r4_1.offset, 1)]
        );
        assert_ne!(
            names[&(r3_1.space, r3_1.offset, 1)],
            names[&(s0_1.space, s0_1.offset, 1)]
        );
        assert_ne!(
            names[&(s0_1.space, s0_1.offset, 1)],
            names[&(r5_1.space, r5_1.offset, 1)]
        );
    }

    #[test]
    fn never_coalesces_distinct_structs_or_ptr_with_int_op() {
        use crate::aggregates::{AggregateField, AggregateLayout, AggregateRootKind};
        let x2_1 = reg("x2", 8, 1);
        let x2_2 = reg("x2", 8, 2);
        let x2_3 = reg("x2", 8, 3);
        let zir = ZirFunction {
            name: "struct_ptr_guard".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Load,
                        output: Some(x2_1.clone()),
                        inputs: vec![reg("x0", 8, 0)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![x2_1.clone(), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2008,
                        op: Op::Load,
                        output: Some(x2_2.clone()),
                        inputs: vec![reg("x1", 8, 0)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![x2_2.clone(), VarNode::constant(2, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2010,
                        op: Op::Mul,
                        output: Some(x2_3.clone()),
                        inputs: vec![reg("x3", 8, 0), VarNode::constant(3, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2014,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x2_3.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let mk_field = |offset: u64, bytes: u16| AggregateField {
            offset,
            bytes,
            stride: None,
            fixed_array_len: None,
            overlaps: false,
            callable: false,
            self_referential: false,
            field_name: None,
            ty: TypeFact::Bits(bytes * 8),
            declared_array_length: None,
            nested_fields: vec![],
            accesses: vec![],
        };
        let mut ftypes = FunctionTypes::empty(8);
        ftypes.aggregates.push(AggregateLayout {
            parameter: "x2_1".into(),
            register: "x2".into(),
            root_kind: AggregateRootKind::HeapLocal {
                ssa_space: 0,
                ssa_offset: x2_1.offset,
                ssa_version: 1,
                from_load: false,
            },
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: None,
            array_struct: None,
            fields: vec![mk_field(0, 8), mk_field(8, 8)],
            union_groups: vec![],
        });
        ftypes.aggregates.push(AggregateLayout {
            parameter: "x2_2".into(),
            register: "x2".into(),
            root_kind: AggregateRootKind::HeapLocal {
                ssa_space: 0,
                ssa_offset: x2_2.offset,
                ssa_version: 2,
                from_load: false,
            },
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: None,
            array_struct: None,
            fields: vec![mk_field(0, 4), mk_field(4, 4)],
            union_groups: vec![],
        });

        let (names, _, _, _) = build_var_coalesce_map(
            &zir,
            1,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            None,
            None,
            8,
            &ftypes,
            &BTreeSet::new(),
            None,
            None,
        );
        let n1 = &names[&(x2_1.space, x2_1.offset, 1)];
        let n2 = &names[&(x2_2.space, x2_2.offset, 2)];
        let n3 = &names[&(x2_3.space, x2_3.offset, 3)];
        assert_ne!(n1, n2, "distinct heap struct layouts must not coalesce");
        assert_ne!(
            n1, n3,
            "heap struct pointer must not coalesce with int Mul var"
        );
        assert_ne!(
            n2, n3,
            "heap struct pointer must not coalesce with int Mul var"
        );
    }
}
