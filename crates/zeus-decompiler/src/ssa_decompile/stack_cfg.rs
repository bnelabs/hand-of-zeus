use super::*;

#[cfg(test)]
pub(super) fn collect_line_idents(lines: &[crate::Line]) -> std::collections::HashSet<&str> {
    let mut idents = std::collections::HashSet::new();
    for line in lines {
        let bytes = line.text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                idents.insert(&line.text[start..i]);
            } else {
                i += 1;
            }
        }
    }
    idents
}

pub(super) fn line_uses_ident(text: &str, ident: &str) -> bool {
    let mut pos = 0;
    while let Some(idx) = text[pos..].find(ident) {
        let start = pos + idx;
        let end = start + ident.len();
        let prev_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == text.len()
            || !text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

pub(super) fn first_call_argument(text: &str) -> Option<std::ops::Range<usize>> {
    let start = text.find('(')? + 1;
    let mut depth = 0usize;
    let mut quote = None;
    let mut escaped = false;
    for (offset, character) in text[start..].char_indices() {
        if let Some(end) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == end {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => return Some(start..start + offset),
            _ => {}
        }
    }
    None
}

pub(crate) fn render_type_name(mut ty: &TypeKind) -> Option<String> {
    let mut pointers = 0;
    while let TypeKind::Pointer(pointee) = ty {
        ty = pointee;
        pointers += 1;
    }
    let name = match ty {
        TypeKind::Void => "void".to_owned(),
        TypeKind::Bool => "bool".to_owned(),
        TypeKind::Int { bits, signed } if matches!(bits, 8 | 16 | 32 | 64) => {
            let prefix = if *signed { "int" } else { "uint" };
            format!("{prefix}{bits}_t")
        }
        TypeKind::Float { bits: 32 } => "float".to_owned(),
        TypeKind::Float { bits: 64 } => "double".to_owned(),
        TypeKind::Named(name) => name.clone(),
        _ => return None,
    };
    Some(if pointers == 0 {
        name
    } else {
        format!("{name} {}", "*".repeat(pointers))
    })
}

pub(super) struct StructPathCollector<'a> {
    pub(super) lib: &'a TypeLibrary,
    pub(super) ptr_bytes: u64,
    pub(super) map: BTreeMap<u64, String>,
    pub(super) ambiguous: BTreeSet<u64>,
}

impl StructPathCollector<'_> {
    fn collect(&mut self, ty: &TypeKind, base_offset: u64, prefix: &str, depth: u8) {
        if depth == 0 {
            return;
        }
        let Some(resolved) = self.lib.resolve_alias(ty) else {
            return;
        };
        let TypeKind::Struct { fields, .. } = resolved else {
            return;
        };
        let layout_offsets: Option<Vec<u64>> = compute_layout(resolved, self.lib, self.ptr_bytes)
            .ok()
            .map(|l| l.fields.into_iter().map(|f| f.offset).collect());
        for (idx, field) in fields.iter().enumerate() {
            let Some(rel_off) = layout_offsets
                .as_ref()
                .and_then(|v| v.get(idx).copied())
                .or(field.offset)
            else {
                continue;
            };
            let abs_off = base_offset.saturating_add(rel_off);
            let path = if prefix.is_empty() {
                field.name.clone()
            } else {
                format!("{prefix}.{}", field.name)
            };
            let nested_struct = self.lib.resolve_alias(&field.ty).is_some_and(
                |t| matches!(t, TypeKind::Struct { fields, .. } if !fields.is_empty()),
            );
            if nested_struct && depth > 1 {
                self.collect(&field.ty, abs_off, &path, depth - 1);
            } else if self.map.insert(abs_off, path).is_some() {
                self.ambiguous.insert(abs_off);
            }
        }
    }
}

pub(super) fn struct_fields_for_type(
    ty: &TypeKind,
    lib: &TypeLibrary,
    ptr_bytes: u64,
) -> Option<BTreeMap<u64, String>> {
    let TypeKind::Pointer(inner) = ty else {
        return None;
    };
    let resolved = lib.resolve_alias(inner)?;
    let has_fields = match resolved {
        TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => !fields.is_empty(),
        _ => false,
    };
    if !has_fields {
        return None;
    }
    let mut collector = StructPathCollector {
        lib,
        ptr_bytes,
        map: BTreeMap::new(),
        ambiguous: BTreeSet::new(),
    };
    collector.collect(resolved, 0, "", 6);
    collector
        .map
        .retain(|offset, _| !collector.ambiguous.contains(offset));
    (!collector.map.is_empty()).then_some(collector.map)
}

pub(super) fn pointee_type_from_ty(ty: &TypeKind, lib: &TypeLibrary) -> Option<TypeKind> {
    let TypeKind::Pointer(inner) = ty else {
        return None;
    };
    let resolved = lib.resolve_alias(inner)?;
    (!matches!(resolved, TypeKind::Void)).then(|| resolved.clone())
}

fn bare_c_type_core(c_type: &str) -> &str {
    let mut s = c_type.trim();
    loop {
        if let Some(r) = s
            .strip_prefix("const ")
            .or_else(|| s.strip_prefix("volatile "))
            .or_else(|| s.strip_prefix("struct "))
            .or_else(|| s.strip_prefix("union "))
            .or_else(|| s.strip_prefix("enum "))
        {
            s = r.trim_start();
            continue;
        }
        break;
    }
    s.trim_end_matches([' ', '\t', '*']).trim()
}

fn is_trivial_c_primitive(core: &str) -> bool {
    core.is_empty()
        || matches!(
            core,
            "void"
                | "bool"
                | "_Bool"
                | "char"
                | "signed char"
                | "unsigned char"
                | "short"
                | "unsigned short"
                | "int"
                | "unsigned int"
                | "unsigned"
                | "long"
                | "unsigned long"
                | "long long"
                | "unsigned long long"
                | "float"
                | "double"
                | "int8_t"
                | "uint8_t"
                | "int16_t"
                | "uint16_t"
                | "int32_t"
                | "uint32_t"
                | "int64_t"
                | "uint64_t"
                | "intptr_t"
                | "uintptr_t"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "__int128"
                | "unsigned __int128"
        )
}

pub(crate) fn pointee_type_from_c_type_str(
    c_type: &str,
    types: Option<&TypeLibrary>,
) -> Option<TypeKind> {
    let lib = types?;
    if !c_type.contains('*') {
        return None;
    }
    let core = bare_c_type_core(c_type);
    if core.is_empty() || core == "void" {
        return None;
    }
    let mut probe = TypeLibrary::default();
    let header = format!("typedef {c_type} __hoz_probe_t;");
    probe.load_c_header(&header).ok()?;
    let ty = probe.get("__hoz_probe_t")?;
    pointee_type_from_ty(ty, lib)
}

pub(crate) fn struct_fields_from_c_type_str(
    c_type: &str,
    types: Option<&TypeLibrary>,
    ptr_bytes: u64,
) -> Option<BTreeMap<u64, String>> {
    let lib = types?;
    if lib.definitions.is_empty() {
        return None;
    }
    let core = bare_c_type_core(c_type);
    if is_trivial_c_primitive(core)
        || (!c_type.contains(['[', '(']) && !lib.definitions.contains_key(core))
    {
        return None;
    }
    let mut probe = TypeLibrary::default();
    let header = format!("typedef {c_type} __hoz_probe_t;");
    probe.load_c_header(&header).ok()?;
    let ty = probe.get("__hoz_probe_t")?;
    struct_fields_for_type(ty, lib, ptr_bytes)
}

pub(super) fn prune_noreturn_fallthrough(
    lifted: &mut ZirFunction,
    noreturn: &BTreeSet<u64>,
    protected_calls: &BTreeMap<u64, exceptions::CatchEdge>,
) {
    if noreturn.is_empty() {
        return;
    }
    let mut cleared = Vec::new();
    for block in &mut lifted.blocks {
        let Some(cut_idx) = block.insns.iter().position(|insn| {
            insn.op == Op::Call
                && !protected_calls.contains_key(&insn.address)
                && insn
                    .inputs
                    .first()
                    .is_some_and(|t| t.space == Space::Constant && noreturn.contains(&t.offset))
        }) else {
            continue;
        };
        if block.insns[cut_idx].note.is_none() {
            block.insns[cut_idx].note = Some("noreturn".into());
        }
        // Keep a trailing synthetic Return if tail-call, otherwise prune unreachable fallthrough
        let keep_end = if block
            .insns
            .get(cut_idx + 1)
            .is_some_and(|i| i.op == Op::Return)
            && block.insns[cut_idx].note.as_deref() == Some("tail call")
        {
            cut_idx + 2
        } else {
            cut_idx + 1
        };
        block.insns.truncate(keep_end);
        let old_succs = std::mem::take(&mut block.successors);
        for succ in old_succs {
            cleared.push((block.id, succ));
        }
    }
    for (from, to) in cleared {
        if let Some(target) = lifted.blocks.get_mut(to) {
            target.predecessors.retain(|&p| p != from);
        }
    }
}

pub(super) fn stack_slot_name(signed_off: i64) -> String {
    if signed_off < 0 {
        format!("local_{:x}", signed_off.unsigned_abs())
    } else {
        format!("arg_stack_{:x}", signed_off as u64)
    }
}

pub(crate) fn stack_node_name(node: &VarNode) -> String {
    node.name
        .clone()
        .unwrap_or_else(|| stack_slot_name(node.offset as i64))
}

pub(super) fn is_sp_only_name(name: &str) -> bool {
    matches!(name, "sp" | "rsp" | "esp" | "$sp")
}

pub(super) fn sign_extend_offset(off: u64, ptr_size: u16) -> i64 {
    if ptr_size <= 4 {
        i64::from(off as u32 as i32)
    } else {
        off as i64
    }
}

pub(super) fn parse_stack_slot_offset(name: &str) -> Option<i64> {
    let hex = name.strip_prefix("local_")?;
    i64::from_str_radix(hex, 16).ok().map(|n| -n)
}

pub(crate) fn is_frame_or_sp_name(name: &str) -> bool {
    matches!(
        name,
        "sp" | "rsp" | "esp" | "$sp" | "x29" | "fp" | "rbp" | "ebp"
    )
}

pub(super) fn count_ssa_uses(zir: &ZirFunction) -> BTreeMap<SsaKey, usize> {
    let mut counts = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            for input in &insn.inputs {
                if input.is_ssa_trackable() && input.version > 0 {
                    *counts
                        .entry((input.space, input.offset, input.version))
                        .or_default() += 1;
                }
            }
        }
    }
    counts
}

pub(super) fn collect_non_frame_uses(
    zir: &ZirFunction,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
) -> BTreeSet<SsaKey> {
    let mut used_outside = BTreeSet::new();
    let mut frame_dependencies: BTreeMap<SsaKey, Vec<SsaKey>> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && stack_addrs.contains_key(&(out.space, out.offset, out.version))
            {
                // This instruction is suppressed as an address materialization replaced by
                // `&local_XX`; its inputs do not require live runtime `rsp`/`rbp`.
                continue;
            }
            let inputs = insn
                .inputs
                .iter()
                .filter(|input| {
                    input.is_ssa_trackable()
                        && input.version > 0
                        && !stack_addrs.contains_key(&(input.space, input.offset, input.version))
                })
                .map(|input| (input.space, input.offset, input.version));
            if let Some(out) = &insn.output
                && out.name.as_deref().is_some_and(is_frame_or_sp_name)
            {
                frame_dependencies
                    .entry((out.space, out.offset, out.version))
                    .or_default()
                    .extend(inputs);
            } else {
                used_outside.extend(inputs);
            }
        }
    }
    // Out-of-SSA edge copies with the same destination can each depend on a different
    // stack definition. Preserve every adjustment feeding a live address expression.
    let mut pending: Vec<_> = used_outside.iter().copied().collect();
    while let Some(name) = pending.pop() {
        if let Some(inputs) = frame_dependencies.get(&name) {
            for &input in inputs {
                if used_outside.insert(input) {
                    pending.push(input);
                }
            }
        }
    }
    used_outside
}

pub(super) fn collect_stack_addrs(zir: &ZirFunction) -> BTreeMap<SsaKey, (i64, String)> {
    let mut def_counts: BTreeMap<SsaKey, usize> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                *def_counts
                    .entry((out.space, out.offset, out.version))
                    .or_default() += 1;
            }
        }
    }

    let resolve_frame_base = |v: &VarNode, frame_offsets: &BTreeMap<SsaKey, i64>| -> Option<i64> {
        if v.space == Space::Register
            && v.version == 0
            && v.name.as_deref().is_some_and(is_sp_only_name)
        {
            Some(0)
        } else if v.is_ssa_trackable() && v.version > 0 {
            frame_offsets.get(&(v.space, v.offset, v.version)).copied()
        } else {
            None
        }
    };

    // Pass 1: track constant entry-SP-relative offsets of single-def frame/SP registers
    // (e.g. `rsp_1 = rsp_0 - 0x18`, `rbp_1 = rsp_1`) so copy-propagated or derived address
    // operands fold cleanly to `&local_<hex>`.
    let mut frame_offsets: BTreeMap<SsaKey, i64> = BTreeMap::new();
    for _ in 0..8 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if !out.is_ssa_trackable()
                    || out.version == 0
                    || !out.name.as_deref().is_some_and(is_frame_or_sp_name)
                {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                if frame_offsets.contains_key(&out_key)
                    || insn.op == Op::Phi
                    || def_counts.get(&out_key).copied().unwrap_or(0) > 1
                {
                    continue;
                }
                match insn.op {
                    Op::Copy if insn.inputs.len() == 1 => {
                        if let Some(off) = resolve_frame_base(&insn.inputs[0], &frame_offsets) {
                            frame_offsets.insert(out_key, off);
                            changed = true;
                        }
                    }
                    Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                        let a = &insn.inputs[0];
                        let b = &insn.inputs[1];
                        let pair = if let Some(base_off) = resolve_frame_base(a, &frame_offsets)
                            && b.space == Space::Constant
                        {
                            Some((base_off, sign_extend_offset(b.offset, a.size)))
                        } else if insn.op == Op::Add
                            && let Some(base_off) = resolve_frame_base(b, &frame_offsets)
                            && a.space == Space::Constant
                        {
                            Some((base_off, sign_extend_offset(a.offset, b.size)))
                        } else {
                            None
                        };
                        if let Some((base_off, delta)) = pair {
                            let next_off = if insn.op == Op::Add {
                                base_off.saturating_add(delta)
                            } else {
                                base_off.saturating_sub(delta)
                            };
                            if (-0x10_0000..=0x10_0000).contains(&next_off) {
                                frame_offsets.insert(out_key, next_off);
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 2: track non-frame SSA defs that hold stack-local addresses.
    let mut map: BTreeMap<SsaKey, (i64, String)> = BTreeMap::new();
    for _ in 0..8 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if !out.is_ssa_trackable() || out.version == 0 {
                    continue;
                }
                let out_key = (out.space, out.offset, out.version);
                if map.contains_key(&out_key) {
                    continue;
                }
                // Loop-carried or phi-merged pointers (multiple defs after `eliminate_phis`)
                // cannot be bound to a fixed stack slot offset.
                if insn.op == Op::Phi || def_counts.get(&out_key).copied().unwrap_or(0) > 1 {
                    continue;
                }
                match insn.op {
                    Op::Copy if insn.inputs.len() == 1 => {
                        let src = &insn.inputs[0];
                        if insn.note.as_deref() == Some("addr_of") && src.space == Space::Stack {
                            let signed = src.offset as i64;
                            map.insert(out_key, (signed, stack_node_name(src)));
                            changed = true;
                        } else if src.is_ssa_trackable()
                            && src.version > 0
                            && !out.name.as_deref().is_some_and(is_frame_or_sp_name)
                        {
                            let src_key = (src.space, src.offset, src.version);
                            if let Some(entry) = map.get(&src_key).cloned() {
                                map.insert(out_key, entry);
                                changed = true;
                            } else if let Some(&off) = frame_offsets.get(&src_key)
                                && (-0x10_0000..0).contains(&off)
                            {
                                map.insert(out_key, (off, stack_slot_name(off)));
                                changed = true;
                            }
                        }
                    }
                    Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                        if out.name.as_deref().is_some_and(is_frame_or_sp_name) {
                            continue;
                        }
                        let resolve_any = |v: &VarNode| -> Option<i64> {
                            if v.is_ssa_trackable()
                                && v.version > 0
                                && let Some(&(b, _)) = map.get(&(v.space, v.offset, v.version))
                            {
                                Some(b)
                            } else {
                                resolve_frame_base(v, &frame_offsets)
                            }
                        };
                        let a = &insn.inputs[0];
                        let b = &insn.inputs[1];
                        let pair = if let Some(base_off) = resolve_any(a)
                            && b.space == Space::Constant
                        {
                            Some((base_off, sign_extend_offset(b.offset, a.size)))
                        } else if insn.op == Op::Add
                            && let Some(base_off) = resolve_any(b)
                            && a.space == Space::Constant
                        {
                            Some((base_off, sign_extend_offset(a.offset, b.size)))
                        } else {
                            None
                        };
                        if let Some((base_off, delta)) = pair {
                            let next_off = if insn.op == Op::Add {
                                base_off.saturating_add(delta)
                            } else {
                                base_off.saturating_sub(delta)
                            };
                            if (-0x10_0000..0).contains(&next_off) {
                                map.insert(out_key, (next_off, stack_slot_name(next_off)));
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 3: fold copy-propagated frame/SP register operands used directly in non-frame
    // instructions (e.g. `write_pair(arg0, rsp_1, &local_14)` where `rsp_1 = rsp_0 - 0x18`),
    // unless that frame register feeds any live unsafe (dynamic/non-negative) frame value.
    let mut direct_non_frame_uses: BTreeSet<SsaKey> = BTreeSet::new();
    let mut frame_producers: BTreeMap<SsaKey, Vec<SsaKey>> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            let out_is_frame = insn
                .output
                .as_ref()
                .and_then(|o| o.name.as_deref())
                .is_some_and(is_frame_or_sp_name);
            let out_key = insn
                .output
                .as_ref()
                .filter(|o| o.is_ssa_trackable() && o.version > 0)
                .map(|o| (o.space, o.offset, o.version));
            if let Some(ok) = out_key
                && out_is_frame
            {
                let deps = frame_producers.entry(ok).or_default();
                for inp in &insn.inputs {
                    if inp.is_ssa_trackable()
                        && inp.version > 0
                        && inp.name.as_deref().is_some_and(is_frame_or_sp_name)
                    {
                        deps.push((inp.space, inp.offset, inp.version));
                    }
                }
            } else {
                for inp in &insn.inputs {
                    if inp.is_ssa_trackable()
                        && inp.version > 0
                        && inp.name.as_deref().is_some_and(is_frame_or_sp_name)
                    {
                        direct_non_frame_uses.insert((inp.space, inp.offset, inp.version));
                    }
                }
            }
        }
    }
    let mut unsafe_frame: BTreeSet<SsaKey> = BTreeSet::new();
    let mut work: Vec<SsaKey> = Vec::new();
    for &k in &direct_non_frame_uses {
        let safe_neg = frame_offsets
            .get(&k)
            .is_some_and(|off| (-0x10_0000..0).contains(off));
        if !safe_neg && unsafe_frame.insert(k) {
            work.push(k);
        }
    }
    while let Some(k) = work.pop() {
        if let Some(deps) = frame_producers.get(&k) {
            for &dep in deps {
                if unsafe_frame.insert(dep) {
                    work.push(dep);
                }
            }
        }
    }
    for (&sp_key, &off) in &frame_offsets {
        if (-0x10_0000..0).contains(&off)
            && direct_non_frame_uses.contains(&sp_key)
            && !unsafe_frame.contains(&sp_key)
        {
            map.insert(sp_key, (off, stack_slot_name(off)));
        }
    }

    map
}

pub(super) fn collect_stack_buffer_slots(
    zir: &ZirFunction,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
) -> BTreeMap<i64, usize> {
    let mut def_counts: BTreeMap<SsaKey, usize> = BTreeMap::new();
    let mut sorted_offs: BTreeSet<i64> = stack_addrs
        .values()
        .filter(|(off, _)| *off < 0)
        .map(|(off, _)| *off)
        .collect();
    let mut max_direct_bytes: BTreeMap<i64, usize> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                *def_counts
                    .entry((out.space, out.offset, out.version))
                    .or_default() += 1;
            }
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Stack && (node.offset as i64) < 0 {
                    let off = node.offset as i64;
                    sorted_offs.insert(off);
                    max_direct_bytes
                        .entry(off)
                        .and_modify(|cur| *cur = (*cur).max(usize::from(node.size)))
                        .or_insert_with(|| usize::from(node.size));
                }
            }
            if insn.op == Op::Store
                && insn.inputs.len() >= 2
                && insn.inputs[0].space == Space::Stack
                && (insn.inputs[0].offset as i64) < 0
            {
                let off = insn.inputs[0].offset as i64;
                let sz = usize::from(insn.inputs[1].size);
                max_direct_bytes
                    .entry(off)
                    .and_modify(|cur| *cur = (*cur).max(sz))
                    .or_insert(sz);
            } else if insn.op == Op::Load
                && let Some(ptr) = insn.inputs.first()
                && ptr.space == Space::Stack
                && (ptr.offset as i64) < 0
                && let Some(out) = &insn.output
            {
                let off = ptr.offset as i64;
                let sz = usize::from(out.size);
                max_direct_bytes
                    .entry(off)
                    .and_modify(|cur| *cur = (*cur).max(sz))
                    .or_insert(sz);
            }
        }
    }

    let mut buffer_offs: BTreeSet<i64> = BTreeSet::new();
    let mut call_escaped_offs: BTreeSet<i64> = BTreeSet::new();
    let stack_base_of = |v: &VarNode| -> Option<i64> {
        if v.space == Space::Stack && (v.offset as i64) < 0 {
            Some(v.offset as i64)
        } else if v.is_ssa_trackable() && v.version > 0 {
            stack_addrs
                .get(&(v.space, v.offset, v.version))
                .and_then(|&(off, _)| (off < 0).then_some(off))
        } else {
            None
        }
    };

    for block in &zir.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Call | Op::CallInd => {
                    for inp in insn.inputs.iter().skip(1) {
                        if let Some(off) = stack_base_of(inp) {
                            call_escaped_offs.insert(off);
                        }
                    }
                }
                Op::CallOther | Op::X86String { .. } => {
                    for inp in &insn.inputs {
                        if let Some(off) = stack_base_of(inp) {
                            call_escaped_offs.insert(off);
                        }
                    }
                }
                Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                    if let Some(off) = stack_base_of(&insn.inputs[0])
                        && insn.inputs[1].space != Space::Constant
                    {
                        buffer_offs.insert(off);
                    }
                    if insn.op == Op::Add
                        && let Some(off) = stack_base_of(&insn.inputs[1])
                        && insn.inputs[0].space != Space::Constant
                    {
                        buffer_offs.insert(off);
                    }
                }
                Op::Copy if !insn.inputs.is_empty() => {
                    if let Some(off) = stack_base_of(&insn.inputs[0])
                        && let Some(out) = &insn.output
                        && out.is_ssa_trackable()
                        && out.version > 0
                        && def_counts
                            .get(&(out.space, out.offset, out.version))
                            .copied()
                            .unwrap_or(0)
                            > 1
                    {
                        buffer_offs.insert(off);
                    }
                }
                Op::Phi => {
                    for inp in &insn.inputs {
                        if let Some(off) = stack_base_of(inp) {
                            buffer_offs.insert(off);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for off in call_escaped_offs {
        if let Some(next) = sorted_offs.range((off + 1)..0).next().copied() {
            let span = usize::try_from(next.saturating_sub(off)).unwrap_or(0);
            let min_scalar = max_direct_bytes.get(&off).copied().unwrap_or(8).max(8);
            if span > min_scalar {
                buffer_offs.insert(off);
            }
        }
    }

    let mut sizes = BTreeMap::new();
    for off in buffer_offs {
        let next = sorted_offs.range((off + 1)..0).next().copied().unwrap_or(0);
        let len = usize::try_from(next.saturating_sub(off))
            .unwrap_or(16)
            .clamp(1, 65536);
        sizes.insert(off, len);
    }
    sizes
}

pub(super) fn collect_callee_save_slots(
    zir: &ZirFunction,
    stack_addrs: &BTreeMap<SsaKey, (i64, String)>,
    conv: CallingConvention,
) -> BTreeSet<String> {
    let addr_taken: BTreeSet<&str> = stack_addrs.values().map(|(_, s)| s.as_str()).collect();
    let mut stores_ok: BTreeMap<String, bool> = BTreeMap::new();
    let mut loads_ok: BTreeMap<String, bool> = BTreeMap::new();
    for block in &zir.blocks {
        let is_ret = block.insns.last().is_some_and(|i| i.op == Op::Return);
        for insn in &block.insns {
            if insn.op == Op::Store
                && insn.inputs.len() >= 2
                && insn.inputs[0].space == Space::Stack
                && (insn.inputs[0].offset as i64) < 0
            {
                let sname = stack_node_name(&insn.inputs[0]);
                let valid = insn.inputs[1].space == Space::Register
                    && insn.inputs[1].version == 0
                    && is_callee_saved_reg_for_conv(
                        insn.inputs[1].name.as_deref().unwrap_or(""),
                        conv,
                    );
                stores_ok
                    .entry(sname)
                    .and_modify(|ok| *ok &= valid)
                    .or_insert(valid);
            } else if insn.op == Op::Load
                && let Some(ptr) = insn.inputs.first()
                && ptr.space == Space::Stack
                && (ptr.offset as i64) < 0
            {
                let sname = stack_node_name(ptr);
                let valid = is_ret
                    && insn
                        .output
                        .as_ref()
                        .and_then(|v| v.name.as_deref())
                        .is_some_and(|n| {
                            is_callee_saved_reg_for_conv(n, conv)
                                || matches!(n, "pc" | "rip" | "eip")
                        });
                loads_ok
                    .entry(sname)
                    .and_modify(|ok| *ok &= valid)
                    .or_insert(valid);
            }
        }
    }
    stores_ok
        .into_iter()
        .filter_map(|(sname, s_ok)| {
            (s_ok
                && !addr_taken.contains(sname.as_str())
                && loads_ok.get(&sname).copied().unwrap_or(true))
            .then_some(sname)
        })
        .collect()
}

pub(super) fn build_stack_renames(vars: &[LocalVarInfo]) -> BTreeMap<String, String> {
    vars.iter()
        .filter(|v| v.key.starts_with("local_") && v.display_name != v.key)
        .map(|v| (v.key.clone(), v.display_name.clone()))
        .collect()
}

pub(super) fn is_stack_canary_symbol(name: &str) -> bool {
    let base = name
        .split('@')
        .next()
        .unwrap_or(name)
        .trim_start_matches('_');
    base == "stack_chk_fail" || base == "stack_chk_fail_local" || base == "security_check_cookie"
}

pub(super) fn is_msvc_security_check_cookie_target(analysis: &Analysis, target: u64) -> bool {
    if analysis
        .display_name(target)
        .or_else(|| analysis.function(target).map(|f| f.name.as_str()))
        .is_some_and(|name| {
            let base = name
                .split('@')
                .next()
                .unwrap_or(name)
                .trim_start_matches('_');
            base == "security_check_cookie"
        })
    {
        return true;
    }
    if analysis.layout.architecture != zeus_core::arch::Architecture::X86_64 {
        return false;
    }
    let mut resolved = target;
    let first = analysis.bytes_at(resolved, 5);
    if first.len() == 5 && first[0] == 0xE9 {
        let rel = i32::from_le_bytes([first[1], first[2], first[3], first[4]]);
        resolved = resolved.wrapping_add(5).wrapping_add(i64::from(rel) as u64);
    }
    let b = analysis.bytes_at(resolved, 24);
    if b.len() < 21 {
        return false;
    }
    b[0..3] == [0x48, 0x3B, 0x0D]
        && b[7] == 0x75
        && b[9..13] == [0x48, 0xC1, 0xC1, 0x10]
        && ((b[13..18] == [0x66, 0xF7, 0xC1, 0xFF, 0xFF] && b[18] == 0x75 && b[20] == 0xC3)
            || (b[13..16] == [0x66, 0x85, 0xC9] && b[16] == 0x75 && b[18] == 0xC3))
}

pub(super) fn strip_go_morestack_prologue(
    zir: &mut ZirFunction,
    analysis: &Analysis,
) -> BTreeSet<u64> {
    let mut stripped = BTreeSet::new();
    let entry = zir.entry;
    if entry >= zir.blocks.len() {
        return stripped;
    }
    let entry_succs = zir.blocks[entry].successors.clone();
    if entry_succs.len() != 2 {
        return stripped;
    }
    let is_morestack_target = |target: u64| {
        analysis
            .display_name(target)
            .is_some_and(|n| n.contains("morestack"))
    };
    let is_morestack_block = |bid: usize| -> bool {
        let Some(b) = zir.blocks.get(bid) else {
            return false;
        };
        if bid == entry || b.successors.as_slice() != [entry] {
            return false;
        }
        b.insns.iter().any(|ins| {
            ins.op == Op::Call
                && ins
                    .inputs
                    .first()
                    .is_some_and(|t| t.space == Space::Constant && is_morestack_target(t.offset))
        })
    };
    let (more_id, body_id) = if is_morestack_block(entry_succs[0]) {
        (entry_succs[0], entry_succs[1])
    } else if is_morestack_block(entry_succs[1]) {
        (entry_succs[1], entry_succs[0])
    } else {
        return stripped;
    };
    if body_id == entry || body_id == more_id {
        return stripped;
    }
    let Some(cbranch_pos) = zir.blocks[entry]
        .insns
        .iter()
        .rposition(|i| i.op == Op::CBranch)
    else {
        return stripped;
    };
    let reads_goroutine_reg = zir.blocks[entry].insns[..=cbranch_pos].iter().any(|ins| {
        ins.inputs.iter().any(|v| {
            v.space == Space::Register
                && v.name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "r14" | "x28"))
        })
    });
    if !reads_goroutine_reg {
        return stripped;
    }
    let mut keep_entry = vec![true; zir.blocks[entry].insns.len()];
    let mut dead_keys: BTreeSet<(Space, u64)> = BTreeSet::new();
    keep_entry[cbranch_pos] = false;
    for inp in &zir.blocks[entry].insns[cbranch_pos].inputs {
        if inp.space != Space::Constant && inp.space != Space::Stack {
            dead_keys.insert(inp.base_key());
        }
    }
    let mut dead_addrs: BTreeSet<u64> = BTreeSet::new();
    dead_addrs.insert(zir.blocks[entry].insns[cbranch_pos].address);
    for idx in (0..cbranch_pos).rev() {
        let ins = &zir.blocks[entry].insns[idx];
        if matches!(ins.op, Op::Call | Op::CallInd | Op::Store | Op::Return) {
            break;
        }
        let writes_dead = ins
            .output
            .as_ref()
            .is_some_and(|out| dead_keys.contains(&out.base_key()));
        let same_check_addr = dead_addrs.contains(&ins.address);
        let is_stack_limit_load = ins.op == Op::Load
            && ins.inputs.iter().any(|v| {
                v.space == Space::Register
                    && v.name
                        .as_deref()
                        .is_some_and(|n| matches!(n, "r14" | "x28"))
            });
        let is_sp_bias_r12 = matches!(ins.op, Op::Add | Op::Sub)
            && ins.output.as_ref().is_some_and(|out| {
                out.space == Space::Register
                    && out
                        .name
                        .as_deref()
                        .is_some_and(|n| matches!(n, "r12" | "x16" | "x17"))
            });
        if writes_dead || same_check_addr || is_stack_limit_load || is_sp_bias_r12 {
            keep_entry[idx] = false;
            dead_addrs.insert(ins.address);
            for inp in &ins.inputs {
                if matches!(inp.space, Space::Temp)
                    || (inp.space == Space::Register
                        && inp.name.as_deref().is_some_and(|n| {
                            matches!(
                                n,
                                "r12"
                                    | "x16"
                                    | "x17"
                                    | "flags"
                                    | "cf"
                                    | "zf"
                                    | "sf"
                                    | "of"
                                    | "nf"
                                    | "vf"
                            )
                        }))
                {
                    dead_keys.insert(inp.base_key());
                }
            }
        }
    }
    let mut kept_insns = Vec::with_capacity(zir.blocks[entry].insns.len());
    for (idx, ins) in zir.blocks[entry].insns.drain(..).enumerate() {
        if keep_entry[idx] {
            kept_insns.push(ins);
        } else {
            stripped.insert(ins.address);
        }
    }
    zir.blocks[entry].insns = kept_insns;
    zir.blocks[entry].successors = vec![body_id];
    zir.blocks[entry].predecessors.retain(|&p| p != more_id);
    for ins in zir.blocks[more_id].insns.drain(..) {
        stripped.insert(ins.address);
    }
    zir.blocks[more_id].successors.clear();
    zir.blocks[more_id].predecessors.clear();
    stripped
}

pub(super) fn strip_msvc_security_cookie_calls(
    zir: &mut ZirFunction,
    analysis: &Analysis,
) -> BTreeSet<u64> {
    let mut stripped = BTreeSet::new();
    let mut cookie_slots = BTreeSet::new();
    let is_reg = |v: &VarNode, name: &str| {
        v.space == Space::Register
            && v.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
    };

    for block in &mut zir.blocks {
        let mut to_remove = vec![false; block.insns.len()];
        for (idx, insn) in block.insns.iter().enumerate() {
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
            if !is_msvc_security_check_cookie_target(analysis, target) {
                continue;
            }
            to_remove[idx] = true;
            stripped.insert(insn.address);

            // Walk backward up to 6 instructions to strip `rcx = load(cookie_slot); rcx ^= rsp/rbp`.
            let start = idx.saturating_sub(6);
            let mut saw_xor = false;
            for j in (start..idx).rev() {
                let prev = &block.insns[j];
                if matches!(
                    prev.op,
                    Op::Call | Op::CallInd | Op::Branch | Op::CBranch | Op::Return
                ) {
                    break;
                }
                if !saw_xor
                    && prev.op == Op::Xor
                    && prev.output.as_ref().is_some_and(|o| is_reg(o, "rcx"))
                    && prev
                        .inputs
                        .iter()
                        .any(|v| is_reg(v, "rsp") || is_reg(v, "rbp"))
                {
                    to_remove[j] = true;
                    stripped.insert(prev.address);
                    saw_xor = true;
                    continue;
                }
                if saw_xor && prev.output.as_ref().is_some_and(|o| is_reg(o, "rcx")) {
                    if let Some(inp) = prev.inputs.first()
                        && inp.space == Space::Stack
                    {
                        cookie_slots.insert(inp.offset as i64);
                    }
                    to_remove[j] = true;
                    stripped.insert(prev.address);
                    break;
                }
                if prev.inputs.iter().any(|v| is_reg(v, "rcx")) {
                    break;
                }
            }
        }
        if to_remove.iter().any(|&r| r) {
            let mut k = 0usize;
            block.insns.retain(|_| {
                let keep = !to_remove[k];
                k += 1;
                keep
            });
        }
    }

    if !cookie_slots.is_empty() {
        let mut read_slots = BTreeSet::new();
        for block in &zir.blocks {
            for insn in &block.insns {
                let is_store_dst = insn.op == Op::Store;
                for (slot_idx, inp) in insn.inputs.iter().enumerate() {
                    if inp.space == Space::Stack && !(is_store_dst && slot_idx == 0) {
                        read_slots.insert(inp.offset as i64);
                    }
                }
            }
        }
        let dead: BTreeSet<i64> = cookie_slots.difference(&read_slots).copied().collect();
        if !dead.is_empty() {
            for block in &mut zir.blocks {
                block.insns.retain(|insn| {
                    let is_dead_write = (insn.op == Op::Store
                        && insn.inputs.first().is_some_and(|v| {
                            v.space == Space::Stack && dead.contains(&(v.offset as i64))
                        }))
                        || (insn.output.as_ref().is_some_and(|o| {
                            o.space == Space::Stack && dead.contains(&(o.offset as i64))
                        }));
                    if is_dead_write {
                        stripped.insert(insn.address);
                        false
                    } else {
                        true
                    }
                });
            }
        }
    }
    stripped
}

pub(super) fn strip_stack_canary_epilogues(
    zir: &mut ZirFunction,
    analysis: &Analysis,
    ptr_bytes: u16,
    can_be_void: bool,
) -> (BTreeSet<u64>, bool) {
    let mut stripped = BTreeSet::new();
    let num_blocks = zir.blocks.len();
    if num_blocks < 2 {
        return (stripped, false);
    }

    let mut trap_blocks: BTreeSet<usize> = zir
        .blocks
        .iter()
        .filter(|b| {
            let first_call_idx = b
                .insns
                .iter()
                .position(|i| matches!(i.op, Op::Call | Op::CallInd | Op::CallOther));
            let first_call_is_canary = first_call_idx.is_some_and(|ci| {
                let i = &b.insns[ci];
                i.op == Op::Call
                    && i.inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .is_some_and(|v| {
                            analysis
                                .display_name(v.offset)
                                .or_else(|| analysis.function(v.offset).map(|f| f.name.as_str()))
                                .or_else(|| {
                                    analysis
                                        .layout
                                        .elf_got_imports
                                        .get(&v.offset)
                                        .map(String::as_str)
                                })
                                .is_some_and(is_stack_canary_symbol)
                                || is_msvc_security_check_cookie_target(analysis, v.offset)
                        })
                    && !b.insns[..ci].iter().any(|p| p.op == Op::Store)
            });
            b.id != zir.entry && !b.predecessors.is_empty() && first_call_is_canary
        })
        .map(|b| b.id)
        .collect();

    // Structural detection for static stripped binaries where `__stack_chk_fail_local` is unnamed.
    {
        let mut defs_all_struct: BTreeMap<SsaKey, &ZirInsn> = BTreeMap::new();
        for blk in &zir.blocks {
            for i in &blk.insns {
                if i.op == Op::Phi {
                    continue;
                }
                if let Some(o) = i.output.as_ref()
                    && o.is_ssa_trackable()
                    && o.version > 0
                {
                    defs_all_struct.insert((o.space, o.offset, o.version), i);
                }
            }
        }

        fn is_tls_canary_ptr<'a>(defs: &BTreeMap<SsaKey, &'a ZirInsn>, mut v: &'a VarNode) -> bool {
            for _ in 0..4 {
                if !v.is_ssa_trackable() || v.version == 0 {
                    return false;
                }
                let Some(&def) = defs.get(&(v.space, v.offset, v.version)) else {
                    return false;
                };
                match def.op {
                    Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                        let Some(first) = def.inputs.first() else {
                            return false;
                        };
                        v = first;
                    }
                    Op::Add if def.inputs.len() == 2 => {
                        let (a, b) = (&def.inputs[0], &def.inputs[1]);
                        let check = |reg: &VarNode, off: &VarNode| -> bool {
                            if reg.space != Space::Register || off.space != Space::Constant {
                                return false;
                            }
                            match reg.name.as_deref() {
                                Some("gs_base") => off.offset == 0x14,
                                Some("fs_base") => off.offset == 0x28,
                                _ => false,
                            }
                        };
                        return check(a, b) || check(b, a);
                    }
                    _ => return false,
                }
            }
            false
        }

        let is_structural_trap_block = |tid: usize| -> bool {
            if tid == zir.entry || tid >= num_blocks {
                return false;
            }
            let b = &zir.blocks[tid];
            if b.predecessors.is_empty() {
                return false;
            }
            let Some(ci) = b.insns.iter().position(|i| i.op == Op::Call) else {
                return false;
            };
            if b.insns[..ci].iter().any(|p| p.op == Op::Store) {
                return false;
            }
            // Must have no reachable `Op::Return` (noreturn sink). Allow deeper chains
            // so cold assertion blocks following a stripped canary trap don't bail early.
            let mut seen = BTreeSet::new();
            let mut stack = vec![tid];
            let mut steps = 0usize;
            while let Some(cur) = stack.pop() {
                if !seen.insert(cur) {
                    continue;
                }
                steps += 1;
                if steps > 24 || cur >= num_blocks {
                    return false;
                }
                if zir.blocks[cur].insns.iter().any(|i| i.op == Op::Return) {
                    return false;
                }
                for &succ in &zir.blocks[cur].successors {
                    stack.push(succ);
                }
            }
            true
        };

        fn is_frame_slot_ptr<'a>(defs: &BTreeMap<SsaKey, &'a ZirInsn>, mut v: &'a VarNode) -> bool {
            if v.space == Space::Stack && (v.offset as i64) < 0 {
                return true;
            }
            for _ in 0..4 {
                if !v.is_ssa_trackable() || v.version == 0 {
                    return false;
                }
                let Some(&def) = defs.get(&(v.space, v.offset, v.version)) else {
                    return false;
                };
                match def.op {
                    Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                        let Some(first) = def.inputs.first() else {
                            return false;
                        };
                        v = first;
                    }
                    Op::Add if def.inputs.len() == 2 => {
                        let (a, b) = (&def.inputs[0], &def.inputs[1]);
                        let check = |reg: &VarNode, off: &VarNode| -> bool {
                            reg.space == Space::Register
                                && off.space == Space::Constant
                                && matches!(
                                    reg.name.as_deref(),
                                    Some("esp" | "rsp" | "ebp" | "rbp")
                                )
                        };
                        return check(a, b) || check(b, a);
                    }
                    _ => return false,
                }
            }
            false
        }

        for bid in 0..num_blocks {
            let Some(cbranch) = zir.blocks[bid].insns.last().filter(|i| i.op == Op::CBranch) else {
                continue;
            };
            if zir.blocks[bid].successors.len() != 2 {
                continue;
            }
            let s0 = zir.blocks[bid].successors[0];
            let s1 = zir.blocks[bid].successors[1];
            if trap_blocks.contains(&s0) || trap_blocks.contains(&s1) {
                continue;
            }
            let Some(cond) = cbranch.inputs.first() else {
                continue;
            };
            let mut work = VecDeque::new();
            let mut seen_keys = BTreeSet::new();
            let mut saw_stack_slot = false;
            let mut tls_canary_loads = 0usize;
            if cond.is_ssa_trackable() && cond.version > 0 {
                work.push_back((cond.space, cond.offset, cond.version));
            }
            while let Some(k) = work.pop_front() {
                if !seen_keys.insert(k) || seen_keys.len() > 32 {
                    continue;
                }
                if let Some(&def) = defs_all_struct.get(&k) {
                    if def.op == Op::Load
                        && let Some(ptr) = def.inputs.first()
                    {
                        if is_frame_slot_ptr(&defs_all_struct, ptr) {
                            saw_stack_slot = true;
                        } else if is_tls_canary_ptr(&defs_all_struct, ptr) {
                            tls_canary_loads += 1;
                        }
                        continue;
                    }
                    for inp in &def.inputs {
                        if inp.space == Space::Stack && (inp.offset as i64) < 0 {
                            saw_stack_slot = true;
                        } else if inp.is_ssa_trackable() && inp.version > 0 {
                            work.push_back((inp.space, inp.offset, inp.version));
                        }
                    }
                }
            }
            if (saw_stack_slot && tls_canary_loads >= 1) || tls_canary_loads >= 2 {
                let t0 = is_structural_trap_block(s0);
                let t1 = is_structural_trap_block(s1);
                let found_trap = if t1 && !t0 {
                    Some(s1)
                } else if t0 && !t1 {
                    Some(s0)
                } else {
                    None
                };
                if let Some(tid) = found_trap {
                    trap_blocks.insert(tid);
                    // Also mark any other structural trap block calling the exact same canary helper.
                    if let Some(callee) = zir.blocks[tid]
                        .insns
                        .iter()
                        .find(|i| i.op == Op::Call)
                        .and_then(|i| i.inputs.first())
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset)
                    {
                        for other in 0..num_blocks {
                            if other != tid
                                && !trap_blocks.contains(&other)
                                && is_structural_trap_block(other)
                                && zir.blocks[other]
                                    .insns
                                    .iter()
                                    .find(|i| i.op == Op::Call)
                                    .and_then(|i| i.inputs.first())
                                    .is_some_and(|v| {
                                        v.space == Space::Constant && v.offset == callee
                                    })
                            {
                                trap_blocks.insert(other);
                            }
                        }
                    }
                }
            }
        }
    }

    if trap_blocks.is_empty() {
        return (stripped, false);
    }

    let mut canary_slots: BTreeSet<i64> = BTreeSet::new();
    let mut dead_canary_keys: BTreeSet<SsaKey> = BTreeSet::new();
    let mut disconnected: Vec<(usize, usize)> = Vec::new();
    let mut merged_pairs: Vec<(usize, usize)> = Vec::new();

    for bid in 0..num_blocks {
        let Some(cbranch) = zir.blocks[bid]
            .insns
            .last()
            .filter(|i| i.op == Op::CBranch)
            .cloned()
        else {
            continue;
        };
        if zir.blocks[bid].successors.len() != 2 {
            continue;
        }
        let s0 = zir.blocks[bid].successors[0];
        let s1 = zir.blocks[bid].successors[1];
        let (safe, trap) = if trap_blocks.contains(&s1) && !trap_blocks.contains(&s0) {
            (s0, s1)
        } else if trap_blocks.contains(&s0) && !trap_blocks.contains(&s1) {
            (s1, s0)
        } else {
            continue;
        };
        if safe == bid || safe >= num_blocks {
            continue;
        }

        // Collect canary stack offsets & compare chain across blocks before rewriting.
        if let Some(cond) = cbranch.inputs.first() {
            let mut work = VecDeque::new();
            let mut seen_keys = BTreeSet::new();
            if cond.is_ssa_trackable() && cond.version > 0 {
                work.push_back((cond.space, cond.offset, cond.version));
            }
            let defs_all: BTreeMap<SsaKey, (usize, &ZirInsn)> = zir
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(b_idx, blk)| {
                    blk.insns.iter().filter_map(move |i| {
                        if i.op == Op::Phi {
                            return None;
                        }
                        let o = i.output.as_ref()?;
                        (o.is_ssa_trackable() && o.version > 0)
                            .then_some(((o.space, o.offset, o.version), (b_idx, i)))
                    })
                })
                .collect();
            while let Some(k) = work.pop_front() {
                if !seen_keys.insert(k) {
                    continue;
                }
                if let Some(&(def_bid, def)) = defs_all.get(&k) {
                    if def_bid == bid {
                        stripped.insert(def.address);
                    }
                    for inp in &def.inputs {
                        if inp.space == Space::Stack && (inp.offset as i64) < 0 {
                            canary_slots.insert(inp.offset as i64);
                        } else if inp.is_ssa_trackable() && inp.version > 0 {
                            work.push_back((inp.space, inp.offset, inp.version));
                        }
                    }
                }
            }
            dead_canary_keys.extend(seen_keys);
        }
        stripped.insert(cbranch.address);

        let safe_addr = zir.blocks[safe].start_address;
        if let Some(last) = zir.blocks[bid].insns.last_mut() {
            last.op = Op::Branch;
            last.output = None;
            last.inputs = vec![VarNode::constant(safe_addr, ptr_bytes)];
            last.note = None;
        }
        zir.blocks[bid].successors = vec![safe];
        disconnected.push((bid, trap));
        if zir.blocks[safe].predecessors == [bid]
            && safe != zir.entry
            && zir.blocks[safe].successors.is_empty()
            && zir.blocks[safe]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Return)
        {
            merged_pairs.push((bid, safe));
        }
    }

    for (bid, trap) in disconnected {
        if let Some(pos) = zir.blocks[trap].predecessors.iter().position(|&p| p == bid) {
            zir.blocks[trap].predecessors.remove(pos);
            for insn in &mut zir.blocks[trap].insns {
                if insn.op != Op::Phi {
                    break;
                }
                if pos < insn.inputs.len() {
                    insn.inputs.remove(pos);
                }
                if insn.inputs.len() == 1 {
                    insn.op = Op::Copy;
                }
            }
        }
        if zir.blocks[trap].predecessors.is_empty() {
            for insn in &zir.blocks[trap].insns {
                stripped.insert(insn.address);
            }
            zir.blocks[trap].insns.clear();
            let old_succs = std::mem::take(&mut zir.blocks[trap].successors);
            for succ in old_succs {
                if succ < zir.blocks.len()
                    && let Some(ppos) = zir.blocks[succ]
                        .predecessors
                        .iter()
                        .position(|&p| p == trap)
                {
                    zir.blocks[succ].predecessors.remove(ppos);
                    for insn in &mut zir.blocks[succ].insns {
                        if insn.op != Op::Phi {
                            break;
                        }
                        if ppos < insn.inputs.len() {
                            insn.inputs.remove(ppos);
                        }
                        if insn.inputs.len() == 1 {
                            insn.op = Op::Copy;
                        }
                    }
                }
            }
        }
    }

    // Inline single-predecessor return suffix `safe` into `bid` so `cross_jump_revert`
    // can immediately fold multi-caller epilogues into clean `return ret;` statements.
    for (bid, safe) in merged_pairs {
        if zir.blocks[bid].successors != [safe] || zir.blocks[safe].predecessors != [bid] {
            continue;
        }
        if matches!(zir.blocks[bid].insns.last().map(|i| i.op), Some(Op::Branch)) {
            zir.blocks[bid].insns.pop();
        }
        let mut tail = std::mem::take(&mut zir.blocks[safe].insns);
        for insn in &mut tail {
            if insn.op == Op::Phi && insn.inputs.len() == 1 {
                insn.op = Op::Copy;
            }
        }
        zir.blocks[bid].insns.extend(tail);
        zir.blocks[bid].successors = std::mem::take(&mut zir.blocks[safe].successors);
        zir.blocks[safe].predecessors.clear();
    }

    fn prune_dead_canary_chain(
        zir: &mut ZirFunction,
        dead_canary_keys: &mut BTreeSet<SsaKey>,
        stripped: &mut BTreeSet<u64>,
    ) {
        if dead_canary_keys.is_empty() {
            return;
        }
        for _ in 0..16 {
            let mut use_counts: BTreeMap<SsaKey, usize> = BTreeMap::new();
            for block in &zir.blocks {
                for insn in &block.insns {
                    for inp in &insn.inputs {
                        if inp.is_ssa_trackable() && inp.version > 0 {
                            *use_counts
                                .entry((inp.space, inp.offset, inp.version))
                                .or_insert(0) += 1;
                        }
                    }
                }
            }
            let mut removed_any = false;
            let mut newly_dead: Vec<SsaKey> = Vec::new();
            for block in &mut zir.blocks {
                block.insns.retain(|insn| {
                    if matches!(
                        insn.op,
                        Op::Load
                            | Op::Copy
                            | Op::ZExt
                            | Op::SExt
                            | Op::Trunc
                            | Op::Add
                            | Op::Sub
                            | Op::Xor
                            | Op::Eq
                            | Op::Ne
                    ) && let Some(out) = insn.output.as_ref()
                        && out.is_ssa_trackable()
                        && out.version > 0
                    {
                        let key = (out.space, out.offset, out.version);
                        if dead_canary_keys.contains(&key)
                            && use_counts.get(&key).copied().unwrap_or(0) == 0
                        {
                            stripped.insert(insn.address);
                            for inp in &insn.inputs {
                                if inp.is_ssa_trackable() && inp.version > 0 {
                                    newly_dead.push((inp.space, inp.offset, inp.version));
                                }
                            }
                            removed_any = true;
                            return false;
                        }
                    }
                    true
                });
            }
            if !removed_any {
                break;
            }
            dead_canary_keys.extend(newly_dead);
        }
    }

    // Unlink `Op::Return` values that only carry the stripped stack-canary difference
    // (`sub/xor rax, fs:[0x28]` == 0 on the non-trapping path). Because `x86_flags` lowers
    // `jne` directly to `Op::Ne(slot, tls_guard)`, the `Sub`/`Xor` output itself may not be
    // reachable from `cbranch` — match any `Sub`/`Xor` whose two inputs are both already in
    // `dead_canary_keys` (the exact same canary slot + TLS guard pair).
    let mut canary_diff_keys: BTreeSet<SsaKey> = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if matches!(insn.op, Op::Sub | Op::Xor)
                && insn.inputs.len() == 2
                && let Some(out) = insn.output.as_ref()
                && out.is_ssa_trackable()
                && out.version > 0
            {
                let key = (out.space, out.offset, out.version);
                let both_inputs_canary = insn.inputs.iter().all(|inp| {
                    inp.is_ssa_trackable()
                        && inp.version > 0
                        && dead_canary_keys.contains(&(inp.space, inp.offset, inp.version))
                });
                if dead_canary_keys.contains(&key) || both_inputs_canary {
                    canary_diff_keys.insert(key);
                    dead_canary_keys.insert(key);
                }
            }
        }
    }
    let mut cleared_all_returns_to_void = false;
    if !canary_diff_keys.is_empty() {
        let mut saw_canary_ret = false;
        let mut saw_real_ret = false;
        for block in &zir.blocks {
            if block.predecessors.is_empty() && block.id != zir.entry {
                continue;
            }
            for insn in &block.insns {
                if insn.op == Op::Return
                    && let Some(rv) = insn.inputs.first()
                {
                    if rv.is_ssa_trackable()
                        && rv.version > 0
                        && canary_diff_keys.contains(&(rv.space, rv.offset, rv.version))
                    {
                        saw_canary_ret = true;
                    } else {
                        saw_real_ret = true;
                    }
                }
            }
        }
        if saw_canary_ret {
            let clear_to_void = can_be_void && !saw_real_ret;
            for block in &mut zir.blocks {
                for insn in &mut block.insns {
                    if insn.op == Op::Return
                        && let Some(rv) = insn.inputs.first()
                        && rv.is_ssa_trackable()
                        && rv.version > 0
                        && canary_diff_keys.contains(&(rv.space, rv.offset, rv.version))
                    {
                        if clear_to_void {
                            insn.inputs.clear();
                        } else {
                            let sz = rv.size;
                            insn.inputs[0] = VarNode::constant(0, sz);
                        }
                    }
                }
            }
            cleared_all_returns_to_void = clear_to_void;
        }
    }

    // Prune dead epilogue canary compares/loads BEFORE checking read_or_addr_slots
    // so the prologue canary stack slot becomes write-only.
    prune_dead_canary_chain(zir, &mut dead_canary_keys, &mut stripped);

    // Also detect prologue `gs:[0x14]` / `fs:[0x28]` saves into negative stack slots
    // whose epilogue check lost `frame.sp` (so `canary_slots` didn't capture them earlier).
    {
        let mut defs_post: BTreeMap<SsaKey, &ZirInsn> = BTreeMap::new();
        for blk in &zir.blocks {
            for insn in &blk.insns {
                if insn.op == Op::Phi {
                    continue;
                }
                if let Some(o) = insn.output.as_ref()
                    && o.is_ssa_trackable()
                    && o.version > 0
                {
                    defs_post.insert((o.space, o.offset, o.version), insn);
                }
            }
        }
        fn is_tls_load<'a>(
            defs_post: &BTreeMap<SsaKey, &'a ZirInsn>,
            mut cur: &'a VarNode,
        ) -> bool {
            for _ in 0..4 {
                if !cur.is_ssa_trackable() || cur.version == 0 {
                    return false;
                }
                let Some(&d) = defs_post.get(&(cur.space, cur.offset, cur.version)) else {
                    return false;
                };
                match d.op {
                    Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                        let Some(first) = d.inputs.first() else {
                            return false;
                        };
                        cur = first;
                    }
                    Op::Load => {
                        let Some(mut ptr) = d.inputs.first() else {
                            return false;
                        };
                        for _ in 0..4 {
                            if !ptr.is_ssa_trackable() || ptr.version == 0 {
                                return false;
                            }
                            let Some(&pd) = defs_post.get(&(ptr.space, ptr.offset, ptr.version))
                            else {
                                return false;
                            };
                            match pd.op {
                                Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => {
                                    let Some(first) = pd.inputs.first() else {
                                        return false;
                                    };
                                    ptr = first;
                                }
                                Op::Add if pd.inputs.len() == 2 => {
                                    let check = |reg: &VarNode, off: &VarNode| {
                                        reg.space == Space::Register
                                            && off.space == Space::Constant
                                            && matches!(
                                                (reg.name.as_deref(), off.offset),
                                                (Some("gs_base"), 0x14) | (Some("fs_base"), 0x28)
                                            )
                                    };
                                    return check(&pd.inputs[0], &pd.inputs[1])
                                        || check(&pd.inputs[1], &pd.inputs[0]);
                                }
                                _ => return false,
                            }
                        }
                        return false;
                    }
                    _ => return false,
                }
            }
            false
        }
        for blk in &zir.blocks {
            for insn in &blk.insns {
                if insn.op == Op::Store
                    && let [dst, val] = insn.inputs.as_slice()
                    && dst.space == Space::Stack
                    && (dst.offset as i64) < 0
                    && is_tls_load(&defs_post, val)
                {
                    canary_slots.insert(dst.offset as i64);
                }
            }
        }
    }

    // Eliminate dead write-only stack canary saves in entry/body blocks if no read remains.
    if !canary_slots.is_empty() {
        let mut read_or_addr_slots = BTreeSet::new();
        for block in &zir.blocks {
            for insn in &block.insns {
                let is_store_dst = insn.op == Op::Store;
                for (slot_idx, inp) in insn.inputs.iter().enumerate() {
                    if inp.space == Space::Stack
                        && (inp.offset as i64) < 0
                        && !(is_store_dst && slot_idx == 0)
                    {
                        read_or_addr_slots.insert(inp.offset as i64);
                    }
                }
            }
        }
        let dead_slots: BTreeSet<i64> = canary_slots
            .difference(&read_or_addr_slots)
            .copied()
            .collect();
        if !dead_slots.is_empty() {
            for block in &mut zir.blocks {
                block.insns.retain(|insn| {
                    let is_dead_store = insn.op == Op::Store
                        && insn.inputs.first().is_some_and(|dst| {
                            dst.space == Space::Stack && dead_slots.contains(&(dst.offset as i64))
                        });
                    let is_dead_direct_write = insn.output.as_ref().is_some_and(|o| {
                        o.space == Space::Stack && dead_slots.contains(&(o.offset as i64))
                    });
                    if is_dead_store || is_dead_direct_write {
                        for inp in &insn.inputs {
                            if inp.is_ssa_trackable() && inp.version > 0 {
                                dead_canary_keys.insert((inp.space, inp.offset, inp.version));
                            }
                        }
                        stripped.insert(insn.address);
                        return false;
                    }
                    true
                });
            }
        }
    }

    // Prune prologue canary GOT/guard load chains made dead by removing dead_slots writes.
    prune_dead_canary_chain(zir, &mut dead_canary_keys, &mut stripped);

    (stripped, cleared_all_returns_to_void)
}

pub(super) fn find_natural_loops(zir: &ZirFunction, dom: &DomTree) -> BTreeMap<usize, NaturalLoop> {
    let mut loops: BTreeMap<usize, NaturalLoop> = BTreeMap::new();
    for latch_block in &zir.blocks {
        for &header in &latch_block.successors {
            if header == latch_block.id || !dom.dominates(header, latch_block.id) {
                continue;
            }
            let mut body = BTreeSet::from([header]);
            let mut work = VecDeque::from([latch_block.id]);
            while let Some(node) = work.pop_front() {
                if body.insert(node)
                    && let Some(blk) = zir.blocks.get(node)
                {
                    for &pred in &blk.predecessors {
                        if !body.contains(&pred) {
                            work.push_back(pred);
                        }
                    }
                }
            }
            if let Some(existing) = loops.get_mut(&header) {
                existing.body.extend(body);
            } else {
                loops.insert(
                    header,
                    NaturalLoop {
                        header,
                        body,
                        exit: None,
                    },
                );
            }
        }
    }
    for lp in loops.values_mut() {
        let direct_exit = zir.blocks[lp.header]
            .successors
            .iter()
            .copied()
            .find(|s| !lp.body.contains(s));
        if let Some(ex) = direct_exit {
            lp.exit = Some(ex);
            continue;
        }
        let mut exit_scores: BTreeMap<usize, (bool, usize)> = BTreeMap::new();
        for &b in &lp.body {
            for &s in &zir.blocks[b].successors {
                if !lp.body.contains(&s) {
                    let is_ret = zir.blocks[s]
                        .insns
                        .last()
                        .is_some_and(|i| i.op == Op::Return)
                        && zir.blocks[s].successors.is_empty();
                    let entry = exit_scores.entry(s).or_insert((!is_ret, 0));
                    entry.1 += 1;
                }
            }
        }
        lp.exit = exit_scores
            .into_iter()
            .max_by_key(|&(s, (non_ret, cnt))| (non_ret, cnt, std::cmp::Reverse(s)))
            .map(|(s, _)| s);
    }
    loops
}

pub(super) fn is_pure_foldable(op: Op) -> bool {
    matches!(
        op,
        Op::Copy
            | Op::Load
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::UMulH
            | Op::SMulH
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
            | Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::IntToFloat
            | Op::FloatToInt
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Not
            | Op::Neg
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::ZExt
            | Op::SExt
            | Op::Trunc
            | Op::Eq
            | Op::Ne
            | Op::ULt
            | Op::ULe
            | Op::SLt
            | Op::SLe
            | Op::Select
            | Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Vector(_)
    )
}

pub(super) fn zero_extended_word_writes(zir: &ZirFunction) -> BTreeSet<SsaKey> {
    use zeus_core::arch::Architecture;
    let is_gpr = |reg: &str| match zir.architecture {
        Architecture::Arm64 => {
            reg == "sp"
                || reg
                    .strip_prefix('x')
                    .is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n <= 30))
        }
        Architecture::X86_64 => zeus_arch::x86::operand_width(reg) == Some(64),
        _ => false,
    };
    let mut widths = BTreeMap::<SsaKey, u16>::new();
    for insn in zir.blocks.iter().flat_map(|block| &block.insns) {
        if let Some(output) = &insn.output
            && output.space == Space::Register
            && output.version > 0
            && output.name.as_deref().is_some_and(is_gpr)
        {
            let key = (output.space, output.offset, output.version);
            let width = widths.entry(key).or_default();
            *width = (*width).max(output.size);
        }
    }
    // Promote SSA Phi/Copy destinations to 64-bit when any incoming non-constant arm is 64-bit
    // (prevents spurious `(uint32_t)` truncation inside 64-bit loops seeded with e.g. `mov w0, #1`).
    loop {
        let mut changed = false;
        for insn in zir.blocks.iter().flat_map(|block| &block.insns) {
            if !matches!(insn.op, Op::Phi | Op::Copy) {
                continue;
            }
            let Some(output) = &insn.output else {
                continue;
            };
            if output.space != Space::Register || output.version == 0 {
                continue;
            }
            let out_key = (output.space, output.offset, output.version);
            if widths.get(&out_key).copied().unwrap_or(0) >= 8 {
                continue;
            }
            let any_wide_arm = insn.inputs.iter().any(|inp| {
                inp.space != Space::Constant
                    && inp.version > 0
                    && widths
                        .get(&(inp.space, inp.offset, inp.version))
                        .copied()
                        .unwrap_or(inp.size)
                        >= 8
            });
            if any_wide_arm {
                widths.insert(out_key, 8);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    widths
        .into_iter()
        .filter_map(|(key, width)| (width == 4).then_some(key))
        .collect()
}

#[derive(Clone)]
pub(super) struct ScaledIndex {
    pub(super) value: String,
    pub(super) stride: u64,
}

#[derive(Clone)]
pub(super) enum FoldExpr {
    Text(String),
    FieldBase {
        param: String,
        offset: u64,
        index: Option<ScaledIndex>,
        raw: String,
    },
    Scaled {
        index: ScaledIndex,
        offset: i64,
        raw: String,
    },
    StackSlot {
        name: String,
        is_array: bool,
    },
    GlobalAddr {
        addr: u64,
        name: String,
        offset: i64,
        index: Option<ScaledIndex>,
        raw: String,
    },
}

impl FoldExpr {
    pub(super) fn as_value_str(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::FieldBase { raw, .. }
            | Self::Scaled { raw, .. }
            | Self::GlobalAddr { raw, .. } => raw.clone(),
            Self::StackSlot { name, is_array } => {
                if *is_array {
                    name.clone()
                } else {
                    format!("&{name}")
                }
            }
        }
    }

    pub(super) fn as_ptr_str(&self) -> &str {
        match self {
            Self::Text(s) => s,
            Self::FieldBase { raw, .. }
            | Self::Scaled { raw, .. }
            | Self::GlobalAddr { raw, .. } => raw,
            Self::StackSlot { name, .. } => name,
        }
    }
}

#[derive(Clone)]
pub(super) struct FoldedValue {
    pub(super) display: FoldExpr,
    pub(super) expression: ExprId,
    pub(super) predicate: Option<Predicate>,
}

pub(super) struct FoldedDefinition {
    pub(super) instruction: usize,
    pub(super) single_use: bool,
    pub(super) memory_epoch: Option<usize>,
    pub(super) call_seq: Option<usize>,
    pub(super) registers: BTreeSet<String>,
    pub(super) value: FoldedValue,
}

impl FoldedValue {
    pub(super) fn as_value_str(&self) -> String {
        self.display.as_value_str()
    }
}

pub(super) type FoldedInputs = BTreeMap<(usize, usize), FoldedValue>;

/// Computes reachable reverse-postorder (`rpo_order`, `rpo_pos`) and immediate
/// post-dominator (`ipdom`) via iterative Cooper-Harvey-Kennedy on the reverse CFG.
pub(super) fn compute_rpo_and_ipdom(
    zir: &ZirFunction,
) -> (Vec<usize>, Vec<usize>, Vec<Option<usize>>) {
    let n = zir.blocks.len();
    let mut rpo_pos = vec![usize::MAX; n];
    if n == 0 || zir.entry >= n {
        return (Vec::new(), rpo_pos, vec![None; n]);
    }
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut stack: Vec<(usize, usize)> = vec![(zir.entry, 0)];
    visited[zir.entry] = true;
    while let Some((u, next_idx)) = stack.pop() {
        let succs = &zir.blocks[u].successors;
        if next_idx < succs.len() {
            let v = succs[next_idx];
            stack.push((u, next_idx + 1));
            if v < n && !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u);
        }
    }
    postorder.reverse();
    let rpo_order = postorder;
    for (pos, &b) in rpo_order.iter().enumerate() {
        rpo_pos[b] = pos;
    }

    let mut ipdom = vec![None; n];
    let mut exit_nodes: Vec<usize> = rpo_order
        .iter()
        .copied()
        .filter(|&b| {
            zir.blocks[b].successors.is_empty()
                || zir.blocks[b]
                    .successors
                    .iter()
                    .all(|&s| s >= n || rpo_pos[s] == usize::MAX)
        })
        .collect();

    let sentinel = n;
    let mut rev_visited = vec![false; n + 1];
    let mut rev_post = Vec::with_capacity(rpo_order.len() + 1);
    let run_rev_dfs = |roots: &[usize], rev_visited: &mut [bool], rev_post: &mut Vec<usize>| {
        let mut rev_stack: Vec<(usize, usize)> = Vec::new();
        for &r in roots {
            if r < n && !rev_visited[r] {
                rev_visited[r] = true;
                rev_stack.push((r, 0));
            }
        }
        while let Some((u, next_idx)) = rev_stack.pop() {
            let preds = &zir.blocks[u].predecessors;
            if next_idx < preds.len() {
                let v = preds[next_idx];
                rev_stack.push((u, next_idx + 1));
                if v < n && rpo_pos[v] != usize::MAX && !rev_visited[v] {
                    rev_visited[v] = true;
                    rev_stack.push((v, 0));
                }
            } else {
                rev_post.push(u);
            }
        }
    };
    rev_visited[sentinel] = true;
    run_rev_dfs(&exit_nodes, &mut rev_visited, &mut rev_post);
    // Connect any sink SCCs (e.g., infinite loops without return) in reverse RPO order
    // so every reachable block receives a post-dominator.
    for &b in rpo_order.iter().rev() {
        if !rev_visited[b] {
            exit_nodes.push(b);
            run_rev_dfs(&[b], &mut rev_visited, &mut rev_post);
        }
    }
    rev_post.push(sentinel);
    if exit_nodes.is_empty() {
        return (rpo_order, rpo_pos, ipdom);
    }
    rev_post.reverse();
    let mut rev_pos = vec![usize::MAX; n + 1];
    for (pos, &b) in rev_post.iter().enumerate() {
        rev_pos[b] = pos;
    }

    let mut is_exit_block = vec![false; n];
    for &b in &exit_nodes {
        is_exit_block[b] = true;
    }
    let mut idom_rev: Vec<Option<usize>> = vec![None; n + 1];
    idom_rev[sentinel] = Some(sentinel);
    for _ in 0..64 {
        let mut changed = false;
        for &b in &rev_post {
            if b == sentinel {
                continue;
            }
            let is_exit = is_exit_block[b];
            let mut new_idom: Option<usize> = if is_exit { Some(sentinel) } else { None };
            for &succ in &zir.blocks[b].successors {
                if succ >= n || rev_pos[succ] == usize::MAX || idom_rev[succ].is_none() {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => succ,
                    Some(cur) => {
                        let mut f1 = succ;
                        let mut f2 = cur;
                        let mut steps = 0usize;
                        while f1 != f2 && steps < n + 2 {
                            steps += 1;
                            while rev_pos[f1] > rev_pos[f2] {
                                let Some(parent) = idom_rev[f1] else { break };
                                if parent == f1 {
                                    break;
                                }
                                f1 = parent;
                            }
                            while rev_pos[f2] > rev_pos[f1] {
                                let Some(parent) = idom_rev[f2] else { break };
                                if parent == f2 {
                                    break;
                                }
                                f2 = parent;
                            }
                            if f1 != f2 && rev_pos[f1] == rev_pos[f2] {
                                break;
                            }
                        }
                        if f1 == f2 { f1 } else { cur }
                    }
                });
            }
            if new_idom != idom_rev[b] {
                idom_rev[b] = new_idom;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for b in 0..n {
        ipdom[b] = idom_rev[b].filter(|&p| p < n);
    }
    (rpo_order, rpo_pos, ipdom)
}
