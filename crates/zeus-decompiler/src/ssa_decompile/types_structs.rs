use super::*;

pub(super) fn is_simple_c_atom_ssa(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

pub(crate) fn wrap_cast_atom_ssa(s: &str) -> String {
    let inner = strip_outer_parens(s).trim();
    if is_simple_c_atom_ssa(inner) || (inner.starts_with('"') && inner.ends_with('"')) {
        inner.to_owned()
    } else {
        format!("({inner})")
    }
}

pub(super) fn split_whole_ptr_cast(s: &str) -> Option<(String, &str)> {
    let cast = extract_leading_ptr_cast(s)?;
    if is_fn_ptr_c_type(&cast) {
        return None;
    }
    let t = s.trim_start();
    let mut depth = 0usize;
    let mut close_idx = None;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = close_idx?;
    let rest = t[end + 1..].trim();
    if rest.is_empty() || rest == "()" || rest.starts_with('*') {
        return None;
    }
    if is_simple_c_atom_ssa(rest)
        || rest
            .strip_prefix('&')
            .map(str::trim_start)
            .is_some_and(is_simple_c_atom_ssa)
    {
        return Some((cast, rest));
    }
    if rest.starts_with('(') {
        let mut d = 0usize;
        for (i, ch) in rest.char_indices() {
            match ch {
                '(' => d += 1,
                ')' => {
                    d = d.saturating_sub(1);
                    if d == 0 {
                        if i + 1 == rest.len() {
                            return Some((cast, rest));
                        }
                        if rest[..=i].trim() == "(uintptr_t)" {
                            let tail = rest[i + 1..].trim();
                            if is_simple_c_atom_ssa(tail) || tail.starts_with('(') {
                                return Some((cast, rest));
                            }
                        }
                        return None;
                    }
                }
                _ => {}
            }
        }
    }
    None
}

pub(super) fn split_whole_fn_ptr_cast(s: &str) -> Option<(String, &str)> {
    let cast = extract_leading_ptr_cast(s)?;
    if !is_fn_ptr_c_type(&cast) {
        return None;
    }
    let t = s.trim_start();
    let mut depth = 0usize;
    let mut close_idx = None;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = close_idx?;
    let rest = t[end + 1..].trim();
    if rest.is_empty() || rest == "()" {
        return None;
    }
    Some((cast, rest))
}

pub(super) fn format_ptr_deref(raw: &str, bits: u32) -> String {
    let mut inner = strip_outer_parens(raw).trim();
    if let Some(("uintptr_t", rest)) = split_whole_scalar_cast(inner) {
        let rest_inner = strip_outer_parens(rest.trim()).trim();
        if rest_inner.starts_with('&') || split_whole_ptr_cast(rest_inner).is_some() {
            inner = rest_inner;
        }
    }
    let ty = match bits {
        8 => "uint8_t",
        16 => "uint16_t",
        32 => "uint32_t",
        128 => "unsigned __int128",
        _ => "uint64_t",
    };
    let expected_ptr = format!("{ty} *");
    if let Some((cast, rest)) = split_whole_ptr_cast(inner)
        && !is_fn_ptr_c_type(&cast)
    {
        if normalize_c_type(&cast) == expected_ptr {
            return format!("*{}", wrap_cast_atom_ssa(inner));
        }
        inner = rest;
    }
    if is_simple_c_atom_ssa(inner) {
        format!("*({ty} *){inner}")
    } else {
        format!("*({ty} *)({inner})")
    }
}

pub(super) fn push_arena_expr(
    arena: &mut Vec<HirExpression>,
    address: u64,
    ty: TypeFact,
    kind: ExpressionKind,
) -> ExprId {
    let id = arena.len();
    arena.push(HirExpression {
        address,
        ty,
        kind,
        format_override: None,
    });
    id
}

pub(super) fn push_expression(
    arena: &RefCell<Vec<HirExpression>>,
    address: u64,
    ty: TypeFact,
    kind: ExpressionKind,
) -> ExprId {
    push_arena_expr(&mut arena.borrow_mut(), address, ty, kind)
}

pub(super) fn literal_copy(expressions: &[HirExpression], mut id: ExprId) -> Option<u64> {
    for _ in 0..16 {
        match &expressions.get(id)?.kind {
            ExpressionKind::Constant { value } => return Some(*value),
            ExpressionKind::Operation {
                op: Op::Copy,
                operands,
                note: None,
            } => {
                let [operand] = operands.as_slice() else {
                    return None;
                };
                id = *operand;
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn is_boolean_folded_value(expressions: &[HirExpression], value: &FoldedValue) -> bool {
    if value.predicate.is_some() {
        return true;
    }
    let Some(expr) = expressions.get(value.expression) else {
        return false;
    };
    if expr.ty == TypeFact::Concrete(TypeKind::Bool) {
        return true;
    }
    matches!(
        expr.kind,
        ExpressionKind::LogicalNot { .. }
            | ExpressionKind::LogicalAnd { .. }
            | ExpressionKind::LogicalOr { .. }
            | ExpressionKind::Operation {
                op: Op::Eq
                    | Op::Ne
                    | Op::ULt
                    | Op::ULe
                    | Op::SLt
                    | Op::SLe
                    | Op::FCmp
                    | Op::Arm64Condition(_)
                    | Op::X86Condition(_)
                    | Op::UAddCarry,
                ..
            }
    )
}

pub(super) fn invert_predicate(
    arena: &mut Vec<HirExpression>,
    address: u64,
    mut test: Predicate,
) -> Predicate {
    if let Some(tree) = test.tree.take() {
        let (is_or_out, children) = match tree {
            PredicateTree::And(children) => (true, children),
            PredicateTree::Or(children) => (false, children),
        };
        let mut inverted = Vec::new();
        for child in children {
            let inv = invert_predicate(arena, address, child);
            match &inv.tree {
                Some(PredicateTree::Or(sub)) if is_or_out => inverted.extend(sub.iter().cloned()),
                Some(PredicateTree::And(sub)) if !is_or_out => inverted.extend(sub.iter().cloned()),
                _ => inverted.push(inv),
            }
        }
        let expression = push_arena_expr(
            arena,
            address,
            TypeFact::Concrete(TypeKind::Bool),
            ExpressionKind::LogicalNot {
                operand: test.expression,
            },
        );
        return Predicate {
            expression,
            comparison: None,
            tree: Some(if is_or_out {
                PredicateTree::Or(inverted)
            } else {
                PredicateTree::And(inverted)
            }),
        };
    }
    if let Some(comparison) = &mut test.comparison {
        comparison.symbol = invert_cmp_sym(comparison.symbol);
    }
    test.expression = push_arena_expr(
        arena,
        address,
        TypeFact::Concrete(TypeKind::Bool),
        ExpressionKind::LogicalNot {
            operand: test.expression,
        },
    );
    test
}

pub(super) fn build_typed_pointer_elems(
    zir: &ZirFunction,
    inferred_types: &FunctionTypes,
    param_map: &BTreeMap<String, String>,
    ssa_names: &BTreeMap<SsaKey, String>,
) -> BTreeMap<String, (u16, bool)> {
    let mut map: BTreeMap<String, (u16, bool)> = BTreeMap::new();
    for (k, hint) in &inferred_types.pointer_elements {
        map.insert(k.clone(), (hint.bytes, hint.is_array));
        if let Some(pname) = param_map.get(k) {
            map.insert(pname.clone(), (hint.bytes, hint.is_array));
        }
    }
    let ptr_bytes = u16::from(zir.architecture.bits() / 8).max(4);
    let resolve_name = |v: &VarNode| -> Option<String> {
        if v.is_ssa_trackable()
            && v.version > 0
            && let Some(n) = ssa_names.get(&(v.space, v.offset, v.version))
        {
            return Some(n.clone());
        }
        if v.space == Space::Register
            && v.version == 0
            && let Some(reg) = &v.name
        {
            if let Some(p) = param_map.get(reg) {
                return Some(p.clone());
            }
            return Some(reg.clone());
        }
        None
    };
    for _ in 0..4 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if out.size != ptr_bytes || !out.is_ssa_trackable() || out.version == 0 {
                    continue;
                }
                let Some(out_name) = resolve_name(out) else {
                    continue;
                };
                if map.contains_key(&out_name) {
                    continue;
                }
                match insn.op {
                    Op::Copy | Op::Phi => {
                        for inp in &insn.inputs {
                            if inp.size == ptr_bytes
                                && let Some(in_name) = resolve_name(inp)
                                && let Some(&(bytes, _)) = map.get(&in_name)
                            {
                                map.insert(out_name.clone(), (bytes, true));
                                changed = true;
                                break;
                            }
                        }
                    }
                    Op::Add | Op::Sub
                        if insn.inputs.len() >= 2
                            && insn.inputs[0].size == ptr_bytes
                            && insn.inputs[1].space == Space::Constant =>
                    {
                        if let Some(in_name) = resolve_name(&insn.inputs[0])
                            && let Some(&(bytes, _)) = map.get(&in_name)
                            && insn.inputs[1].offset % u64::from(bytes) == 0
                        {
                            map.insert(out_name, (bytes, true));
                            changed = true;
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
    map
}

#[allow(clippy::too_many_arguments)]
pub(super) fn propagate_struct_metadata(
    zir: &ZirFunction,
    param_map: &BTreeMap<String, String>,
    ssa_names: &BTreeMap<SsaKey, String>,
    library: &TypeLibrary,
    ptr_bytes: u64,
    local_structs: &mut BTreeMap<String, BTreeMap<u64, String>>,
    union_fields: &mut BTreeMap<String, BTreeMap<(u64, u16), String>>,
    array_structs: &mut BTreeMap<String, crate::aggregates::ArrayStructLayout>,
    var_pointee_types: &mut BTreeMap<String, TypeKind>,
    var_pointer_bias: &mut BTreeMap<String, u64>,
) {
    let arch_ptr_bytes = u16::from(zir.architecture.bits() / 8).max(4);
    let resolve_name = |v: &VarNode| -> Option<String> {
        if v.is_ssa_trackable()
            && v.version > 0
            && let Some(n) = ssa_names.get(&(v.space, v.offset, v.version))
        {
            return Some(n.clone());
        }
        if v.space == Space::Register
            && v.version == 0
            && let Some(reg) = &v.name
        {
            if let Some(p) = param_map.get(reg) {
                return Some(p.clone());
            }
            return Some(reg.clone());
        }
        None
    };
    let is_aggregate_pointee = |ty: &TypeKind| {
        matches!(
            library.resolve_alias(ty),
            Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
        )
    };
    let has_agg_meta = |name: &str,
                        local_structs: &BTreeMap<String, BTreeMap<u64, String>>,
                        var_pointee_types: &BTreeMap<String, TypeKind>| {
        local_structs.contains_key(name)
            || var_pointee_types
                .get(name)
                .is_some_and(is_aggregate_pointee)
    };
    let copy_metadata =
        |from: &str,
         to: &str,
         local_structs: &mut BTreeMap<String, BTreeMap<u64, String>>,
         union_fields: &mut BTreeMap<String, BTreeMap<(u64, u16), String>>,
         array_structs: &mut BTreeMap<String, crate::aggregates::ArrayStructLayout>,
         var_pointee_types: &mut BTreeMap<String, TypeKind>|
         -> bool {
            let mut did = false;
            let to_had_struct = local_structs.contains_key(to);
            if !to_had_struct && let Some(v) = local_structs.get(from).cloned() {
                local_structs.insert(to.to_owned(), v);
                did = true;
            }
            if !to_had_struct
                && !union_fields.contains_key(to)
                && let Some(v) = union_fields.get(from).cloned()
            {
                union_fields.insert(to.to_owned(), v);
                did = true;
            }
            if !to_had_struct
                && !array_structs.contains_key(to)
                && let Some(v) = array_structs.get(from).cloned()
            {
                array_structs.insert(to.to_owned(), v);
                did = true;
            }
            if let Some(v) = var_pointee_types.get(from).cloned() {
                let replace_primitive = is_aggregate_pointee(&v)
                    && !var_pointee_types.get(to).is_some_and(is_aggregate_pointee);
                if !var_pointee_types.contains_key(to) || replace_primitive {
                    var_pointee_types.insert(to.to_owned(), v);
                    did = true;
                }
            }
            did
        };
    let mut bias_conflicts: BTreeSet<String> = BTreeSet::new();
    let mut ssa_defs: HashMap<SsaKey, &ZirInsn> = HashMap::new();
    for b in &zir.blocks {
        for insn in &b.insns {
            if let Some(out) = insn.output.as_ref()
                && out.is_ssa_trackable()
                && out.version > 0
            {
                ssa_defs.insert((out.space, out.offset, out.version), insn);
            }
        }
    }
    let resolve_name_through_temps = |start: &VarNode| -> Option<String> {
        let mut v = start;
        for _ in 0..4 {
            if let Some(n) = resolve_name(v) {
                return Some(n);
            }
            if v.is_ssa_trackable()
                && v.version > 0
                && let Some(def) = ssa_defs.get(&(v.space, v.offset, v.version))
                && def.op == Op::Copy
                && def.inputs.len() == 1
            {
                v = &def.inputs[0];
            } else {
                break;
            }
        }
        None
    };
    let resolve_load_addr = |addr_node: &VarNode| -> Option<(String, u64)> {
        if let Some(name) = resolve_name_through_temps(addr_node) {
            return Some((name, 0));
        }
        if addr_node.is_ssa_trackable()
            && addr_node.version > 0
            && let Some(def) = ssa_defs.get(&(addr_node.space, addr_node.offset, addr_node.version))
            && def.op == Op::Add
            && def.inputs.len() >= 2
            && def.inputs[1].space == Space::Constant
            && let Some(base_name) = resolve_name_through_temps(&def.inputs[0])
        {
            return Some((base_name, def.inputs[1].offset));
        }
        None
    };
    let propagate_bias = |to: &str,
                          target_bias: u64,
                          had_prior_meta: bool,
                          var_pointer_bias: &mut BTreeMap<String, u64>,
                          bias_conflicts: &mut BTreeSet<String>|
     -> bool {
        if bias_conflicts.contains(to) {
            return false;
        }
        let prev = var_pointer_bias.get(to).copied().unwrap_or(0);
        if had_prior_meta && prev != target_bias {
            bias_conflicts.insert(to.to_owned());
            var_pointer_bias.remove(to);
            return true;
        }
        if target_bias > 0 && prev != target_bias {
            var_pointer_bias.insert(to.to_owned(), target_bias);
            return true;
        }
        false
    };
    for _ in 0..4 {
        let mut changed = false;
        for block in &zir.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                if out.size != arch_ptr_bytes || !out.is_ssa_trackable() || out.version == 0 {
                    continue;
                }
                let Some(out_name) = resolve_name(out) else {
                    continue;
                };
                match insn.op {
                    Op::Copy | Op::Phi | Op::Select => {
                        let skip = usize::from(insn.op == Op::Select);
                        for inp in insn.inputs.iter().skip(skip) {
                            if inp.size == arch_ptr_bytes
                                && let Some(in_name) = resolve_name_through_temps(inp)
                                && in_name != out_name
                            {
                                let had_prior_meta =
                                    has_agg_meta(&out_name, local_structs, var_pointee_types);
                                let has_in_meta =
                                    has_agg_meta(&in_name, local_structs, var_pointee_types);
                                changed |= copy_metadata(
                                    &in_name,
                                    &out_name,
                                    local_structs,
                                    union_fields,
                                    array_structs,
                                    var_pointee_types,
                                );
                                if has_in_meta {
                                    let in_bias =
                                        var_pointer_bias.get(&in_name).copied().unwrap_or(0);
                                    changed |= propagate_bias(
                                        &out_name,
                                        in_bias,
                                        had_prior_meta,
                                        var_pointer_bias,
                                        &mut bias_conflicts,
                                    );
                                }
                            }
                        }
                    }
                    Op::Load if insn.inputs.len() == 1 => {
                        if !has_agg_meta(&out_name, local_structs, var_pointee_types)
                            && let Some((base_name, rel_off)) = resolve_load_addr(&insn.inputs[0])
                            && let Some(base_pt) = var_pointee_types.get(&base_name).cloned()
                            && let Some(resolved_base) = library.resolve_alias(&base_pt)
                            && let Ok(layout) = compute_layout(resolved_base, library, ptr_bytes)
                            && let TypeKind::Struct { fields, .. } = resolved_base
                        {
                            let bias = var_pointer_bias.get(&base_name).copied().unwrap_or(0);
                            let total_off = rel_off.saturating_add(bias);
                            for (field, fl) in fields.iter().zip(layout.fields) {
                                if fl.offset == total_off
                                    && let TypeKind::Pointer(inner_pt) = &field.ty
                                {
                                    var_pointee_types.insert(out_name.clone(), *inner_pt.clone());
                                    if is_aggregate_pointee(inner_pt)
                                        && let Some(rendered) = render_type_name(inner_pt)
                                        && let Some(sub_fields) = struct_fields_from_c_type_str(
                                            &format!("{rendered} *"),
                                            Some(library),
                                            ptr_bytes,
                                        )
                                    {
                                        local_structs.insert(out_name.clone(), sub_fields);
                                    }
                                    changed = true;
                                    break;
                                }
                            }
                        }
                    }
                    Op::Add | Op::Sub
                        if insn.inputs.len() >= 2
                            && insn.inputs[0].size == arch_ptr_bytes
                            && insn.inputs[1].space == Space::Constant =>
                    {
                        if let Some(in_name) = resolve_name(&insn.inputs[0])
                            && in_name != out_name
                        {
                            let delta = insn.inputs[1].offset;
                            let aligned_stride =
                                array_structs.get(&in_name).map(|a| a.stride).or_else(|| {
                                    var_pointee_types
                                        .get(&in_name)
                                        .and_then(|pt| compute_layout(pt, library, ptr_bytes).ok())
                                        .map(|l| l.size)
                                });
                            if let Some(stride) = aligned_stride
                                && stride > 0
                                && delta > 0
                                && delta % stride == 0
                            {
                                let had_prior_meta =
                                    has_agg_meta(&out_name, local_structs, var_pointee_types);
                                changed |= copy_metadata(
                                    &in_name,
                                    &out_name,
                                    local_structs,
                                    union_fields,
                                    array_structs,
                                    var_pointee_types,
                                );
                                let in_bias = var_pointer_bias.get(&in_name).copied().unwrap_or(0);
                                changed |= propagate_bias(
                                    &out_name,
                                    in_bias,
                                    had_prior_meta,
                                    var_pointer_bias,
                                    &mut bias_conflicts,
                                );
                            } else if insn.op == Op::Add
                                && let Some(stride) = aligned_stride
                                && delta > 0
                                && delta < stride
                                && var_pointer_bias.get(&in_name).copied().unwrap_or(0) == 0
                                && var_pointee_types.get(&in_name).is_some_and(|pt| {
                                    matches!(
                                        library.resolve_alias(pt),
                                        Some(TypeKind::Struct { .. } | TypeKind::Union { .. })
                                    )
                                })
                            {
                                let had_prior_meta =
                                    has_agg_meta(&out_name, local_structs, var_pointee_types);
                                if !bias_conflicts.contains(&out_name) {
                                    changed |= copy_metadata(
                                        &in_name,
                                        &out_name,
                                        local_structs,
                                        union_fields,
                                        array_structs,
                                        var_pointee_types,
                                    );
                                    changed |= propagate_bias(
                                        &out_name,
                                        delta,
                                        had_prior_meta,
                                        var_pointer_bias,
                                        &mut bias_conflicts,
                                    );
                                    if bias_conflicts.contains(&out_name) {
                                        var_pointee_types.remove(&out_name);
                                        local_structs.remove(&out_name);
                                    }
                                }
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
}

#[allow(clippy::too_many_arguments)]
pub(super) fn propagate_copy_phi_struct_local_types(
    zir: &ZirFunction,
    param_decls: &[(String, String)],
    param_map: &BTreeMap<String, String>,
    ssa_names: &BTreeMap<SsaKey, String>,
    inferred_params: &[crate::hir::HirParameter],
    stack_buffer_names: &BTreeSet<String>,
    int_only_vars: &BTreeSet<String>,
    var_pointer_bias: &BTreeMap<String, u64>,
    struct_field_types: &BTreeMap<(String, String), String>,
    typed_pointer_elems: &mut BTreeMap<String, (u16, bool)>,
    local_structs: &mut BTreeMap<String, BTreeMap<u64, String>>,
    union_fields: &mut BTreeMap<String, BTreeMap<(u64, u16), String>>,
    array_structs: &mut BTreeMap<String, crate::aggregates::ArrayStructLayout>,
    fixed_struct_arrays: &mut BTreeMap<String, Vec<(u64, u64, usize, String)>>,
    var_pointee_types: &mut BTreeMap<String, TypeKind>,
    raw_local_vars: &mut [crate::LocalVarInfo],
) {
    let is_struct_ptr_ty = |ty: &str| {
        let t = ty.trim();
        (t.contains("struct ") || t.contains("union ")) && t.contains('*')
    };
    let strip_const_ptr = |ty: &str| -> String {
        normalize_c_type(ty)
            .trim_start()
            .trim_start_matches("const ")
            .trim()
            .to_owned()
    };
    let mut ssa_defs: HashMap<SsaKey, &ZirInsn> = HashMap::new();
    for b in &zir.blocks {
        for insn in &b.insns {
            if let Some(out) = insn.output.as_ref()
                && out.is_ssa_trackable()
                && out.version > 0
            {
                ssa_defs.insert((out.space, out.offset, out.version), insn);
            }
        }
    }
    let resolve_name = |v: &VarNode| -> Option<String> {
        if v.is_ssa_trackable()
            && v.version > 0
            && let Some(n) = ssa_names.get(&(v.space, v.offset, v.version))
        {
            return Some(n.clone());
        }
        if v.space == Space::Register
            && v.version == 0
            && let Some(reg) = &v.name
        {
            if let Some(p) = param_map.get(reg) {
                return Some(p.clone());
            }
            return Some(reg.clone());
        }
        None
    };
    let resolve_name_through_temps = |start: &VarNode| -> Option<String> {
        let mut v = start;
        for _ in 0..4 {
            if let Some(n) = resolve_name(v) {
                return Some(n);
            }
            if v.is_ssa_trackable()
                && v.version > 0
                && let Some(def) = ssa_defs.get(&(v.space, v.offset, v.version))
                && def.op == Op::Copy
                && def.inputs.len() == 1
            {
                v = &def.inputs[0];
            } else {
                break;
            }
        }
        None
    };
    let resolve_addr_base_off = |start: &VarNode| -> Option<(String, u64)> {
        let mut node = start;
        let mut total_off = 0u64;
        for _ in 0..4 {
            if let Some(n) = resolve_name(node) {
                return Some((n, total_off));
            }
            if node.is_ssa_trackable()
                && node.version > 0
                && let Some(def) = ssa_defs.get(&(node.space, node.offset, node.version))
            {
                match def.op {
                    Op::Copy if def.inputs.len() == 1 => {
                        node = &def.inputs[0];
                        continue;
                    }
                    Op::Add if def.inputs.len() >= 2 && def.inputs[1].space == Space::Constant => {
                        total_off = total_off.checked_add(def.inputs[1].offset)?;
                        node = &def.inputs[0];
                        continue;
                    }
                    _ => break,
                }
            }
            break;
        }
        None
    };

    let mut known_struct_type: BTreeMap<String, String> = BTreeMap::new();
    for (pname, pty) in param_decls {
        let norm = normalize_c_type(pty);
        if is_struct_ptr_ty(&norm)
            && (local_structs.contains_key(pname) || var_pointee_types.contains_key(pname))
        {
            known_struct_type.insert(pname.clone(), norm);
        }
    }
    for info in raw_local_vars.iter() {
        let norm = normalize_c_type(&info.c_type);
        if is_struct_ptr_ty(&norm)
            && (local_structs.contains_key(&info.display_name)
                || var_pointee_types.contains_key(&info.display_name))
        {
            known_struct_type
                .entry(info.display_name.clone())
                .or_insert(norm);
        }
    }
    if known_struct_type.is_empty() {
        return;
    }

    let mut defs_by_var: BTreeMap<String, Vec<&ZirInsn>> = BTreeMap::new();
    let mut unsafe_struct_use_vars: BTreeSet<String> = BTreeSet::new();
    let mut store_written_vars: BTreeSet<String> = BTreeSet::new();
    let mut stack_slot_struct_stores: BTreeMap<i64, (Option<String>, Option<String>, bool)> =
        BTreeMap::new();
    let mut escaped_stack_offs: BTreeSet<i64> = BTreeSet::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
                && let Some(vname) = ssa_names.get(&(out.space, out.offset, out.version))
            {
                defs_by_var.entry(vname.clone()).or_default().push(insn);
            }
            if insn.note.as_deref() == Some("addr_of")
                && let Some(s) = insn.inputs.first()
                && s.space == Space::Stack
            {
                escaped_stack_offs.insert(s.offset as i64);
            }
            if insn.op == Op::Store
                && let [ptr, val] = insn.inputs.as_slice()
                && ptr.space == Space::Stack
            {
                let off = ptr.offset as i64;
                let entry = stack_slot_struct_stores
                    .entry(off)
                    .or_insert((None, None, true));
                if val.space == Space::Constant && val.offset == 0 {
                    // null init preserves candidate type
                } else if let Some(in_name) = resolve_name_through_temps(val)
                    && let Some(in_ty) = known_struct_type.get(&in_name)
                {
                    let base = strip_const_ptr(in_ty);
                    match &entry.0 {
                        None => {
                            entry.0 = Some(base);
                            entry.1 = Some(in_name);
                        }
                        Some(prev) if prev == &base => {}
                        _ => entry.2 = false,
                    }
                } else {
                    entry.2 = false;
                }
            }
            if matches!(insn.op, Op::Store | Op::Atomic(_))
                && let Some(ptr) = insn.inputs.first()
                && let Some((base_name, _)) = resolve_addr_base_off(ptr)
                && insn.op == Op::Store
            {
                store_written_vars.insert(base_name);
            }
            if matches!(
                insn.op,
                Op::Sub | Op::Mul | Op::Shl | Op::LShr | Op::AShr | Op::And | Op::Or | Op::Xor
            ) {
                for inp in &insn.inputs {
                    if let Some(n) = resolve_name(inp) {
                        unsafe_struct_use_vars.insert(n);
                    }
                }
            } else if insn.op == Op::Add
                && insn.inputs.len() >= 2
                && insn.inputs[1].space != Space::Constant
                && let Some(n) = resolve_name(&insn.inputs[0])
            {
                // Allow Add only for constant field offsets unless array_structs covers scaled index.
                unsafe_struct_use_vars.insert(n);
            }
        }
    }

    for (&off, (ty_opt, src_opt, ok)) in &stack_slot_struct_stores {
        if *ok
            && !escaped_stack_offs.contains(&off)
            && let (Some(base_ty), Some(src)) = (ty_opt, src_opt)
        {
            let raw_slot = stack_slot_name(off);
            if !known_struct_type.contains_key(&raw_slot) {
                known_struct_type.insert(raw_slot.clone(), base_ty.clone());
            }
            if let Some(info) = raw_local_vars
                .iter_mut()
                .find(|i| i.key == raw_slot || i.key.starts_with(&format!("{raw_slot}_w")))
                && !is_struct_ptr_ty(&info.c_type)
            {
                info.c_type = base_ty.clone();
                let dname = info.display_name.clone();
                known_struct_type
                    .entry(dname.clone())
                    .or_insert_with(|| base_ty.clone());
                if let Some(fields) = local_structs.get(src).cloned() {
                    local_structs.entry(dname).or_insert(fields);
                }
            }
        }
    }

    let is_self_ref_load = |src_var: &str,
                            base_ptr_ty: &str,
                            off: u64,
                            bytes: u16,
                            local_structs_ref: &BTreeMap<String, BTreeMap<u64, String>>,
                            union_fields_ref: &BTreeMap<String, BTreeMap<(u64, u16), String>>|
     -> bool {
        let base_struct = base_ptr_ty.trim_end_matches('*').trim().to_owned();
        let fname = local_structs_ref
            .get(src_var)
            .and_then(|f| f.get(&off).cloned())
            .or_else(|| {
                union_fields_ref
                    .get(src_var)
                    .and_then(|u| u.get(&(off, bytes)).cloned())
            });
        let Some(fname) = fname else {
            return false;
        };
        struct_field_types
            .get(&(base_struct, fname))
            .is_some_and(|fty| strip_const_ptr(fty) == base_ptr_ty)
    };

    let all_const_add_offsets_covered =
        |vname: &str,
         src_var: &str,
         local_structs_ref: &BTreeMap<String, BTreeMap<u64, String>>,
         union_fields_ref: &BTreeMap<String, BTreeMap<(u64, u16), String>>,
         array_structs_ref: &BTreeMap<String, crate::aggregates::ArrayStructLayout>|
         -> bool {
            let Some(fields) = local_structs_ref.get(src_var) else {
                return true;
            };
            let unions = union_fields_ref.get(src_var);
            let arr_stride = array_structs_ref.get(src_var).map(|a| a.stride);
            for block in &zir.blocks {
                for insn in &block.insns {
                    if insn.op == Op::Add
                        && insn.inputs.len() >= 2
                        && insn.inputs[1].space == Space::Constant
                        && resolve_name(&insn.inputs[0]).as_deref() == Some(vname)
                    {
                        let off = insn.inputs[1].offset;
                        let covered = fields.contains_key(&off)
                            || unions.is_some_and(|u| u.keys().any(|&(uo, _)| uo == off))
                            || arr_stride.is_some_and(|s| {
                                s > 0 && (off == s || fields.contains_key(&(off % s)))
                            });
                        if !covered {
                            return false;
                        }
                    }
                }
            }
            true
        };

    for _ in 0..4 {
        let mut changed = false;
        let mut candidates: Vec<(String, String, String)> = Vec::new();
        for info in raw_local_vars.iter() {
            let vname = &info.display_name;
            let cur_ty = info.c_type.trim();
            if is_struct_ptr_ty(cur_ty)
                || known_struct_type.contains_key(vname)
                || (!is_pointer_c_type(cur_ty)
                    && !matches!(cur_ty, "uint64_t" | "int64_t" | "uintptr_t"))
                || stack_buffer_names.contains(vname)
                || typed_pointer_elems.get(vname).is_some_and(|&(b, _)| b > 1)
                || int_only_vars.contains(vname)
                || var_pointer_bias.contains_key(vname)
                || inferred_params.iter().any(|p| p.name == *vname)
                || local_structs.contains_key(&format!("&{vname}"))
            {
                continue;
            }
            let Some(defs) = defs_by_var.get(vname) else {
                continue;
            };
            if defs.is_empty() {
                continue;
            }
            let mut valid = true;
            let mut src_var: Option<String> = None;
            let mut base_struct_ty: Option<String> = None;
            let mut all_sources_const = !store_written_vars.contains(vname);
            let mut self_ref_loads: Vec<(u64, u16)> = Vec::new();
            let mut used_select = false;
            for insn in defs {
                match insn.op {
                    Op::Copy | Op::Phi | Op::Select if !insn.inputs.is_empty() => {
                        if insn.op == Op::Select {
                            used_select = true;
                        }
                        let skip = usize::from(insn.op == Op::Select);
                        for inp in insn.inputs.iter().skip(skip) {
                            if inp.space == Space::Constant && inp.offset == 0 {
                                continue;
                            }
                            let Some(in_name) = resolve_name_through_temps(inp) else {
                                valid = false;
                                break;
                            };
                            if in_name == *vname {
                                continue;
                            }
                            if var_pointer_bias.contains_key(&in_name) {
                                valid = false;
                                break;
                            }
                            let Some(in_ty) = known_struct_type.get(&in_name) else {
                                valid = false;
                                break;
                            };
                            let in_is_const = in_ty.trim_start().starts_with("const ");
                            let in_base = strip_const_ptr(in_ty);
                            if let Some(ref prev_base) = base_struct_ty {
                                if prev_base != &in_base {
                                    valid = false;
                                    break;
                                }
                            } else {
                                base_struct_ty = Some(in_base);
                                src_var = Some(in_name);
                            }
                            all_sources_const &= in_is_const;
                        }
                    }
                    Op::Load if insn.inputs.len() == 1 => {
                        if insn.inputs[0].space == Space::Stack
                            && let off = insn.inputs[0].offset as i64
                            && !escaped_stack_offs.contains(&off)
                            && let Some((Some(s_base), Some(s_src), true)) =
                                stack_slot_struct_stores.get(&off)
                        {
                            if let Some(ref prev_base) = base_struct_ty {
                                if prev_base != s_base {
                                    valid = false;
                                }
                            } else {
                                base_struct_ty = Some(s_base.clone());
                                src_var = Some(s_src.clone());
                            }
                            all_sources_const = false;
                            continue;
                        }
                        let out_bytes = insn.output.as_ref().map_or(0, |o| o.size);
                        let Some((addr_base, off)) = resolve_addr_base_off(&insn.inputs[0]) else {
                            valid = false;
                            break;
                        };
                        if addr_base == *vname {
                            self_ref_loads.push((off, out_bytes));
                        } else {
                            valid = false;
                        }
                    }
                    _ => {
                        valid = false;
                    }
                }
                if !valid {
                    break;
                }
            }
            let needs_extra_guard = !self_ref_loads.is_empty() || used_select;
            if valid
                && let (Some(src), Some(base)) = (src_var, base_struct_ty)
                && self_ref_loads.iter().all(|&(off, bytes)| {
                    is_self_ref_load(&src, &base, off, bytes, local_structs, union_fields)
                })
                && (!needs_extra_guard
                    || (!unsafe_struct_use_vars.contains(vname)
                        && all_const_add_offsets_covered(
                            vname,
                            &src,
                            local_structs,
                            union_fields,
                            array_structs,
                        )))
            {
                let final_ty = if all_sources_const {
                    format!("const {base}")
                } else {
                    base
                };
                candidates.push((vname.clone(), src, final_ty));
            }
        }
        if candidates.is_empty() {
            break;
        }
        for (vname, src, final_ty) in candidates {
            if known_struct_type.contains_key(&vname) {
                continue;
            }
            if !local_structs.contains_key(&vname)
                && let Some(fields) = local_structs.get(&src).cloned()
            {
                local_structs.insert(vname.clone(), fields);
            }
            if !union_fields.contains_key(&vname)
                && let Some(unions) = union_fields.get(&src).cloned()
            {
                union_fields.insert(vname.clone(), unions);
            }
            if !array_structs.contains_key(&vname)
                && let Some(arr) = array_structs.get(&src).cloned()
            {
                array_structs.insert(vname.clone(), arr);
            }
            if !fixed_struct_arrays.contains_key(&vname)
                && let Some(farr) = fixed_struct_arrays.get(&src).cloned()
            {
                fixed_struct_arrays.insert(vname.clone(), farr);
            }
            typed_pointer_elems.remove(&vname);
            var_pointee_types.remove(&vname);
            if let Some(pt) = var_pointee_types.get(&src).cloned() {
                var_pointee_types.insert(vname.clone(), pt);
            }
            for info in raw_local_vars.iter_mut() {
                if info.display_name == vname {
                    info.c_type = final_ty.clone();
                }
            }
            known_struct_type.insert(vname, final_ty);
            changed = true;
        }
        if !changed {
            break;
        }
    }
}

pub(super) struct SynthesizedStructOutput {
    pub(super) def: String,
    pub(super) extra_defs: Vec<String>,
    pub(super) type_name: String,
    pub(super) byte_size: u64,
    pub(super) non_ov: BTreeMap<u64, String>,
    pub(super) unions: BTreeMap<(u64, u16), String>,
    pub(super) fixed_arrays: Vec<(u64, u64, usize, String)>,
}

pub(super) fn auto_struct_type_name(fn_name: &str, struct_index: usize) -> String {
    let ident = identifier(fn_name);
    if ident.len() <= 40 {
        format!("auto_s_{ident}_{struct_index}")
    } else {
        let mut h: u32 = 0x811c_9dc5;
        for &b in fn_name.as_bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        format!("auto_s_{}_{h:08x}_{struct_index}", &ident[..32])
    }
}

pub(super) fn build_synthesized_struct(
    aggregate: &crate::aggregates::AggregateLayout,
    inferred_types: &FunctionTypes,
    fn_name: &str,
    struct_index: usize,
) -> SynthesizedStructOutput {
    let type_name = auto_struct_type_name(fn_name, struct_index);
    let mut non_ov_map = BTreeMap::new();
    let mut union_map = BTreeMap::new();
    let mut fixed_arrays = Vec::new();
    let mut extra_defs: Vec<String> = Vec::new();
    let mut lines = vec![format!("struct {type_name} {{")];
    let c_ty = |ty: &TypeFact, bytes: u16| -> String {
        let fixed_bits = bytes.saturating_mul(8);
        match ty {
            TypeFact::Concrete(TypeKind::Int { signed, .. })
                if matches!(fixed_bits, 8 | 16 | 32 | 64) =>
            {
                let prefix = if *signed { "int" } else { "uint" };
                format!("{prefix}{fixed_bits}_t")
            }
            TypeFact::Concrete(TypeKind::Float { bits }) if *bits != fixed_bits => match bytes {
                1 => "uint8_t".into(),
                2 => "uint16_t".into(),
                4 => "uint32_t".into(),
                8 => "uint64_t".into(),
                16 => "unsigned __int128".into(),
                _ => "uint64_t".into(),
            },
            TypeFact::Concrete(TypeKind::Pointer(_))
                if u64::from(bytes) != inferred_types.pointer_bytes() =>
            {
                match bytes {
                    1 => "uint8_t".into(),
                    2 => "uint16_t".into(),
                    4 => "uint32_t".into(),
                    8 => "uint64_t".into(),
                    16 => "unsigned __int128".into(),
                    _ => "uint64_t".into(),
                }
            }
            TypeFact::Concrete(kind) => render_type_name(kind)
                .map(|s| normalize_c_type(&s))
                .filter(|s| s != "void")
                .unwrap_or_else(|| match bytes {
                    1 => "uint8_t".into(),
                    2 => "uint16_t".into(),
                    4 => "uint32_t".into(),
                    8 => "uint64_t".into(),
                    16 => "unsigned __int128".into(),
                    _ => "uint64_t".into(),
                }),
            TypeFact::IntAmbiguous { .. }
            | TypeFact::Bits(_)
            | TypeFact::Unknown
            | TypeFact::Conflict => match bytes {
                1 => "uint8_t".into(),
                2 => "uint16_t".into(),
                4 => "uint32_t".into(),
                8 => "uint64_t".into(),
                16 => "unsigned __int128".into(),
                _ => "uint64_t".into(),
            },
        }
    };
    let natural_align = |bytes: u16| -> u64 {
        match bytes {
            0 | 1 => 1,
            2 => 2,
            4 => 4,
            8 => 8,
            16 => 16,
            _ => 1,
        }
    };
    let mut seen_names = BTreeSet::new();
    let unique_name = |base: String, seen: &mut BTreeSet<String>| -> String {
        if seen.insert(base.clone()) {
            return base;
        }
        let mut idx = 1usize;
        loop {
            let cand = format!("{base}_{idx}");
            if seen.insert(cand.clone()) {
                return cand;
            }
            idx += 1;
        }
    };
    let emit_pad =
        |lines: &mut Vec<String>, seen_names: &mut BTreeSet<String>, start: u64, gap: u64| {
            if gap == 0 {
                return;
            }
            let pname = unique_name(format!("pad_{start:x}"), seen_names);
            if gap == 1 {
                lines.push(format!("    uint8_t {pname};"));
            } else {
                lines.push(format!("    uint8_t {pname}[{gap}];"));
            }
        };
    let mut cursor = 0u64;
    if let Some(arr) = &aggregate.array_struct {
        for &(off, bytes) in &arr.element_fields {
            if off < cursor
                || bytes == 0
                || bytes > 4096
                || (bytes > 1 && off % u64::from(bytes.min(4)) != 0)
            {
                continue;
            }
            if off > cursor {
                emit_pad(&mut lines, &mut seen_names, cursor, off - cursor);
            }
            let matching = aggregate
                .fields
                .iter()
                .find(|f| f.offset % arr.stride == off && f.bytes == bytes);
            let raw_name = matching
                .and_then(|f| f.field_name.clone())
                .unwrap_or_else(|| format!("field_{off:x}"));
            let fname = unique_name(raw_name, &mut seen_names);
            let ptr_bytes = inferred_types.pointer_bytes();
            let field_decl =
                if u64::from(bytes) == ptr_bytes && matching.is_some_and(|f| f.self_referential) {
                    format!("    struct {type_name} *{fname};")
                } else if u64::from(bytes) == ptr_bytes && matching.is_some_and(|f| f.callable) {
                    format!("    uintptr_t (*{fname})();")
                } else if !matches!(bytes, 1 | 2 | 4 | 8 | 16) {
                    format!("    uint8_t {fname}[{bytes}];")
                } else {
                    let ty = matching.map_or(&TypeFact::Unknown, |f| &f.ty);
                    let fty = c_ty(ty, bytes);
                    format!("    {fty} {fname};")
                };
            lines.push(field_decl);
            non_ov_map.insert(off, fname);
            cursor = cursor.max(off.saturating_add(u64::from(bytes)));
        }
        if cursor < arr.stride {
            emit_pad(&mut lines, &mut seen_names, cursor, arr.stride - cursor);
            cursor = arr.stride;
        }
    } else {
        let mut emitted_unions = BTreeSet::new();
        let mut seen_offsets = BTreeSet::new();
        let mut emitted_non_flex = 0usize;
        let total_fields = aggregate.fields.len();
        for (idx_f, f) in aggregate.fields.iter().enumerate() {
            if f.stride.is_none()
                && f.overlaps
                && let Some(group) = aggregate
                    .union_groups
                    .iter()
                    .find(|g| f.offset >= g.offset && f.offset < g.offset.saturating_add(g.size))
            {
                if group.offset >= cursor && emitted_unions.insert(group.offset) {
                    if group.offset > cursor {
                        emit_pad(&mut lines, &mut seen_names, cursor, group.offset - cursor);
                    }
                    let uname = unique_name(format!("u_{:x}", group.offset), &mut seen_names);
                    let mut u_seen = BTreeSet::new();
                    let mut u_lines = vec!["    union {".to_owned()];
                    let mut member_count = 0usize;
                    let mut union_max_align = 1u64;
                    struct AnonLane {
                        cursor: u64,
                        packed: bool,
                        decls: Vec<(String, String, u16, bool)>,
                    }
                    let mut offset_lanes: Vec<AnonLane> = Vec::new();
                    let mut zero_members: Vec<(String, String, u16, u64)> = Vec::new();
                    let mut pos_members: Vec<(u64, u16, u64, String, String)> = Vec::new();
                    let mut raw_members: Vec<(u64, u16, u64, String, String)> = Vec::new();
                    for m in &group.members {
                        if m.bytes == 0 || m.bytes > 4096 {
                            continue;
                        }
                        let m_align = if m.bytes <= 16 && m.bytes.is_power_of_two() {
                            natural_align(m.bytes)
                        } else {
                            1
                        };
                        union_max_align = union_max_align.max(m_align);
                        let abs_off = group.offset + m.offset;
                        let member_ty = aggregate
                            .fields
                            .iter()
                            .find(|cand| cand.offset == abs_off && cand.bytes == m.bytes)
                            .map_or(&TypeFact::Unknown, |cand| &cand.ty);
                        let mty = c_ty(member_ty, m.bytes);
                        raw_members.push((m.offset, m.bytes, m_align, mty, m.field_name.clone()));
                        member_count += 1;
                    }
                    if member_count == 0 {
                        continue;
                    }
                    let mut collapsed_bytes = false;
                    let mut collapsed_words = false;
                    let mut collapsed_halfs = false;
                    if (2..=4096).contains(&group.size) {
                        if raw_members
                            .iter()
                            .any(|(moff, mb, _, _, _)| *moff > 0 && *mb == 1)
                            && raw_members
                                .iter()
                                .filter(|(_, mb, _, _, _)| *mb == 1)
                                .all(|(moff, _, _, _, _)| *moff < group.size)
                        {
                            let all_i8 = raw_members
                                .iter()
                                .filter(|(_, mb, _, _, _)| *mb == 1)
                                .all(|(_, _, _, ty, _)| ty == "int8_t");
                            let bty = if all_i8 { "int8_t" } else { "uint8_t" };
                            let bname = unique_name("b".to_owned(), &mut u_seen);
                            u_lines.push(format!("        {bty} {bname}[{}];", group.size));
                            for (moff, mb, _, _, _) in &raw_members {
                                if *mb == 1 {
                                    union_map.insert(
                                        (group.offset + *moff, 1),
                                        format!("{uname}.{bname}[{moff}]"),
                                    );
                                }
                            }
                            collapsed_bytes = true;
                        }
                        for elem_bytes in [4u16, 2u16] {
                            let eb = u64::from(elem_bytes);
                            if group.size < eb * 2 || group.size % eb != 0 {
                                continue;
                            }
                            let elems: Vec<&(u64, u16, u64, String, String)> = raw_members
                                .iter()
                                .filter(|(_, mb, _, _, _)| *mb == elem_bytes)
                                .collect();
                            if elems.is_empty()
                                || !elems.iter().any(|(moff, ..)| *moff > 0)
                                || !elems.iter().all(|(moff, _, _, ty, _)| {
                                    *moff % eb == 0 && *moff < group.size && !ty.ends_with('*')
                                })
                            {
                                continue;
                            }
                            let first_ty = elems[0].3.as_str();
                            if !elems.iter().all(|(_, _, _, ty, _)| ty == first_ty) {
                                continue;
                            }
                            let base = if elem_bytes == 4 { "w" } else { "h" };
                            let aname = unique_name(base.to_owned(), &mut u_seen);
                            let cnt = group.size / eb;
                            u_lines.push(format!("        {first_ty} {aname}[{cnt}];"));
                            for (moff, ..) in elems {
                                let idx = *moff / eb;
                                union_map.insert(
                                    (group.offset + *moff, elem_bytes),
                                    format!("{uname}.{aname}[{idx}]"),
                                );
                            }
                            union_max_align = union_max_align.max(natural_align(elem_bytes));
                            if elem_bytes == 4 {
                                collapsed_words = true;
                            } else {
                                collapsed_halfs = true;
                            }
                        }
                    }
                    for (moff, mbytes, m_align, mty, raw_name) in raw_members {
                        if (mbytes == 1 && collapsed_bytes)
                            || (mbytes == 4 && collapsed_words)
                            || (mbytes == 2 && collapsed_halfs)
                        {
                            continue;
                        }
                        let abs_off = group.offset + moff;
                        let mname = unique_name(raw_name, &mut u_seen);
                        if moff == 0 {
                            zero_members.push((mty, mname, mbytes, abs_off));
                        } else {
                            pos_members.push((moff, mbytes, m_align, mty, mname));
                        }
                    }
                    for (mty, mname, mbytes, abs_off) in zero_members {
                        if matches!(mbytes, 1 | 2 | 4 | 8 | 16) {
                            let sep = if mty.ends_with('*') { "" } else { " " };
                            u_lines.push(format!("        {mty}{sep}{mname};"));
                        } else {
                            u_lines.push(format!("        uint8_t {mname}[{mbytes}];"));
                        }
                        union_map.insert((abs_off, mbytes), format!("{uname}.{mname}"));
                    }
                    pos_members.sort_by_key(|(off, bytes, _, _, _)| (*off, *bytes));
                    for (moff, mbytes, m_align, mty, mname) in pos_members {
                        let abs_off = group.offset + moff;
                        let needs_pack = m_align > 1 && moff % m_align != 0;
                        let placed = offset_lanes
                            .iter_mut()
                            .find(|lane| lane.packed == needs_pack && lane.cursor <= moff);
                        let lane = if let Some(existing) = placed {
                            existing
                        } else {
                            offset_lanes.push(AnonLane {
                                cursor: 0,
                                packed: needs_pack,
                                decls: Vec::new(),
                            });
                            offset_lanes.last_mut().unwrap()
                        };
                        if moff > lane.cursor {
                            let gap = moff - lane.cursor;
                            let pname = unique_name(format!("_p{}", lane.cursor), &mut u_seen);
                            lane.decls.push((
                                "uint8_t".to_owned(),
                                if gap == 1 {
                                    pname
                                } else {
                                    format!("{pname}[{gap}]")
                                },
                                gap as u16,
                                true,
                            ));
                        }
                        lane.decls.push((mty, mname.clone(), mbytes, false));
                        lane.cursor = moff.saturating_add(u64::from(mbytes));
                        union_map.insert((abs_off, mbytes), format!("{uname}.{mname}"));
                    }
                    for lane in offset_lanes {
                        let mut parts: Vec<String> = Vec::new();
                        let mut cur_ty: Option<String> = None;
                        let mut cur_names: Vec<String> = Vec::new();
                        let flush_part =
                            |parts: &mut Vec<String>,
                             cur_ty: &mut Option<String>,
                             cur_names: &mut Vec<String>| {
                                if let Some(ty) = cur_ty.take() {
                                    if ty.ends_with('*') {
                                        let joined = cur_names
                                            .iter()
                                            .map(|n| format!("*{n}"))
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        let base = ty.trim_end_matches('*').trim();
                                        parts.push(format!("{base} {joined};"));
                                    } else {
                                        parts.push(format!("{ty} {};", cur_names.join(", ")));
                                    }
                                    cur_names.clear();
                                }
                            };
                        for (ty, name, bytes, is_pad) in lane.decls {
                            let (decl_ty, decl_name) =
                                if !is_pad && !matches!(bytes, 1 | 2 | 4 | 8 | 16) {
                                    ("uint8_t".to_owned(), format!("{name}[{bytes}]"))
                                } else {
                                    (ty, name)
                                };
                            if cur_ty.as_deref() == Some(decl_ty.as_str()) {
                                cur_names.push(decl_name);
                            } else {
                                flush_part(&mut parts, &mut cur_ty, &mut cur_names);
                                cur_ty = Some(decl_ty);
                                cur_names.push(decl_name);
                            }
                        }
                        flush_part(&mut parts, &mut cur_ty, &mut cur_names);
                        let close = if lane.packed {
                            "} __attribute__((packed));"
                        } else {
                            "};"
                        };
                        let joined = parts.join(" ");
                        if 19 + joined.len() + close.len() <= 200 {
                            u_lines.push(format!("        struct {{ {joined} {close}"));
                        } else {
                            // Split long lane structs across lines so no line exceeds ~200 chars.
                            let mut cur = "        struct {".to_owned();
                            for part in parts {
                                if cur.len() + 1 + part.len() > 190 && cur.len() > 16 {
                                    u_lines.push(cur);
                                    cur = format!("            {part}");
                                } else {
                                    cur.push(' ');
                                    cur.push_str(&part);
                                }
                            }
                            if cur.len() + 1 + close.len() > 200 {
                                u_lines.push(cur);
                                u_lines.push(format!("        {close}"));
                            } else {
                                cur.push(' ');
                                cur.push_str(close);
                                u_lines.push(cur);
                            }
                        }
                    }
                    let union_needs_pack = union_max_align > 1
                        && (group.size % union_max_align != 0
                            || group.offset % union_max_align != 0);
                    if union_needs_pack {
                        u_lines.push(format!("    }} __attribute__((packed)) {uname};"));
                    } else {
                        u_lines.push(format!("    }} {uname};"));
                    }
                    lines.extend(u_lines);
                    cursor = cursor.max(group.offset.saturating_add(group.size));
                    emitted_non_flex += 1;
                }
                continue;
            }
            if f.bytes == 0 || f.bytes > 4096 || f.offset < cursor || !seen_offsets.insert(f.offset)
            {
                continue;
            }
            let is_flexible = f.stride.is_some() && f.fixed_array_len.is_none();
            if is_flexible && (emitted_non_flex == 0 || idx_f + 1 != total_fields) {
                continue;
            }
            if f.offset > cursor {
                emit_pad(&mut lines, &mut seen_names, cursor, f.offset - cursor);
            }
            let raw_name = f
                .field_name
                .clone()
                .unwrap_or_else(|| format!("field_{:x}", f.offset));
            let fname = unique_name(raw_name, &mut seen_names);
            if !f.nested_fields.is_empty() {
                let mut n_seen = BTreeSet::new();
                let mut n_cursor = 0u64;
                let nested_type = format!("{type_name}_{fname}");
                let mut n_lines = vec![format!("struct {nested_type} {{")];
                for nf in &f.nested_fields {
                    if nf.bytes == 0 || nf.bytes > 4096 || nf.offset < n_cursor {
                        continue;
                    }
                    if nf.offset > n_cursor {
                        let gap = nf.offset - n_cursor;
                        let pname = unique_name(format!("pad_{n_cursor:x}"), &mut n_seen);
                        n_lines.push(format!("    uint8_t {pname}[{gap}];"));
                    }
                    let nname = unique_name(
                        nf.field_name
                            .clone()
                            .unwrap_or_else(|| format!("f_{:x}", nf.offset)),
                        &mut n_seen,
                    );
                    let nty = c_ty(&nf.ty, nf.bytes);
                    if let Some(cnt) = nf.fixed_array_len {
                        n_lines.push(format!("    {nty} {nname}[{cnt}];"));
                        n_cursor = nf
                            .offset
                            .saturating_add(u64::from(nf.bytes).saturating_mul(cnt as u64));
                    } else if !matches!(nf.bytes, 1 | 2 | 4 | 8 | 16) {
                        n_lines.push(format!("    uint8_t {nname}[{}];", nf.bytes));
                        n_cursor = nf.offset.saturating_add(u64::from(nf.bytes));
                    } else {
                        n_lines.push(format!("    {nty} {nname};"));
                        n_cursor = nf.offset.saturating_add(u64::from(nf.bytes));
                    }
                    non_ov_map.insert(
                        f.offset.saturating_add(nf.offset),
                        format!("{fname}.{nname}"),
                    );
                }
                n_lines.push("};".to_owned());
                let n_compacted = compact_struct_def_lines(n_lines);
                extra_defs.push(n_compacted.join("\n"));
                lines.push(format!("    struct {nested_type} {fname};"));
                let nested_span = n_cursor.max(u64::from(f.bytes));
                cursor = cursor.max(f.offset.saturating_add(nested_span));
                emitted_non_flex += 1;
                continue;
            }
            let ptr_bytes = inferred_types.pointer_bytes();
            if u64::from(f.bytes) == ptr_bytes && f.self_referential {
                lines.push(format!("    struct {type_name} *{fname};"));
                non_ov_map.insert(f.offset, fname);
                cursor = cursor.max(f.offset.saturating_add(u64::from(f.bytes)));
                emitted_non_flex += 1;
            } else if u64::from(f.bytes) == ptr_bytes && f.callable {
                lines.push(format!("    uintptr_t (*{fname})();"));
                non_ov_map.insert(f.offset, fname);
                cursor = cursor.max(f.offset.saturating_add(u64::from(f.bytes)));
                emitted_non_flex += 1;
            } else if let Some(cnt) = f.fixed_array_len {
                let fty = c_ty(&f.ty, f.bytes);
                lines.push(format!("    {fty} {fname}[{cnt}];"));
                fixed_arrays.push((f.offset, u64::from(f.bytes), cnt, fname.clone()));
                non_ov_map.insert(f.offset, fname);
                cursor = cursor.max(
                    f.offset
                        .saturating_add(u64::from(f.bytes).saturating_mul(cnt as u64)),
                );
                emitted_non_flex += 1;
            } else {
                let fty = c_ty(&f.ty, f.bytes);
                let align = natural_align(f.bytes);
                if f.stride.is_none()
                    && !f.overlaps
                    && f.field_name.is_none()
                    && matches!(f.bytes, 1 | 2 | 4 | 8)
                    && is_compactable_scalar_field_type(&fty)
                    && (align == 1 || f.offset % align == 0)
                {
                    let mut run_len = 1usize;
                    let elem_sz = u64::from(f.bytes);
                    for g in &aggregate.fields[idx_f + 1..] {
                        let expected_off = f
                            .offset
                            .saturating_add((run_len as u64).saturating_mul(elem_sz));
                        if g.offset == expected_off
                            && g.bytes == f.bytes
                            && !g.overlaps
                            && g.stride.is_none()
                            && g.fixed_array_len.is_none()
                            && g.nested_fields.is_empty()
                            && !g.self_referential
                            && !g.callable
                            && g.field_name.is_none()
                            && !seen_offsets.contains(&g.offset)
                            && c_ty(&g.ty, g.bytes) == fty
                        {
                            run_len += 1;
                        } else if g.offset > expected_off {
                            break;
                        }
                    }
                    if run_len >= 4 {
                        lines.push(format!("    {fty} {fname}[{run_len}];"));
                        fixed_arrays.push((f.offset, elem_sz, run_len, fname.clone()));
                        for k in 0..run_len {
                            let elem_off =
                                f.offset.saturating_add((k as u64).saturating_mul(elem_sz));
                            seen_offsets.insert(elem_off);
                            non_ov_map.insert(elem_off, format!("{fname}[{k}]"));
                        }
                        cursor = cursor.max(
                            f.offset
                                .saturating_add(elem_sz.saturating_mul(run_len as u64)),
                        );
                        emitted_non_flex += 1;
                        continue;
                    }
                }
                let packed = if align > 1 && f.offset % align != 0 {
                    " __attribute__((packed))"
                } else {
                    ""
                };
                if f.stride.is_none() {
                    if !matches!(f.bytes, 1 | 2 | 4 | 8 | 16) {
                        lines.push(format!("    uint8_t {fname}[{}];", f.bytes));
                    } else {
                        lines.push(format!("    {fty} {fname}{packed};"));
                    }
                    non_ov_map.insert(f.offset, fname);
                    cursor = cursor.max(f.offset.saturating_add(u64::from(f.bytes)));
                    emitted_non_flex += 1;
                } else {
                    lines.push(format!("    {fty} {fname}[];"));
                    non_ov_map.insert(f.offset, fname);
                }
            }
        }
    }
    lines.push("};".to_owned());
    let lines = compact_struct_def_lines(lines);
    let has_union = lines.iter().any(|l| l.contains("union {"));
    let packed_count = lines
        .iter()
        .map(|l| l.matches(" __attribute__((packed))").count())
        .sum::<usize>();
    let lines = if !has_union && packed_count >= 2 && lines[0].starts_with("struct ") {
        let mut hoisted: Vec<String> = lines
            .into_iter()
            .map(|l| l.replace(" __attribute__((packed))", ""))
            .collect();
        if let Some(last) = hoisted.last_mut()
            && let Some(prefix) = last.strip_suffix("};")
        {
            *last = format!("{prefix}}} __attribute__((packed));");
        }
        hoisted
    } else {
        lines
    };
    SynthesizedStructOutput {
        def: lines.join("\n"),
        extra_defs,
        type_name,
        byte_size: cursor,
        non_ov: non_ov_map,
        unions: union_map,
        fixed_arrays,
    }
}

pub(super) fn is_compactable_scalar_field_type(ty: &str) -> bool {
    matches!(
        ty,
        "uint8_t"
            | "int8_t"
            | "uint16_t"
            | "int16_t"
            | "uint32_t"
            | "int32_t"
            | "uint64_t"
            | "int64_t"
            | "uintptr_t"
            | "intptr_t"
            | "size_t"
            | "ssize_t"
            | "float"
            | "double"
            | "bool"
            | "char"
            | "unsigned __int128"
    )
}

pub(super) fn is_valid_field_decl_item(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return false;
    }
    if let Some((name, rest)) = t.split_once('[') {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && rest.ends_with(']')
            && rest[..rest.len() - 1].chars().all(|c| c.is_ascii_digit())
    } else {
        t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }
}

pub(super) fn parse_compactable_struct_field(raw_line: &str) -> Option<(String, bool, String)> {
    if !raw_line.starts_with("    ") || raw_line.starts_with("     ") {
        return None;
    }
    let body = raw_line.trim().strip_suffix(';')?.trim();
    if body.contains('{') || body.contains('}') || body.contains('(') || body.contains(',') {
        return None;
    }
    if let Some(star_pos) = body.find('*') {
        // Handle single pointer fields (`T *name;` or `T * name;`, excluding `**`).
        if body[star_pos + 1..].contains('*') {
            return None;
        }
        let base = body[..star_pos].trim();
        let decl = body[star_pos + 1..].trim();
        if base.is_empty() || !is_valid_field_decl_item(decl) {
            return None;
        }
        return Some((base.to_owned(), true, decl.to_owned()));
    }
    let split_at = body.rfind(' ')?;
    let base = body[..split_at].trim();
    let decl = body[split_at + 1..].trim();
    if is_compactable_scalar_field_type(base) && is_valid_field_decl_item(decl) {
        Some((base.to_owned(), false, decl.to_owned()))
    } else {
        None
    }
}

pub(crate) fn compact_struct_def_lines(lines: Vec<String>) -> Vec<String> {
    const STRUCT_LINE_LIMIT: usize = 115;
    let mut out = Vec::with_capacity(lines.len());
    let mut depth = 0usize;
    let mut cur_key: Option<(String, bool, bool)> = None;
    let mut cur_items: Vec<String> = Vec::new();
    let mut cur_len = 0usize;
    let mut cur_union_pack: Vec<String> = Vec::new();
    let mut cur_union_len = 0usize;

    let flush = |out: &mut Vec<String>,
                 cur_key: &mut Option<(String, bool, bool)>,
                 cur_items: &mut Vec<String>,
                 cur_len: &mut usize| {
        if let Some((base, is_ptr, _)) = cur_key.take() {
            if is_ptr {
                out.push(format!("    {base} *{};", cur_items.join(", *")));
            } else {
                out.push(format!("    {base} {};", cur_items.join(", ")));
            }
            cur_items.clear();
            *cur_len = 0;
        }
    };
    let flush_union_pack =
        |out: &mut Vec<String>, cur_union_pack: &mut Vec<String>, cur_union_len: &mut usize| {
            if !cur_union_pack.is_empty() {
                out.push(format!("        {}", cur_union_pack.join(" ")));
                cur_union_pack.clear();
                *cur_union_len = 0;
            }
        };

    for line in lines {
        let trimmed = line.trim();
        if depth == 1
            && !trimmed.contains('{')
            && !trimmed.contains('}')
            && let Some((base, is_ptr, decl)) = parse_compactable_struct_field(&line)
        {
            flush_union_pack(&mut out, &mut cur_union_pack, &mut cur_union_len);
            let is_named_arr = decl.contains('[') && !decl.starts_with("pad_");
            let key = (base.clone(), is_ptr, is_named_arr);
            let add_len = if cur_items.is_empty() {
                4 + base.len() + if is_ptr { 2 } else { 1 } + decl.len() + 1
            } else {
                2 + if is_ptr { 1 } else { 0 } + decl.len()
            };
            if !is_named_arr
                && cur_key.as_ref() == Some(&key)
                && cur_items.len() < 16
                && cur_len + add_len <= STRUCT_LINE_LIMIT
            {
                cur_items.push(decl);
                cur_len += add_len;
                continue;
            }
            flush(&mut out, &mut cur_key, &mut cur_items, &mut cur_len);
            if !is_named_arr {
                cur_key = Some(key);
                cur_len = 4 + base.len() + if is_ptr { 2 } else { 1 } + decl.len() + 1;
                cur_items.push(decl);
                continue;
            }
        } else if depth == 2
            && !trimmed.contains('{')
            && !trimmed.contains('}')
            && trimmed.ends_with(';')
            && !trimmed.starts_with("struct ")
            && !trimmed.starts_with("union ")
            && let add_len = if cur_union_pack.is_empty() {
                8 + trimmed.len()
            } else {
                1 + trimmed.len()
            }
        {
            flush(&mut out, &mut cur_key, &mut cur_items, &mut cur_len);
            if !cur_union_pack.is_empty() && cur_union_len + add_len > STRUCT_LINE_LIMIT {
                flush_union_pack(&mut out, &mut cur_union_pack, &mut cur_union_len);
            }
            cur_union_len += if cur_union_pack.is_empty() {
                8 + trimmed.len()
            } else {
                1 + trimmed.len()
            };
            cur_union_pack.push(trimmed.to_owned());
            continue;
        } else if depth == 2
            && trimmed.starts_with("struct { ")
            && trimmed.ends_with(';')
            && let add_len = if cur_union_pack.is_empty() {
                8 + trimmed.len()
            } else {
                1 + trimmed.len()
            }
        {
            flush(&mut out, &mut cur_key, &mut cur_items, &mut cur_len);
            if !cur_union_pack.is_empty() && cur_union_len + add_len > STRUCT_LINE_LIMIT {
                flush_union_pack(&mut out, &mut cur_union_pack, &mut cur_union_len);
            }
            cur_union_len += if cur_union_pack.is_empty() {
                8 + trimmed.len()
            } else {
                1 + trimmed.len()
            };
            cur_union_pack.push(trimmed.to_owned());
            continue;
        }
        flush(&mut out, &mut cur_key, &mut cur_items, &mut cur_len);
        flush_union_pack(&mut out, &mut cur_union_pack, &mut cur_union_len);
        for ch in trimmed.chars() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        out.push(line);
    }
    flush(&mut out, &mut cur_key, &mut cur_items, &mut cur_len);
    flush_union_pack(&mut out, &mut cur_union_pack, &mut cur_union_len);

    // Second pass: pack consecutive depth-1 simple field lines onto `<= STRUCT_LINE_LIMIT`-char lines.
    let mut packed = Vec::with_capacity(out.len());
    let mut pdepth = 0usize;
    let mut pending = String::new();
    for line in out {
        let t = line.trim();
        let is_simple_top_field = pdepth == 1
            && line.starts_with("    ")
            && !line.starts_with("     ")
            && t.ends_with(';')
            && !t.contains('{')
            && !t.contains('}');
        if is_simple_top_field {
            if pending.is_empty() {
                pending = format!("    {t}");
            } else if pending.len() + 1 + t.len() <= STRUCT_LINE_LIMIT {
                pending.push(' ');
                pending.push_str(t);
            } else {
                packed.push(std::mem::take(&mut pending));
                pending = format!("    {t}");
            }
            continue;
        }
        if !pending.is_empty() {
            packed.push(std::mem::take(&mut pending));
        }
        for ch in t.chars() {
            match ch {
                '{' => pdepth += 1,
                '}' => pdepth = pdepth.saturating_sub(1),
                _ => {}
            }
        }
        packed.push(line);
    }
    if !pending.is_empty() {
        packed.push(pending);
    }
    if packed.len() == 3
        && let Some(head) = packed[0].strip_suffix('{').map(str::trim)
        && packed[2].trim() == "};"
        && !packed[1].contains('{')
        && !packed[1].contains('}')
    {
        let single = format!("{head} {{ {} }};", packed[1].trim());
        if single.len() <= STRUCT_LINE_LIMIT {
            return vec![single];
        }
    }
    // Collapse short inline `union { ... } uname;` blocks onto a single line when <= STRUCT_LINE_LIMIT chars.
    let mut folded: Vec<String> = Vec::with_capacity(packed.len());
    let mut idx = 0usize;
    while idx < packed.len() {
        if packed[idx].trim() == "union {" && idx + 2 < packed.len() {
            let mut end = idx + 1;
            let mut u_depth = 1usize;
            let mut body_parts = Vec::new();
            while end < packed.len() {
                let line_t = packed[end].trim();
                for ch in line_t.chars() {
                    match ch {
                        '{' => u_depth += 1,
                        '}' => u_depth = u_depth.saturating_sub(1),
                        _ => {}
                    }
                }
                if u_depth == 0 {
                    break;
                }
                body_parts.push(line_t);
                end += 1;
            }
            if end < packed.len() && u_depth == 0 && packed[end].trim_start().starts_with('}') {
                let close = packed[end].trim();
                let single = format!("    union {{ {} {close}", body_parts.join(" "));
                if single.len() <= STRUCT_LINE_LIMIT {
                    folded.push(single);
                    idx = end + 1;
                    continue;
                }
            }
        }
        folded.push(packed[idx].clone());
        idx += 1;
    }
    // Re-collapse structs that now have only simple single-line fields (including collapsed unions).
    let mut final_lines: Vec<String> = Vec::with_capacity(folded.len());
    let mut j = 0usize;
    while j < folded.len() {
        let is_top_open = (folded[j].starts_with("struct ") || folded[j].starts_with("union "))
            && folded[j].ends_with(" {");
        if is_top_open {
            let mut d = 1usize;
            let mut end_opt = None;
            for (k, line) in folded.iter().enumerate().skip(j + 1) {
                for ch in line.chars() {
                    match ch {
                        '{' => d += 1,
                        '}' => d = d.saturating_sub(1),
                        _ => {}
                    }
                }
                if d == 0 && line.trim() == "};" {
                    end_opt = Some(k);
                    break;
                }
            }
            if let Some(end) = end_opt {
                if end - j == 2 {
                    let single = format!("{} {} }};", folded[j], folded[j + 1].trim());
                    if single.len() <= STRUCT_LINE_LIMIT {
                        final_lines.push(single);
                        j = end + 1;
                        continue;
                    }
                } else if end - j >= 3 {
                    let first_joined = format!("{} {}", folded[j], folded[j + 1].trim());
                    let last_joined = format!("{} }};", folded[end - 1]);
                    if first_joined.len() <= STRUCT_LINE_LIMIT
                        && last_joined.len() <= STRUCT_LINE_LIMIT
                    {
                        final_lines.push(first_joined);
                        for mid in &folded[j + 2..end - 1] {
                            final_lines.push(mid.clone());
                        }
                        final_lines.push(last_joined);
                        j = end + 1;
                        continue;
                    }
                }
            }
        }
        final_lines.push(folded[j].clone());
        j += 1;
    }
    final_lines
}

pub(crate) fn extract_struct_def_name(head: &str) -> Option<&str> {
    head.strip_prefix("struct __attribute__((packed)) ")
        .or_else(|| head.strip_prefix("struct "))
        .or_else(|| head.strip_prefix("union __attribute__((packed)) "))
        .or_else(|| head.strip_prefix("union "))
        .and_then(|r| r.split_once(" {").map(|(name, _)| name.trim()))
        .filter(|name| !name.is_empty())
}

pub(super) fn is_callee_saved_reg(name: &str) -> bool {
    matches!(
        name,
        "x19"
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
            | "lr"
            | "fp"
            | "rbx"
            | "rbp"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
            | "r4"
            | "r5"
            | "r6"
            | "r7"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "ra"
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
    )
}

pub(super) fn is_callee_saved_reg_for_conv(name: &str, conv: CallingConvention) -> bool {
    is_callee_saved_reg(name) || (conv == CallingConvention::Win64 && matches!(name, "rsi" | "rdi"))
}

pub(super) fn format_c_string_literal(text: &str) -> String {
    if text.chars().count() > 4096 {
        let mut s: String = text.chars().take(4093).collect();
        s.push_str("...");
        return format!("{s:?}");
    }
    format!("{text:?}")
}

pub(crate) fn normalize_c_type(ty: &str) -> String {
    let trimmed = ty.trim();
    if trimmed.is_empty() {
        return "uint64_t".into();
    }
    if let Some(base) = trimmed.strip_suffix('*') {
        let b = base.trim();
        let is_const = b.starts_with("const ");
        let inner = b.strip_prefix("const ").unwrap_or(b).trim();
        let inner_clean = inner.strip_prefix("struct ").unwrap_or(inner).trim();
        if matches!(
            inner_clean,
            "void"
                | "FILE"
                | "DIR"
                | "timespec"
                | "timeval"
                | "stat"
                | "stat64"
                | "tm"
                | "sigaction"
                | "sigset_t"
                | "rlimit"
                | "sockaddr"
                | "sockaddr_in"
                | "sockaddr_in6"
                | "sockaddr_storage"
                | "addrinfo"
                | "iovec"
                | "pollfd"
                | "dirent"
                | "passwd"
                | "group"
                | "utsname"
                | "termios"
                | "timezone"
                | "itimerval"
                | "rusage"
                | "flock"
                | "msghdr"
                | "cmsghdr"
                | "utimbuf"
                | "pthread_mutex_t"
                | "pthread_cond_t"
                | "pthread_rwlock_t"
                | "pthread_attr_t"
                | "pthread_t"
                | "jmp_buf"
                | "sigjmp_buf"
                | "regex_t"
                | "regmatch_t"
                | "glob_t"
                | "iconv_t"
        ) {
            return if matches!(inner_clean, "void" | "FILE" | "DIR") {
                if is_const {
                    "const uint8_t *".into()
                } else {
                    "uint8_t *".into()
                }
            } else if is_const {
                "const void *".into()
            } else {
                "void *".into()
            };
        }
    }
    match trimmed {
        "uint128_t" => "unsigned __int128".into(),
        "int128_t" => "__int128".into(),
        "ssize_t" | "off_t" | "off64_t" | "time_t" | "suseconds_t" | "blksize_t" | "blkcnt_t"
        | "ino_t" | "dev_t" | "nlink_t" | "rlim_t" => "int64_t".into(),
        "pid_t" | "uid_t" | "gid_t" | "mode_t" | "socklen_t" | "clockid_t" | "id_t" | "key_t" => {
            "int32_t".into()
        }
        "va_list" => "void *".into(),
        other => other
            .replace("uint128_t", "unsigned __int128")
            .replace("int128_t", "__int128")
            .replace("FILE *", "uint8_t *")
            .replace("DIR *", "uint8_t *"),
    }
}

pub(super) fn c_std_param_type(callee: &str, slot: usize) -> Option<&'static str> {
    match (callee, slot) {
        ("memcpy" | "memmove" | "mempcpy" | "bcopy", 0) => Some("void *"),
        ("memcpy" | "memmove" | "mempcpy" | "bcopy", 1) => Some("const void *"),
        ("memcpy" | "memmove" | "mempcpy" | "bcopy", 2) => Some("size_t"),
        ("memset", 0) => Some("void *"),
        ("memset", 1) => Some("int"),
        ("memset", 2) => Some("size_t"),
        ("memcmp" | "bcmp", 0 | 1) => Some("const void *"),
        ("memcmp" | "bcmp", 2) => Some("size_t"),
        ("memchr" | "rawmemchr" | "memrchr", 0) => Some("const void *"),
        ("memchr" | "rawmemchr" | "memrchr", 1) => Some("int"),
        ("memchr" | "rawmemchr" | "memrchr", 2) => Some("size_t"),
        ("bzero" | "explicit_bzero", 0) => Some("void *"),
        ("bzero" | "explicit_bzero", 1) => Some("size_t"),
        ("strlen" | "strdup" | "getenv" | "system" | "atoi" | "atol" | "atoll" | "atof", 0) => {
            Some("const char *")
        }
        ("strnlen" | "strndup", 0) => Some("const char *"),
        ("strnlen" | "strndup", 1) => Some("size_t"),
        (
            "strcpy" | "strcat" | "stpcpy" | "strtok" | "strncpy" | "strncat" | "stpncpy"
            | "strxfrm",
            0,
        ) => Some("char *"),
        (
            "strcpy" | "strcat" | "stpcpy" | "strtok" | "strncpy" | "strncat" | "stpncpy"
            | "strxfrm",
            1,
        ) => Some("const char *"),
        (
            "strcmp" | "strcasecmp" | "strcoll" | "strstr" | "strpbrk" | "strspn" | "strcspn",
            0 | 1,
        ) => Some("const char *"),
        ("strncmp" | "strncasecmp", 0 | 1) => Some("const char *"),
        ("strncpy" | "strncat" | "stpncpy" | "strxfrm" | "strncmp" | "strncasecmp", 2) => {
            Some("size_t")
        }
        ("qsort", 0) => Some("void *"),
        ("qsort", 1 | 2) => Some("size_t"),
        ("qsort", 3) => Some("int (*)(const void *, const void *)"),
        ("bsearch", 0 | 1) => Some("const void *"),
        ("bsearch", 2 | 3) => Some("size_t"),
        ("bsearch", 4) => Some("int (*)(const void *, const void *)"),
        ("strchr" | "strrchr" | "strchrnul" | "index" | "rindex", 0) => Some("const char *"),
        ("strchr" | "strrchr" | "strchrnul" | "index" | "rindex", 1) => Some("int"),
        ("strtol" | "strtoul" | "strtoll" | "strtoull" | "strtod" | "strtof" | "strtold", 0) => {
            Some("const char *")
        }
        ("strtol" | "strtoul" | "strtoll" | "strtoull" | "strtod" | "strtof" | "strtold", 1) => {
            Some("char **")
        }
        ("strtol" | "strtoul" | "strtoll" | "strtoull", 2) => Some("int"),
        ("free", 0) => Some("void *"),
        ("realloc", 0) => Some("void *"),
        ("realloc", 1) => Some("size_t"),
        ("fwrite", 0) => Some("const void *"),
        ("fwrite", 1 | 2) => Some("size_t"),
        ("fwrite", 3) => Some("void *"),
        ("fread", 0) => Some("void *"),
        ("fread", 1 | 2) => Some("size_t"),
        ("fread", 3) => Some("void *"),
        ("fputs", 0) => Some("const char *"),
        ("fputs", 1) => Some("void *"),
        ("fputc", 0) => Some("int"),
        ("fputc", 1) => Some("void *"),
        _ => None,
    }
}

pub(crate) fn try_format_typed_ptr_index(
    raw: &str,
    bits: u32,
    fp: Option<&str>,
    var_c_types: &BTreeMap<String, String>,
) -> Option<String> {
    let inner = strip_outer_parens(raw).trim();
    let (lhs, op_ch, rhs) = if let Some((l, r)) = inner.split_once(" + ") {
        (l.trim(), '+', r.trim())
    } else if let Some((l, r)) = inner.split_once(" - ") {
        (l.trim(), '-', r.trim())
    } else {
        return None;
    };
    let lhs_unwrapped = strip_outer_parens(lhs).trim();
    let lhs_clean = lhs_unwrapped.strip_prefix('&').unwrap_or(lhs_unwrapped);
    let is_byte_global = lhs_clean.starts_with("g_")
        && lhs_clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !var_c_types
            .get(lhs_clean)
            .is_some_and(|t| t.trim().starts_with("struct ") && !t.contains('*'));
    let ptr_ty = var_c_types
        .get(lhs_unwrapped)
        .map(String::as_str)
        .or_else(|| is_byte_global.then_some("uint8_t *"))?;
    let trimmed_ty = ptr_ty.trim();
    let elem_bytes = match (fp, bits) {
        (Some("float"), 32) if matches!(trimmed_ty, "float *" | "const float *") => 4u64,
        (Some("double"), 64) if matches!(trimmed_ty, "double *" | "const double *") => 8u64,
        (None, 8)
            if matches!(
                trimmed_ty,
                "uint8_t *"
                    | "const uint8_t *"
                    | "int8_t *"
                    | "const int8_t *"
                    | "char *"
                    | "const char *"
            ) =>
        {
            1
        }
        (None, 16)
            if matches!(
                trimmed_ty,
                "uint16_t *" | "const uint16_t *" | "int16_t *" | "const int16_t *"
            ) =>
        {
            2
        }
        (None, 32)
            if matches!(
                trimmed_ty,
                "uint32_t *" | "const uint32_t *" | "int32_t *" | "const int32_t *"
            ) =>
        {
            4
        }
        (None, 64)
            if matches!(
                trimmed_ty,
                "uint64_t *"
                    | "const uint64_t *"
                    | "int64_t *"
                    | "const int64_t *"
                    | "size_t *"
                    | "const size_t *"
            ) =>
        {
            8
        }
        _ => return None,
    };
    let base_out = if is_byte_global {
        lhs_clean
    } else {
        lhs_unwrapped
    };
    let rhs_clean = strip_outer_parens(rhs).trim();
    if elem_bytes == 1 {
        let rhs_idx = if expr_c_type(rhs_clean, var_c_types)
            .as_deref()
            .is_some_and(is_pointer_c_type)
        {
            format!("(uintptr_t)({rhs_clean})")
        } else {
            rhs_clean.to_owned()
        };
        let idx = if op_ch == '+' {
            rhs_idx
        } else {
            format!("-({rhs_idx})")
        };
        return Some(format!("{base_out}[{idx}]"));
    }
    let clean_num = rhs_clean.trim_end_matches(['u', 'U', 'l', 'L']);
    let off_val = if let Some(hex) = clean_num
        .strip_prefix("0x")
        .or_else(|| clean_num.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        clean_num.parse::<u64>().ok()
    }?;
    if off_val % elem_bytes != 0 {
        return None;
    }
    let idx = off_val / elem_bytes;
    if idx == 0 {
        Some(format!("*{base_out}"))
    } else if op_ch == '+' {
        Some(format!("{base_out}[{idx}]"))
    } else {
        Some(format!("{base_out}[-{idx}]"))
    }
}

pub(super) fn is_narrow_int_expr(expr: &str, var_c_types: &BTreeMap<String, String>) -> bool {
    let t = strip_outer_parens(expr).trim();
    if t.starts_with("(uint8_t)")
        || t.starts_with("(int8_t)")
        || t.starts_with("(uint16_t)")
        || t.starts_with("(int16_t)")
        || t.starts_with("(uint32_t)")
        || t.starts_with("(int32_t)")
        || t.starts_with("(bool)")
    {
        return true;
    }
    var_c_types.get(t).is_some_and(|vty| {
        matches!(
            vty.trim(),
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "bool"
                | "_Bool"
                | "char"
        )
    })
}

pub(super) fn sanitize_scalar_uses_of_struct_locals(
    hir: &mut HirFunction,
    stack_struct_locals: &BTreeMap<String, String>,
    stack_buffer_names: &BTreeSet<String>,
) {
    if stack_struct_locals.is_empty() && stack_buffer_names.is_empty() {
        return;
    }
    let mut protected_exprs = vec![false; hir.expressions.len()];
    for expr in &hir.expressions {
        match &expr.kind {
            ExpressionKind::AddrOf { operand }
            | ExpressionKind::FieldAccess { base: operand, .. }
            | ExpressionKind::ArrayIndex { base: operand, .. } => {
                if let Some(slot) = protected_exprs.get_mut(*operand) {
                    *slot = true;
                }
            }
            _ => {}
        }
    }
    for (idx, expr) in hir.expressions.iter_mut().enumerate() {
        if protected_exprs[idx] || expr.format_override.is_some() {
            continue;
        }
        if let ExpressionKind::Variable { name, .. } = &expr.kind
            && !name.starts_with('&')
            && stack_struct_locals.contains_key(name.as_str())
        {
            expr.format_override = Some(format!("*(uint64_t *)&{name}"));
        }
    }
    // Rewrite bare scalar LHS assignments to array locals (`local_XX = rhs;` -> `*(uint64_t *)local_XX = (uint64_t)(rhs);`).
    for stmt in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut stmt.kind {
            let rendered = render_instruction(&hir.expressions, instruction);
            if let Some((lhs, rhs)) = split_top_level_assign(&rendered)
                && stack_buffer_names.contains(lhs)
            {
                let rhs_clean = rhs.trim();
                let new_rhs = if rhs_clean.starts_with("(uintptr_t)")
                    || rhs_clean.starts_with("(uint64_t)")
                {
                    rhs_clean.to_owned()
                } else {
                    format!("(uint64_t)({})", strip_outer_parens(rhs_clean))
                };
                instruction.format_override = Some(format!("*(uint64_t *){lhs} = {new_rhs};"));
            }
        }
    }
    let rewrite_str = |s: &str| -> Option<String> {
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0usize;
        let mut changed = false;
        let mut in_quotes = false;
        while i < bytes.len() {
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_quotes = !in_quotes;
                out.push('"');
                i += 1;
                continue;
            }
            if !in_quotes && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &s[start..i];
                if stack_struct_locals.contains_key(ident) {
                    let prev_non_ws = s[..start].trim_end();
                    let next_non_ws = s[i..].trim_start();
                    let is_addr_or_member = prev_non_ws.ends_with('&')
                        || prev_non_ws.ends_with('.')
                        || prev_non_ws.ends_with("->")
                        || next_non_ws.starts_with('.')
                        || next_non_ws.starts_with('[')
                        || next_non_ws.starts_with("->");
                    if !is_addr_or_member {
                        out.push_str("*(uint64_t *)&");
                        out.push_str(ident);
                        changed = true;
                        continue;
                    }
                }
                out.push_str(ident);
                continue;
            }
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        changed.then_some(out)
    };
    for expr in &mut hir.expressions {
        if let Some(ov) = &mut expr.format_override
            && let Some(rewritten) = rewrite_str(ov)
        {
            *ov = rewritten;
        }
    }
    for stmt in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut stmt.kind
            && let Some(ov) = &mut instruction.format_override
            && let Some(rewritten) = rewrite_str(ov)
        {
            *ov = rewritten;
        }
    }
}

pub(crate) fn is_fn_ptr_c_type(ty: &str) -> bool {
    let t = ty.trim();
    t == "fn_ptr_t" || t.contains("(*)")
}

pub(crate) fn is_pointer_c_type(ty: &str) -> bool {
    let t = ty.trim();
    t.contains('*') || t.ends_with("[]") || t == "fn_ptr_t"
}

pub(crate) fn is_array_c_type(ty: &str) -> bool {
    let t = ty.trim();
    t.ends_with(']') && t.contains('[')
}

pub(crate) fn is_pointer_or_array_c_type(ty: &str) -> bool {
    is_pointer_c_type(ty) || is_array_c_type(ty)
}

fn array_decayed_ptr_type(ty: &str) -> Option<String> {
    let t = ty.trim();
    let idx = t.find('[')?;
    if !t.ends_with(']') {
        return None;
    }
    let elem = t[..idx].trim();
    if elem.is_empty() {
        return None;
    }
    Some(format!("{elem} *"))
}

pub(super) fn pointer_elem_size(ty: &str) -> Option<u64> {
    if !is_pointer_c_type(ty) {
        return None;
    }
    let trimmed = ty.trim();
    if trimmed.contains("**") || is_fn_ptr_c_type(trimmed) {
        return None;
    }
    if trimmed.contains("struct ") || trimmed.contains("union ") {
        return None;
    }
    let base = trimmed
        .trim_end_matches('*')
        .trim()
        .strip_prefix("const ")
        .unwrap_or_else(|| trimmed.trim_end_matches('*').trim())
        .trim();
    match base {
        "uint8_t" | "int8_t" | "char" | "unsigned char" | "signed char" => Some(1),
        "uint16_t" | "int16_t" | "short" | "unsigned short" => Some(2),
        "uint32_t" | "int32_t" | "int" | "unsigned int" | "float" => Some(4),
        "uint64_t" | "int64_t" | "long" | "unsigned long" | "long long" | "unsigned long long"
        | "double" | "size_t" | "ssize_t" | "uintptr_t" | "intptr_t" => Some(8),
        _ => None,
    }
}

pub(super) fn extract_leading_ptr_cast(s: &str) -> Option<String> {
    let t = s.trim_start();
    if !t.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    let mut close_idx = None;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = close_idx?;
    let inside = t[1..end].trim();
    if inside.starts_with('(') || !(inside.ends_with('*') || is_fn_ptr_c_type(inside)) {
        return None;
    }
    let after = t[end + 1..].trim_start();
    if after.is_empty()
        || after.starts_with('+')
        || after.starts_with('-')
        || after.starts_with("*=")
        || after.starts_with('/')
        || after.starts_with('%')
        || after.starts_with("&&")
        || after.starts_with('|')
        || after.starts_with('^')
        || after.starts_with('<')
        || after.starts_with('>')
        || after.starts_with('=')
        || after.starts_with('!')
        || after.starts_with(')')
    {
        return None;
    }
    Some(inside.to_owned())
}

pub(super) fn is_metadata_section_name(name: &str) -> bool {
    matches!(
        name,
        ".interp"
            | ".hash"
            | ".gnu.hash"
            | ".dynsym"
            | ".dynstr"
            | ".gnu.version"
            | ".gnu.version_r"
            | ".gnu.version_d"
            | ".eh_frame"
            | ".eh_frame_hdr"
            | ".gcc_except_table"
            | ".dynamic"
            | ".shstrtab"
            | ".symtab"
            | ".strtab"
            | ".comment"
            | ".init_array"
            | ".fini_array"
            | ".preinit_array"
            | ".plt"
            | ".plt.got"
            | ".plt.sec"
            | "__LINKEDIT"
    ) || name.starts_with(".note")
        || name.starts_with(".rela")
        || name.starts_with(".rel.")
        || name.starts_with(".debug")
        || name.starts_with(".eh_frame")
}

pub(super) fn is_address_context(op: Op, slot: usize) -> bool {
    !matches!(
        op,
        Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Mul
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem
    ) && !(op == Op::Sub && slot == 1)
}

pub(super) fn is_byte_pointer_c_type(ty: &str) -> bool {
    let norm = normalize_c_type(ty);
    matches!(
        norm.as_str(),
        "uint8_t *"
            | "int8_t *"
            | "char *"
            | "const uint8_t *"
            | "const int8_t *"
            | "const char *"
            | "uint8_t[]"
            | "int8_t[]"
            | "char[]"
    )
}

pub(crate) fn c_preamble_std_prototype(name: &str) -> Option<&'static str> {
    Some(match name {
        // ISO C11 <string.h>
        "memcpy" => "extern void *memcpy(void *, const void *, size_t);",
        "memmove" => "extern void *memmove(void *, const void *, size_t);",
        "memset" => "extern void *memset(void *, int, size_t);",
        "memcmp" => "extern int memcmp(const void *, const void *, size_t);",
        "memchr" => "extern void *memchr(const void *, int, size_t);",
        "strcpy" => "extern char *strcpy(char *, const char *);",
        "strncpy" => "extern char *strncpy(char *, const char *, size_t);",
        "strcat" => "extern char *strcat(char *, const char *);",
        "strncat" => "extern char *strncat(char *, const char *, size_t);",
        "strcmp" => "extern int strcmp(const char *, const char *);",
        "strncmp" => "extern int strncmp(const char *, const char *, size_t);",
        "strcoll" => "extern int strcoll(const char *, const char *);",
        "strxfrm" => "extern size_t strxfrm(char *, const char *, size_t);",
        "strchr" => "extern char *strchr(const char *, int);",
        "strrchr" => "extern char *strrchr(const char *, int);",
        "strcspn" => "extern size_t strcspn(const char *, const char *);",
        "strspn" => "extern size_t strspn(const char *, const char *);",
        "strpbrk" => "extern char *strpbrk(const char *, const char *);",
        "strstr" => "extern char *strstr(const char *, const char *);",
        "strtok" => "extern char *strtok(char *, const char *);",
        "strerror" => "extern char *strerror(int);",
        "strlen" => "extern size_t strlen(const char *);",
        // ISO C11 <stdlib.h>
        "malloc" => "extern void *malloc(size_t);",
        "calloc" => "extern void *calloc(size_t, size_t);",
        "realloc" => "extern void *realloc(void *, size_t);",
        "free" => "extern void free(void *);",
        "abort" => "extern void abort(void);",
        "exit" => "extern void exit(int);",
        "_Exit" => "extern void _Exit(int);",
        "atexit" => "extern int atexit(void (*)(void));",
        "quick_exit" => "extern void quick_exit(int);",
        "at_quick_exit" => "extern int at_quick_exit(void (*)(void));",
        "aligned_alloc" => "extern void *aligned_alloc(size_t, size_t);",
        "getenv" => "extern char *getenv(const char *);",
        "system" => "extern int system(const char *);",
        "rand" => "extern int rand(void);",
        "srand" => "extern void srand(unsigned int);",
        "qsort" => {
            "extern void qsort(void *, size_t, size_t, int (*)(const void *, const void *));"
        }
        "bsearch" => {
            "extern void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));"
        }
        "abs" => "extern int abs(int);",
        "labs" => "extern long labs(long);",
        "llabs" => "extern long long llabs(long long);",
        "strtol" => "extern long strtol(const char *, char **, int);",
        "strtoul" => "extern unsigned long strtoul(const char *, char **, int);",
        "strtoll" => "extern long long strtoll(const char *, char **, int);",
        "strtoull" => "extern unsigned long long strtoull(const char *, char **, int);",
        "strtod" => "extern double strtod(const char *, char **);",
        "strtof" => "extern float strtof(const char *, char **);",
        "strtold" => "extern long double strtold(const char *, char **);",
        "atoi" => "extern int atoi(const char *);",
        "atol" => "extern long atol(const char *);",
        "atoll" => "extern long long atoll(const char *);",
        "atof" => "extern double atof(const char *);",
        "mblen" => "extern int mblen(const char *, size_t);",
        "mbtowc" => "extern int mbtowc(wchar_t *, const char *, size_t);",
        "wctomb" => "extern int wctomb(char *, wchar_t);",
        "mbstowcs" => "extern size_t mbstowcs(wchar_t *, const char *, size_t);",
        "wcstombs" => "extern size_t wcstombs(char *, const wchar_t *, size_t);",
        // ISO C11 <stdio.h> stream helpers (FILE * modeled as void * to avoid requiring <stdio.h>;
        // printf/fopen/etc. intentionally excluded to match existing preamble contract tests).
        "fwrite" => "extern size_t fwrite(const void *, size_t, size_t, void *);",
        "fread" => "extern size_t fread(void *, size_t, size_t, void *);",
        "fputs" => "extern int fputs(const char *, void *);",
        "fgets" => "extern char *fgets(char *, int, void *);",
        "fflush" => "extern int fflush(void *);",
        "fputc" => "extern int fputc(int, void *);",
        "putc" => "extern int putc(int, void *);",
        "putchar" => "extern int putchar(int);",
        "puts" => "extern int puts(const char *);",
        "strftime" => "extern size_t strftime(char *, size_t, const char *, const void *);",
        "fgetc" => "extern int fgetc(void *);",
        "fclose" => "extern int fclose(void *);",
        "fseek" => "extern int fseek(void *, long, int);",
        "ftell" => "extern long ftell(void *);",
        "rewind" => "extern void rewind(void *);",
        "feof" => "extern int feof(void *);",
        "ferror" => "extern int ferror(void *);",
        "clearerr" => "extern void clearerr(void *);",
        other => return linux_syscall_signature(other).map(|(proto, _)| proto),
    })
}

pub(super) fn linux_syscall_signature(
    name: &str,
) -> Option<(&'static str, &'static [&'static str])> {
    Some(match name {
        "sys_read" => (
            "extern int64_t sys_read(int, void *, size_t);",
            &["int", "void *", "size_t"],
        ),
        "sys_write" => (
            "extern int64_t sys_write(int, const void *, size_t);",
            &["int", "const void *", "size_t"],
        ),
        "sys_open" => (
            "extern int64_t sys_open(const char *, int, int);",
            &["const char *", "int", "int"],
        ),
        "sys_close" => ("extern int64_t sys_close(int);", &["int"]),
        "sys_stat" | "sys_lstat" => (
            match name {
                "sys_stat" => "extern int64_t sys_stat(const char *, void *);",
                _ => "extern int64_t sys_lstat(const char *, void *);",
            },
            &["const char *", "void *"],
        ),
        "sys_fstat" => ("extern int64_t sys_fstat(int, void *);", &["int", "void *"]),
        "sys_poll" => (
            "extern int64_t sys_poll(void *, size_t, int);",
            &["void *", "size_t", "int"],
        ),
        "sys_lseek" => (
            "extern int64_t sys_lseek(int, int64_t, int);",
            &["int", "int64_t", "int"],
        ),
        "sys_mmap" => (
            "extern int64_t sys_mmap(void *, size_t, int, int, int, int64_t);",
            &["void *", "size_t", "int", "int", "int", "int64_t"],
        ),
        "sys_mprotect" => (
            "extern int64_t sys_mprotect(void *, size_t, int);",
            &["void *", "size_t", "int"],
        ),
        "sys_munmap" => (
            "extern int64_t sys_munmap(void *, size_t);",
            &["void *", "size_t"],
        ),
        "sys_brk" => ("extern int64_t sys_brk(void *);", &["void *"]),
        "sys_rt_sigaction" => (
            "extern int64_t sys_rt_sigaction(int, const void *, void *, size_t);",
            &["int", "const void *", "void *", "size_t"],
        ),
        "sys_rt_sigprocmask" => (
            "extern int64_t sys_rt_sigprocmask(int, const void *, void *, size_t);",
            &["int", "const void *", "void *", "size_t"],
        ),
        "sys_rt_sigreturn" => ("extern int64_t sys_rt_sigreturn(void);", &[]),
        "sys_ioctl" => (
            "extern int64_t sys_ioctl(int, uint64_t, void *);",
            &["int", "uint64_t", "void *"],
        ),
        "sys_pread64" => (
            "extern int64_t sys_pread64(int, void *, size_t, int64_t);",
            &["int", "void *", "size_t", "int64_t"],
        ),
        "sys_pwrite64" => (
            "extern int64_t sys_pwrite64(int, const void *, size_t, int64_t);",
            &["int", "const void *", "size_t", "int64_t"],
        ),
        "sys_writev" => (
            "extern int64_t sys_writev(int, const void *, int);",
            &["int", "const void *", "int"],
        ),
        "sys_access" => (
            "extern int64_t sys_access(const char *, int);",
            &["const char *", "int"],
        ),
        "sys_pipe" => ("extern int64_t sys_pipe(int *);", &["int *"]),
        "sys_sched_yield" => ("extern int64_t sys_sched_yield(void);", &[]),
        "sys_dup" => ("extern int64_t sys_dup(int);", &["int"]),
        "sys_dup2" => ("extern int64_t sys_dup2(int, int);", &["int", "int"]),
        "sys_nanosleep" => (
            "extern int64_t sys_nanosleep(const void *, void *);",
            &["const void *", "void *"],
        ),
        "sys_getpid" => ("extern int64_t sys_getpid(void);", &[]),
        "sys_socket" => (
            "extern int64_t sys_socket(int, int, int);",
            &["int", "int", "int"],
        ),
        "sys_connect" => (
            "extern int64_t sys_connect(int, const void *, uint32_t);",
            &["int", "const void *", "uint32_t"],
        ),
        "sys_clone" => (
            "extern int64_t sys_clone(uint64_t, void *, int *, int *, uint64_t);",
            &["uint64_t", "void *", "int *", "int *", "uint64_t"],
        ),
        "sys_fork" => ("extern int64_t sys_fork(void);", &[]),
        "sys_execve" => (
            "extern int64_t sys_execve(const char *, const void *, const void *);",
            &["const char *", "const void *", "const void *"],
        ),
        "sys_exit" => ("extern int64_t sys_exit(int);", &["int"]),
        "sys_wait4" => (
            "extern int64_t sys_wait4(int, int *, int, void *);",
            &["int", "int *", "int", "void *"],
        ),
        "sys_kill" => ("extern int64_t sys_kill(int, int);", &["int", "int"]),
        "sys_uname" => ("extern int64_t sys_uname(void *);", &["void *"]),
        "sys_fcntl" => (
            "extern int64_t sys_fcntl(int, int, uint64_t);",
            &["int", "int", "uint64_t"],
        ),
        "sys_getcwd" => (
            "extern int64_t sys_getcwd(char *, size_t);",
            &["char *", "size_t"],
        ),
        "sys_chdir" => ("extern int64_t sys_chdir(const char *);", &["const char *"]),
        "sys_unlink" => (
            "extern int64_t sys_unlink(const char *);",
            &["const char *"],
        ),
        "sys_readlink" => (
            "extern int64_t sys_readlink(const char *, char *, size_t);",
            &["const char *", "char *", "size_t"],
        ),
        "sys_gettimeofday" => (
            "extern int64_t sys_gettimeofday(void *, void *);",
            &["void *", "void *"],
        ),
        "sys_getuid" => ("extern int64_t sys_getuid(void);", &[]),
        "sys_getgid" => ("extern int64_t sys_getgid(void);", &[]),
        "sys_geteuid" => ("extern int64_t sys_geteuid(void);", &[]),
        "sys_getegid" => ("extern int64_t sys_getegid(void);", &[]),
        "sys_arch_prctl" => (
            "extern int64_t sys_arch_prctl(int, uint64_t);",
            &["int", "uint64_t"],
        ),
        "sys_gettid" => ("extern int64_t sys_gettid(void);", &[]),
        "sys_tkill" => ("extern int64_t sys_tkill(int, int);", &["int", "int"]),
        "sys_futex" => (
            "extern int64_t sys_futex(uint32_t *, int, uint32_t, const void *, uint32_t *, uint32_t);",
            &[
                "uint32_t *",
                "int",
                "uint32_t",
                "const void *",
                "uint32_t *",
                "uint32_t",
            ],
        ),
        "sys_set_tid_address" => ("extern int64_t sys_set_tid_address(int *);", &["int *"]),
        "sys_clock_gettime" => (
            "extern int64_t sys_clock_gettime(int, void *);",
            &["int", "void *"],
        ),
        "sys_exit_group" => ("extern int64_t sys_exit_group(int);", &["int"]),
        "sys_tgkill" => (
            "extern int64_t sys_tgkill(int, int, int);",
            &["int", "int", "int"],
        ),
        "sys_openat" => (
            "extern int64_t sys_openat(int, const char *, int, int);",
            &["int", "const char *", "int", "int"],
        ),
        "sys_newfstatat" => (
            "extern int64_t sys_newfstatat(int, const char *, void *, int);",
            &["int", "const char *", "void *", "int"],
        ),
        "sys_set_robust_list" => (
            "extern int64_t sys_set_robust_list(void *, size_t);",
            &["void *", "size_t"],
        ),
        "sys_dup3" => (
            "extern int64_t sys_dup3(int, int, int);",
            &["int", "int", "int"],
        ),
        "sys_pipe2" => ("extern int64_t sys_pipe2(int *, int);", &["int *", "int"]),
        "sys_prlimit64" => (
            "extern int64_t sys_prlimit64(int, int, const void *, void *);",
            &["int", "int", "const void *", "void *"],
        ),
        "sys_getrandom" => (
            "extern int64_t sys_getrandom(void *, size_t, unsigned int);",
            &["void *", "size_t", "unsigned int"],
        ),
        _ => return None,
    })
}

pub(crate) fn is_c_preamble_std_func(name: &str) -> bool {
    c_preamble_std_prototype(name).is_some() || matches!(name, "div" | "ldiv" | "lldiv")
}

pub(super) fn is_simd_reg_ident(name: &str) -> bool {
    let valid_idx = |rest: &str| rest.parse::<u8>().is_ok_and(|n| n <= 31);
    name.strip_prefix("xmm").is_some_and(valid_idx)
        || name.strip_prefix("ymm").is_some_and(valid_idx)
        || name.strip_prefix("zmm").is_some_and(valid_idx)
        || name.strip_prefix('v').is_some_and(valid_idx)
        || name.strip_prefix('q').is_some_and(valid_idx)
}

pub(super) fn is_unmapped_live_in_reg_ident(name: &str) -> bool {
    matches!(
        name,
        "fs_base"
            | "gs_base"
            | "tp"
            | "tpidr_el0"
            | "st0"
            | "st1"
            | "st2"
            | "st3"
            | "st4"
            | "st5"
            | "st6"
            | "st7"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "bp"
            | "al"
            | "ah"
            | "bl"
            | "bh"
            | "cl"
            | "ch"
            | "dl"
            | "dh"
            | "sp"
            | "lr"
            | "pc"
            | "fp"
            | "gp"
            | "ra"
            | "at"
            | "lo"
            | "hi"
            | "t8"
            | "t9"
            | "a0"
            | "a1"
            | "a2"
            | "a3"
            | "a4"
            | "a5"
            | "a6"
            | "a7"
            | "nzcv"
            | "fpimm"
    ) || name.split_once('_').is_some_and(|(pfx, suf)| {
        !suf.is_empty()
            && suf.chars().all(|c| c.is_ascii_digit())
            && matches!(
                pfx,
                "rax"
                    | "rbx"
                    | "rcx"
                    | "rdx"
                    | "rsi"
                    | "rdi"
                    | "rbp"
                    | "rsp"
                    | "gp"
                    | "ra"
                    | "at"
                    | "lo"
                    | "hi"
                    | "t8"
                    | "t9"
                    | "sp"
                    | "fp"
                    | "a0"
                    | "a1"
                    | "a2"
                    | "a3"
                    | "a4"
                    | "a5"
                    | "a6"
                    | "a7"
            )
            || (!suf.is_empty()
                && suf.chars().all(|c| c.is_ascii_digit())
                && ((pfx
                    .strip_prefix('r')
                    .and_then(|s| s.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
                    .is_some_and(|n| (8..=15).contains(&n)))
                    || (pfx
                        .strip_prefix('x')
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|n| n <= 30))
                    || (pfx
                        .strip_prefix('w')
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|n| n <= 30))
                    || (pfx
                        .strip_prefix('t')
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|n| n <= 9))
                    || (pfx
                        .strip_prefix('f')
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|n| n <= 31))))
    }) || name
        .strip_prefix('r')
        .and_then(|s| s.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
        .is_some_and(|n| (8..=15).contains(&n))
        || name
            .strip_prefix('x')
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n <= 30)
        || name
            .strip_prefix('w')
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n <= 30)
        || name
            .strip_prefix('t')
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n <= 9)
        || name
            .strip_prefix(['d', 's', 'h', 'b', 'f'])
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n <= 31)
        || is_simd_reg_ident(name)
}

pub(super) fn is_unmapped_live_in_reg_ident_for_arch(
    name: &str,
    arch: zeus_core::arch::Architecture,
) -> bool {
    use zeus_core::arch::Architecture;
    match arch {
        Architecture::X86 | Architecture::X86_64 => {
            matches!(
                name,
                "fs_base"
                    | "gs_base"
                    | "st0"
                    | "st1"
                    | "st2"
                    | "st3"
                    | "st4"
                    | "st5"
                    | "st6"
                    | "st7"
                    | "rax"
                    | "rbx"
                    | "rcx"
                    | "rdx"
                    | "rsi"
                    | "rdi"
                    | "rbp"
                    | "rsp"
                    | "eax"
                    | "ebx"
                    | "ecx"
                    | "edx"
                    | "esi"
                    | "edi"
                    | "ebp"
                    | "esp"
                    | "ax"
                    | "bx"
                    | "cx"
                    | "dx"
                    | "si"
                    | "di"
                    | "bp"
                    | "al"
                    | "ah"
                    | "bl"
                    | "bh"
                    | "cl"
                    | "ch"
                    | "dl"
                    | "dh"
            ) || name.split_once('_').is_some_and(|(pfx, suf)| {
                !suf.is_empty()
                    && suf.chars().all(|c| c.is_ascii_digit())
                    && (matches!(
                        pfx,
                        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
                    ) || pfx
                        .strip_prefix('r')
                        .and_then(|s| s.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
                        .is_some_and(|n| (8..=15).contains(&n)))
            }) || name
                .strip_prefix('r')
                .and_then(|s| s.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
                .is_some_and(|n| (8..=15).contains(&n))
                || is_simd_reg_ident(name)
        }
        Architecture::Xtensa => {
            let base = name
                .split_once('_')
                .filter(|(_, suf)| !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit()))
                .map_or(name, |(pfx, _)| pfx);
            matches!(base, "sar" | "lbeg" | "lend" | "lcount" | "flags")
                || base
                    .strip_prefix(['a', 'f', 'b'])
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 15)
        }
        Architecture::Arm | Architecture::Thumb => {
            let base = name
                .split_once('_')
                .filter(|(_, suf)| !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit()))
                .map_or(name, |(pfx, _)| pfx);
            matches!(
                base,
                "sp" | "lr" | "pc" | "cpsr" | "apsr" | "fpscr" | "ip" | "fp" | "sl" | "sb"
            ) || base
                .strip_prefix(['r', 'q'])
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|n| n <= 15)
                || base
                    .strip_prefix(['s', 'd'])
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 31)
                || is_simd_reg_ident(name)
        }
        Architecture::Mips32 | Architecture::Mips64 => {
            let base = name
                .split_once('_')
                .filter(|(_, suf)| !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit()))
                .map_or(name, |(pfx, _)| pfx);
            matches!(
                base,
                "zero"
                    | "at"
                    | "v0"
                    | "v1"
                    | "a0"
                    | "a1"
                    | "a2"
                    | "a3"
                    | "t0"
                    | "t1"
                    | "t2"
                    | "t3"
                    | "t4"
                    | "t5"
                    | "t6"
                    | "t7"
                    | "t8"
                    | "t9"
                    | "s0"
                    | "s1"
                    | "s2"
                    | "s3"
                    | "s4"
                    | "s5"
                    | "s6"
                    | "s7"
                    | "s8"
                    | "k0"
                    | "k1"
                    | "gp"
                    | "sp"
                    | "fp"
                    | "ra"
                    | "hi"
                    | "lo"
            ) || base
                .strip_prefix(['f', 'r'])
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|n| n <= 31)
        }
        Architecture::RiscV32 | Architecture::RiscV64 => {
            let base = name
                .split_once('_')
                .filter(|(_, suf)| !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit()))
                .map_or(name, |(pfx, _)| pfx);
            matches!(base, "zero" | "ra" | "sp" | "gp" | "tp" | "fp")
                || base
                    .strip_prefix(['x', 'f'])
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 31)
                || base
                    .strip_prefix('t')
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 6)
                || base
                    .strip_prefix(['s', 'a'])
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 11)
                || base
                    .strip_prefix("fa")
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 7)
                || base
                    .strip_prefix("fs")
                    .or_else(|| base.strip_prefix("ft"))
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 11)
        }
        Architecture::Wasm => {
            let base = name
                .split_once('_')
                .filter(|(_, suf)| !suf.is_empty() && suf.chars().all(|c| c.is_ascii_digit()))
                .map_or(name, |(pfx, _)| pfx);
            base == "sp"
                || base
                    .strip_prefix('r')
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 31)
                || base
                    .strip_prefix('l')
                    .and_then(|s| s.parse::<u8>().ok())
                    .is_some_and(|n| n <= 63)
        }
        _ => is_unmapped_live_in_reg_ident(name),
    }
}

pub(crate) fn collect_struct_field_types(
    struct_defs: &[String],
) -> BTreeMap<(String, String), String> {
    struct Scope {
        entries: Vec<(String, String)>,
    }

    let mut map = BTreeMap::new();
    for def in struct_defs {
        let mut lines = def.lines();
        let Some(head) = lines.next() else {
            continue;
        };
        if let Some((before_open, rest)) = head.split_once(" { ")
            && let Some((kw, sname)) = before_open
                .strip_prefix("struct __attribute__((packed)) ")
                .or_else(|| before_open.strip_prefix("struct "))
                .map(|n| ("struct", n))
                .or_else(|| {
                    before_open
                        .strip_prefix("union __attribute__((packed)) ")
                        .or_else(|| before_open.strip_prefix("union "))
                        .map(|n| ("union", n))
                })
            && let Some(fields_str) = rest.strip_suffix(" };")
            && !fields_str.contains('{')
        {
            let struct_key = format!("{kw} {}", sname.trim());
            for (fname, fty) in parse_c_field_decls(fields_str.trim()) {
                map.insert((struct_key.clone(), fname), fty);
            }
            continue;
        }
        if let Some((before_open, rest)) = head.split_once(" { ")
            && let Some((kw, sname)) = before_open
                .strip_prefix("struct ")
                .map(|n| ("struct", n))
                .or_else(|| before_open.strip_prefix("union ").map(|n| ("union", n)))
            && let Some(fields_str) = rest.strip_suffix(" };")
            && fields_str.contains("union { ")
        {
            let struct_key = format!("{kw} {}", sname.trim());
            let mut cursor = fields_str.trim();
            while !cursor.is_empty() {
                let ct = cursor.trim_start();
                if let Some(u_pos) = ct.find("union { ") {
                    let prefix = ct[..u_pos].trim();
                    if !prefix.is_empty() {
                        for (fname, fty) in parse_c_field_decls(prefix) {
                            map.insert((struct_key.clone(), fname), fty);
                        }
                    }
                    let after_u = &ct[u_pos + "union { ".len()..];
                    // Find matching '}' for this union (nesting depth 1).
                    let mut depth = 1usize;
                    let mut end_u = None;
                    for (idx, ch) in after_u.char_indices() {
                        if ch == '{' {
                            depth += 1;
                        } else if ch == '}' {
                            depth -= 1;
                            if depth == 0 {
                                end_u = Some(idx);
                                break;
                            }
                        }
                    }
                    let Some(eu) = end_u else {
                        break;
                    };
                    let body = &after_u[..eu];
                    let after_close = &after_u[eu + 1..];
                    let (close_part, tail) = match after_close.find(';') {
                        Some(semi) => (&after_close[..semi], &after_close[semi + 1..]),
                        None => (after_close, ""),
                    };
                    let uname = close_part
                        .trim()
                        .trim_start_matches("__attribute__((packed))")
                        .trim()
                        .trim_end_matches("__attribute__((packed))")
                        .trim();
                    let mut rest_seg = body.trim();
                    while !rest_seg.is_empty() {
                        let rt = rest_seg.trim_start();
                        if let Some(after_hdr) = rt
                            .strip_prefix("struct { ")
                            .or_else(|| rt.strip_prefix("union { "))
                        {
                            let Some((member_decl, inner_after)) = after_hdr.split_once('}') else {
                                break;
                            };
                            let (inner_sname, itail) = match inner_after.find(';') {
                                Some(semi) => (&inner_after[..semi], &inner_after[semi + 1..]),
                                None => (inner_after, ""),
                            };
                            let inner_sname = inner_sname
                                .trim()
                                .trim_start_matches("__attribute__((packed))")
                                .trim()
                                .trim_end_matches("__attribute__((packed))")
                                .trim();
                            for (fname, fty) in parse_c_field_decls(member_decl.trim()) {
                                let key = if inner_sname.is_empty() {
                                    format!("{uname}.{fname}")
                                } else {
                                    format!("{uname}.{inner_sname}.{fname}")
                                };
                                map.insert((struct_key.clone(), key), fty);
                            }
                            rest_seg = itail;
                        } else if let Some(semi) = rt.find(';') {
                            for (fname, fty) in parse_c_field_decls(rt[..semi].trim()) {
                                map.insert((struct_key.clone(), format!("{uname}.{fname}")), fty);
                            }
                            rest_seg = &rt[semi + 1..];
                        } else {
                            break;
                        }
                    }
                    cursor = tail;
                } else {
                    for (fname, fty) in parse_c_field_decls(ct) {
                        map.insert((struct_key.clone(), fname), fty);
                    }
                    break;
                }
            }
            continue;
        }
        let mut raw_lines: Vec<String> = Vec::new();
        let mut first_line = head.to_owned();
        if let Some((before_open, rest)) = head.split_once(" { ") {
            first_line = format!("{before_open} {{");
            raw_lines.push(rest.to_owned());
        }
        for l in lines {
            raw_lines.push(l.to_owned());
        }
        if let Some(last) = raw_lines.last_mut()
            && let Some(stripped) = last.trim_end().strip_suffix(" };")
        {
            *last = stripped.to_owned();
            raw_lines.push("};".to_owned());
        }
        let Some(struct_key) = first_line
            .strip_prefix("struct __attribute__((packed)) ")
            .or_else(|| first_line.strip_prefix("struct "))
            .and_then(|r| r.strip_suffix(" {"))
            .map(|n| format!("struct {n}"))
            .or_else(|| {
                first_line
                    .strip_prefix("union ")
                    .and_then(|r| r.strip_suffix(" {"))
                    .map(|n| format!("union {n}"))
            })
        else {
            continue;
        };
        let mut stack: Vec<Scope> = Vec::new();
        for raw_line in &raw_lines {
            let line = raw_line.trim();
            if line == "};" {
                break;
            }
            if line.starts_with("union { ")
                && line.contains("} ")
                && line.ends_with(';')
                && let Some(after_u) = line.strip_prefix("union { ")
                && let Some((body, close_part)) = after_u.rsplit_once('}')
            {
                let uname = close_part
                    .trim_end_matches(';')
                    .trim()
                    .trim_start_matches("__attribute__((packed))")
                    .trim()
                    .trim_end_matches("__attribute__((packed))")
                    .trim();
                let mut rest_seg = body.trim();
                while !rest_seg.is_empty() {
                    let rt = rest_seg.trim_start();
                    if rt.is_empty() {
                        break;
                    }
                    if let Some(after_hdr) = rt
                        .strip_prefix("struct { ")
                        .or_else(|| rt.strip_prefix("union { "))
                    {
                        let Some((member_decl, after_close)) = after_hdr.split_once('}') else {
                            break;
                        };
                        let (inner_sname, tail) = match after_close.find(';') {
                            Some(semi) => (&after_close[..semi], &after_close[semi + 1..]),
                            None => (after_close, ""),
                        };
                        let inner_sname = inner_sname
                            .trim()
                            .trim_start_matches("__attribute__((packed))")
                            .trim()
                            .trim_end_matches("__attribute__((packed))")
                            .trim();
                        for (fname, fty) in parse_c_field_decls(member_decl.trim()) {
                            let key = if inner_sname.is_empty() {
                                format!("{uname}.{fname}")
                            } else {
                                format!("{uname}.{inner_sname}.{fname}")
                            };
                            if let Some(parent) = stack.last_mut() {
                                parent.entries.push((key, fty));
                            } else {
                                map.insert((struct_key.clone(), key), fty);
                            }
                        }
                        rest_seg = tail;
                    } else if let Some(semi) = rt.find(';') {
                        for (fname, fty) in parse_c_field_decls(rt[..semi].trim()) {
                            let key = format!("{uname}.{fname}");
                            if let Some(parent) = stack.last_mut() {
                                parent.entries.push((key, fty));
                            } else {
                                map.insert((struct_key.clone(), key), fty);
                            }
                        }
                        rest_seg = &rt[semi + 1..];
                    } else {
                        break;
                    }
                }
                continue;
            }
            if line == "union {" || line == "struct {" {
                stack.push(Scope {
                    entries: Vec::new(),
                });
                continue;
            }
            if !stack.is_empty() && line.starts_with("} ") {
                let sname_close = line[2..]
                    .trim_end_matches(';')
                    .trim()
                    .trim_start_matches("__attribute__((packed))")
                    .trim()
                    .trim_end_matches("__attribute__((packed))")
                    .trim();
                let popped = stack.pop().unwrap();
                if let Some(parent) = stack.last_mut() {
                    for (mpath, mty) in popped.entries {
                        let key = if sname_close.is_empty() {
                            mpath
                        } else {
                            format!("{sname_close}.{mpath}")
                        };
                        parent.entries.push((key, mty));
                    }
                } else {
                    for (mpath, mty) in popped.entries {
                        let key = if sname_close.is_empty() {
                            mpath
                        } else {
                            format!("{sname_close}.{mpath}")
                        };
                        map.insert((struct_key.clone(), key), mty);
                    }
                }
                continue;
            }
            if !stack.is_empty() && (line.starts_with("struct { uint8_t _p") || !line.contains('{'))
            {
                let mut rest_seg = line;
                while !rest_seg.is_empty() {
                    let rt = rest_seg.trim_start();
                    if rt.is_empty() {
                        break;
                    }
                    if let Some(after_hdr) = rt
                        .strip_prefix("struct { ")
                        .or_else(|| rt.strip_prefix("union { "))
                    {
                        let Some((member_decl, after_close)) = after_hdr.split_once('}') else {
                            break;
                        };
                        let (inner_sname, tail) = match after_close.find(';') {
                            Some(semi) => (&after_close[..semi], &after_close[semi + 1..]),
                            None => (after_close, ""),
                        };
                        let inner_sname = inner_sname
                            .trim()
                            .trim_start_matches("__attribute__((packed))")
                            .trim()
                            .trim_end_matches("__attribute__((packed))")
                            .trim();
                        for (fname, fty) in parse_c_field_decls(member_decl.trim()) {
                            if let Some(cur) = stack.last_mut() {
                                let key = if inner_sname.is_empty() {
                                    fname
                                } else {
                                    format!("{inner_sname}.{fname}")
                                };
                                cur.entries.push((key, fty));
                            }
                        }
                        rest_seg = tail;
                    } else if let Some(semi) = rt.find(';') {
                        let decl = rt[..semi].trim();
                        for (fname, fty) in parse_c_field_decls(decl) {
                            if let Some(cur) = stack.last_mut() {
                                cur.entries.push((fname, fty));
                            }
                        }
                        rest_seg = &rt[semi + 1..];
                    } else {
                        break;
                    }
                }
                continue;
            }
            if line == "};" || line.is_empty() {
                continue;
            }
            for (fname, fty) in parse_c_field_decls(line) {
                if let Some(cur) = stack.last_mut() {
                    cur.entries.push((fname, fty));
                } else {
                    map.insert((struct_key.clone(), fname), fty);
                }
            }
        }
    }
    // Transitively flatten member paths across hoisted helper structs/unions.
    for _pass in 0..3 {
        let mut to_add: Vec<((String, String), String)> = Vec::new();
        for ((parent_key, fname), fty) in &map {
            let clean_ty = fty.trim();
            if (clean_ty.starts_with("struct ") || clean_ty.starts_with("union "))
                && !clean_ty.contains('*')
                && !clean_ty.contains('[')
            {
                for ((child_parent, child_name), child_ty) in &map {
                    if child_parent == clean_ty {
                        let full = format!("{fname}.{child_name}");
                        if !map.contains_key(&(parent_key.clone(), full.clone())) {
                            to_add.push(((parent_key.clone(), full), child_ty.clone()));
                        }
                    }
                }
            }
        }
        if to_add.is_empty() {
            break;
        }
        for (k, v) in to_add {
            map.insert(k, v);
        }
    }
    map
}

pub(super) fn parse_c_field_decls(decl: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    for raw_seg in decl.split(';') {
        let body = raw_seg.trim();
        if body.is_empty() {
            continue;
        }
        if let Some((before, after)) = body.split_once("(*")
            && let Some((name, rest)) = after.split_once(')')
        {
            let fname = name.trim().to_owned();
            let fty = format!("{} (*){}", before.trim(), rest.trim());
            if !fname.is_empty() {
                results.push((fname, fty));
            }
            continue;
        }
        if body.contains(',') {
            let parts: Vec<&str> = body.split(',').map(str::trim).collect();
            if let Some(first) = parts.first()
                && let Some((first_name, first_ty)) = parse_c_field_decl_single(first)
            {
                let base_no_arr = first_ty.strip_suffix("[]").unwrap_or(&first_ty).trim();
                let base_no_ptr = base_no_arr.trim_end_matches('*').trim().to_owned();
                results.push((first_name, first_ty));
                for &part in &parts[1..] {
                    let p = part.trim();
                    let stars = p.chars().take_while(|&c| c == '*').count();
                    let rest = p[stars..].trim();
                    let ty_prefix = if stars > 0 {
                        format!("{base_no_ptr} {}", "*".repeat(stars))
                    } else {
                        base_no_ptr.clone()
                    };
                    if let Some((name, _)) = rest.split_once('[') {
                        let fname = name.trim();
                        if !fname.is_empty() {
                            results.push((fname.to_owned(), format!("{ty_prefix}[]")));
                        }
                    } else if !rest.is_empty() {
                        results.push((rest.to_owned(), normalize_c_type(&ty_prefix)));
                    }
                }
                continue;
            }
        }
        if let Some(pair) = parse_c_field_decl_single(body) {
            results.push(pair);
        }
    }
    results
}

pub(super) fn parse_c_field_decl_single(body: &str) -> Option<(String, String)> {
    let body = body.trim().strip_suffix(';').unwrap_or(body).trim();
    let body = body
        .strip_suffix("__attribute__((packed))")
        .unwrap_or(body)
        .trim();
    if let Some((before, after)) = body.split_once("(*")
        && let Some((name, rest)) = after.split_once(')')
    {
        let fname = name.trim().to_owned();
        let fty = format!("{} (*){}", before.trim(), rest.trim());
        return (!fname.is_empty()).then_some((fname, fty));
    }
    if let Some((left, _)) = body.split_once('[')
        && let Some((fty, fname)) = split_decl_type_and_name(left.trim())
    {
        let elem_ty = normalize_c_type(fty);
        return Some((fname.to_owned(), format!("{elem_ty}[]")));
    }
    let (fty, fname) = split_decl_type_and_name(body)?;
    Some((fname.to_owned(), normalize_c_type(fty)))
}

pub(super) fn split_decl_type_and_name(s: &str) -> Option<(&str, &str)> {
    let t = s.trim();
    let idx = t.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
    let name = t[idx + 1..].trim();
    if name.is_empty() {
        return None;
    }
    Some((t[..=idx].trim(), name))
}

pub(super) fn empty_field_types() -> &'static BTreeMap<(String, String), String> {
    static EMPTY: OnceLock<BTreeMap<(String, String), String>> = OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}

pub(crate) fn expr_c_type(expr: &str, var_c_types: &BTreeMap<String, String>) -> Option<String> {
    expr_c_type_with_fields(expr, var_c_types, empty_field_types())
}

pub(crate) fn expr_c_type_with_fields(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    expr_c_type_with_fields_inner(expr, var_c_types, field_types, 0)
}

pub(super) fn expr_c_type_with_fields_inner(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    call_depth: usize,
) -> Option<String> {
    if call_depth >= 16 || expr.len() > 2048 {
        return None;
    }
    let t = strip_outer_parens(expr).trim();
    if t.is_empty() {
        return None;
    }
    if let Some(ty) = var_c_types.get(t) {
        return Some(ty.clone());
    }
    if let Some(hex) = t.strip_prefix("g_")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some("uint8_t *".into());
    }
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return Some("const char *".into());
    }
    if t.contains(',') {
        let mut d = 0usize;
        let mut in_q = false;
        let mut last_comma = None;
        let bytes = t.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = !in_q;
                continue;
            }
            if in_q {
                continue;
            }
            match b {
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                b',' if d == 0 => last_comma = Some(i),
                _ => {}
            }
        }
        if let Some(cpos) = last_comma {
            return expr_c_type_with_fields_inner(
                t[cpos + 1..].trim(),
                var_c_types,
                field_types,
                call_depth + 1,
            );
        }
    }
    let resolve_field_lookup = |sname: &str, field_path: &str| -> Option<String> {
        if let Some(fty) = field_types.get(&(sname.to_owned(), field_path.to_owned())) {
            return Some(fty.clone());
        }
        let fp = field_path.trim();
        if let Some(no_end) = fp.strip_suffix(']') {
            let mut d = 1usize;
            let mut open_idx = None;
            for (idx, ch) in no_end.char_indices().rev() {
                match ch {
                    ']' => d += 1,
                    '[' => {
                        d -= 1;
                        if d == 0 {
                            open_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(oi) = open_idx {
                let base_field = no_end[..oi].trim();
                if let Some(fty) = field_types.get(&(sname.to_owned(), base_field.to_owned())) {
                    if let Some((elem_ty, _)) = fty.split_once('[') {
                        return Some(normalize_c_type(elem_ty.trim()));
                    }
                    if !is_fn_ptr_c_type(fty)
                        && let Some(pointee) = fty.trim().strip_suffix('*')
                    {
                        return Some(normalize_c_type(pointee.trim()));
                    }
                }
            }
        }
        None
    };
    if !field_types.is_empty() && !t.starts_with('*') && !t.starts_with('&') {
        let mut depth = 0usize;
        let bytes = t.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            match b {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b'-' if depth == 0 && bytes.get(idx + 1) == Some(&b'>') => {
                    let base = t[..idx].trim();
                    let field_path = t[idx + 2..].trim();
                    if let Some(bty) = expr_c_type_with_fields_inner(
                        base,
                        var_c_types,
                        field_types,
                        call_depth + 1,
                    ) && let Some(sname) = bty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())
                        && let Some(fty) = resolve_field_lookup(sname, field_path)
                    {
                        return Some(fty);
                    }
                    break;
                }
                b'.' if depth == 0 => {
                    let base = t[..idx].trim();
                    let field_path = t[idx + 1..].trim();
                    if let Some(bty) = expr_c_type_with_fields_inner(
                        base,
                        var_c_types,
                        field_types,
                        call_depth + 1,
                    ) {
                        let sname = bty
                            .trim()
                            .strip_prefix("const ")
                            .unwrap_or(bty.trim())
                            .trim();
                        if let Some(fty) = resolve_field_lookup(sname, field_path) {
                            return Some(fty);
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
        depth = 0;
        for i in (0..bytes.len()).rev() {
            match bytes[i] {
                b')' | b']' => depth += 1,
                b'(' | b'[' => depth = depth.saturating_sub(1),
                b'>' if depth == 0 && i > 0 && bytes[i - 1] == b'-' => {
                    let base = t[..i - 1].trim();
                    let field = t[i + 1..].trim();
                    if let Some(bty) = expr_c_type_with_fields_inner(
                        base,
                        var_c_types,
                        field_types,
                        call_depth + 1,
                    ) && let Some(sname) = bty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())
                        && let Some(fty) = resolve_field_lookup(sname, field)
                    {
                        return Some(fty);
                    }
                    break;
                }
                b'.' if depth == 0 => {
                    let base = t[..i].trim();
                    let field = t[i + 1..].trim();
                    if let Some(bty) = expr_c_type_with_fields_inner(
                        base,
                        var_c_types,
                        field_types,
                        call_depth + 1,
                    ) {
                        let sname = bty
                            .trim()
                            .strip_prefix("const ")
                            .unwrap_or(bty.trim())
                            .trim();
                        if let Some(fty) = resolve_field_lookup(sname, field) {
                            return Some(fty);
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if let Some(inner_cast) = t.strip_prefix("((")
        && let Some((ret_ty, _)) = inner_cast.split_once(" (*)(")
        && t.ends_with(')')
    {
        let rt = ret_ty.trim();
        if !rt.is_empty() && !rt.contains(['(', ')']) {
            return Some(rt.to_owned());
        }
    }
    if let Some((callee, _)) = t.split_once('(') {
        let cname = callee.trim();
        if matches!(
            cname,
            "strchr"
                | "strrchr"
                | "strstr"
                | "strpbrk"
                | "strtok"
                | "strcpy"
                | "strncpy"
                | "strcat"
                | "strncat"
                | "getenv"
                | "strerror"
                | "memchr"
        ) {
            return Some("char *".into());
        }
        if matches!(
            cname,
            "malloc" | "calloc" | "realloc" | "aligned_alloc" | "memcpy" | "memmove" | "memset"
        ) {
            return Some("uint8_t *".into());
        }
        if matches!(cname, "strlen" | "strspn" | "strcspn" | "strxfrm") {
            return Some("size_t".into());
        }
        if matches!(
            cname,
            "strcmp" | "strncmp" | "memcmp" | "strcoll" | "atoi" | "abs"
        ) {
            return Some("int32_t".into());
        }
        if matches!(cname, "atol" | "labs" | "strtol") {
            return Some("int64_t".into());
        }
        if matches!(cname, "strtoul" | "strtoull" | "double_to_bits") {
            return Some("uint64_t".into());
        }
        if matches!(cname, "float_to_bits" | "vector_movemask_u8") {
            return Some("uint32_t".into());
        }
        if matches!(cname, "double_from_bits" | "sqrt" | "fma") {
            return Some("double".into());
        }
        if matches!(cname, "float_from_bits" | "sqrtf" | "fmaf") {
            return Some("float".into());
        }
        if let Some(rest) = cname.strip_prefix("wasm_") {
            if matches!(
                rest,
                "f64_eq"
                    | "f64_ne"
                    | "f64_lt"
                    | "f64_gt"
                    | "f64_le"
                    | "f64_ge"
                    | "f32_eq"
                    | "f32_ne"
                    | "f32_lt"
                    | "f32_gt"
                    | "f32_le"
                    | "f32_ge"
                    | "i32_clz"
                    | "i32_ctz"
                    | "i32_popcnt"
                    | "i32_rotl"
                    | "i32_rotr"
                    | "i32_trunc_sat_f32_u"
                    | "i32_trunc_sat_f64_u"
                    | "ref_is_null"
            ) {
                return Some("uint32_t".into());
            }
            if matches!(rest, "i32_trunc_sat_f32_s" | "i32_trunc_sat_f64_s") {
                return Some("int32_t".into());
            }
            if matches!(rest, "i64_trunc_sat_f32_s" | "i64_trunc_sat_f64_s") {
                return Some("int64_t".into());
            }
            if matches!(
                rest,
                "i64_clz"
                    | "i64_ctz"
                    | "i64_popcnt"
                    | "i64_rotl"
                    | "i64_rotr"
                    | "i64_trunc_sat_f32_u"
                    | "i64_trunc_sat_f64_u"
            ) {
                return Some("uint64_t".into());
            }
            if rest.starts_with("f64_") {
                return Some("double".into());
            }
            if rest.starts_with("f32_") {
                return Some("float".into());
            }
        }
    }
    if let Some(bracket) = t.find('[')
        && t.ends_with(']')
    {
        let base = t[..bracket].trim();
        if let Some(pty) = var_c_types.get(base)
            && let Some(pointee) = pty
                .trim()
                .strip_suffix('*')
                .or_else(|| pty.trim().strip_suffix("[]"))
        {
            return Some(normalize_c_type(pointee.trim()));
        }
    }
    if let Some(after_amp) = t.strip_prefix('&')
        && !after_amp.starts_with('&')
        && find_top_level_binop(
            after_amp.trim_start(),
            &[
                " || ", " && ", " == ", " != ", " <= ", " >= ", " < ", " > ", " | ", " ^ ", " & ",
                " + ", " - ", " * ", " / ", " % ", " << ", " >> ",
            ],
        )
        .is_none()
        && !after_amp.contains('?')
    {
        let rest = after_amp.trim();
        if !rest.is_empty() {
            if let Some(vt) =
                expr_c_type_with_fields_inner(rest, var_c_types, field_types, call_depth + 1)
            {
                let v = vt.trim();
                if !v.contains('[') && !is_fn_ptr_c_type(v) {
                    if v.ends_with('*') {
                        return Some(normalize_c_type(&format!("{v}*")));
                    }
                    return Some(normalize_c_type(&format!("{v} *")));
                }
            }
            return Some("__addr__ *".into());
        }
    }
    if let Some(cast_ty) = extract_leading_ptr_cast(t) {
        return Some(cast_ty);
    }
    let bytes = t.as_bytes();
    if let Some(after_star) = t.strip_prefix('*') {
        let rest = after_star.trim_start();
        let strip_one_ptr = |pty: &str| -> Option<String> {
            let trimmed = pty.trim();
            if is_fn_ptr_c_type(trimmed) || trimmed == "void *" || trimmed == "const void *" {
                return None;
            }
            let inner_p = trimmed.strip_suffix('*')?.trim();
            let clean = if !inner_p.contains('*') {
                inner_p.strip_prefix("const ").unwrap_or(inner_p).trim()
            } else {
                inner_p
            };
            Some(normalize_c_type(clean))
        };
        if let Some(ptr_ty) = extract_leading_ptr_cast(rest) {
            if let Some(derefed) = strip_one_ptr(&ptr_ty) {
                return Some(derefed);
            }
        } else if let Some(ptr_ty) =
            expr_c_type_with_fields_inner(rest, var_c_types, field_types, call_depth + 1)
            && let Some(derefed) = strip_one_ptr(&ptr_ty)
        {
            return Some(derefed);
        }
    }
    if let Some((cast_ty, _)) = split_whole_scalar_cast(t)
        && (scalar_c_int_bits(cast_ty).is_some() || matches!(cast_ty.trim(), "float" | "double"))
    {
        return Some(cast_ty.trim().to_owned());
    }
    // Whole-expression `(float)<atom>` / `(double)<atom>` cast (split_whole_scalar_cast is int-only).
    if let Some(after_lp) = t.strip_prefix('(')
        && let Some((fp_ty, rest)) = after_lp
            .strip_prefix("double)")
            .map(|r| ("double", r))
            .or_else(|| after_lp.strip_prefix("float)").map(|r| ("float", r)))
    {
        let r = rest.trim();
        if !r.is_empty()
            && find_top_level_binop(
                r,
                &[
                    " || ", " && ", " == ", " != ", " <= ", " >= ", " < ", " > ", " | ", " ^ ",
                    " & ", " + ", " - ", " * ", " / ", " % ", " << ", " >> ",
                ],
            )
            .is_none()
            && !r.contains('?')
        {
            return Some(fp_ty.to_owned());
        }
    }
    // Top-level binary shift / integer arithmetic type propagation using C11 usual arithmetic conversions.
    let c11_fp_lit_type = |s: &str| -> Option<String> {
        let raw = strip_outer_parens(s).trim();
        let c = raw
            .strip_prefix('-')
            .or_else(|| raw.strip_prefix('+'))
            .map_or(raw, str::trim_start);
        if c.is_empty()
            || c.starts_with('"')
            || c.starts_with('\'')
            || c.starts_with("0x")
            || c.starts_with("0X")
            || c.contains("->")
        {
            return None;
        }
        let (num, is_f32) = if let Some(x) = c.strip_suffix('f').or_else(|| c.strip_suffix('F')) {
            (x, true)
        } else {
            (c, false)
        };
        if !(num.contains('.') || num.contains('e') || num.contains('E')) {
            return None;
        }
        if !num
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            return None;
        }
        if is_f32 {
            num.parse::<f32>().ok()?;
            Some("float".to_owned())
        } else {
            num.parse::<f64>().ok()?;
            Some("double".to_owned())
        }
    };
    let c11_int_lit_type = |s: &str| -> Option<String> {
        let mut c = strip_outer_parens(s).trim();
        if let Some(after_tilde) = c.strip_prefix('~') {
            c = strip_outer_parens(after_tilde.trim_start()).trim();
        }
        let (clean, suf_u64, suf_u32) =
            if let Some(x) = c.strip_suffix("ULL").or_else(|| c.strip_suffix("ull")) {
                (x, true, false)
            } else if let Some(x) = c.strip_suffix("UL").or_else(|| c.strip_suffix("ul")) {
                (x, true, false)
            } else if let Some(x) = c.strip_suffix("LL").or_else(|| c.strip_suffix("ll")) {
                (x, false, false)
            } else if let Some(x) = c.strip_suffix('U').or_else(|| c.strip_suffix('u')) {
                (x, false, true)
            } else {
                (c, false, false)
            };
        let val = if let Some(hex) = clean
            .strip_prefix("0x")
            .or_else(|| clean.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()?
        } else if !clean.is_empty() && clean.chars().all(|ch| ch.is_ascii_digit()) {
            clean.parse::<u64>().ok()?
        } else {
            return None;
        };
        if suf_u64 {
            Some("uint64_t".to_owned())
        } else if suf_u32 {
            Some(
                if val <= 0xFFFF_FFFF {
                    "uint32_t"
                } else {
                    "uint64_t"
                }
                .to_owned(),
            )
        } else if c.ends_with("LL") || c.ends_with("ll") {
            Some(
                if val <= 0x7FFF_FFFF_FFFF_FFFF {
                    "int64_t"
                } else {
                    "uint64_t"
                }
                .to_owned(),
            )
        } else if val <= 0x7FFF_FFFF {
            Some("int32_t".to_owned())
        } else if val <= 0xFFFF_FFFF && (clean.starts_with("0x") || clean.starts_with("0X")) {
            Some("uint32_t".to_owned())
        } else {
            None
        }
    };
    let c11_lit_type =
        |s: &str| -> Option<String> { c11_fp_lit_type(s).or_else(|| c11_int_lit_type(s)) };
    let c11_fp_type = |raw_ty: &str| -> Option<&'static str> {
        match raw_ty.trim() {
            "float" => Some("float"),
            "double" => Some("double"),
            _ => None,
        }
    };
    let c11_promoted_scalar = |raw_ty: &str| -> Option<(u8, bool, String)> {
        if is_pointer_c_type(raw_ty)
            || raw_ty.contains("float")
            || raw_ty.contains("double")
            || raw_ty.contains("struct ")
            || raw_ty.contains("union ")
            || raw_ty.contains("__int128")
        {
            return None;
        }
        let (bits, signed) = scalar_c_int_bits(raw_ty)?;
        if bits < 32 || (bits == 32 && signed) {
            Some((1, false, "int32_t".to_owned()))
        } else if bits == 32 {
            Some((2, true, "uint32_t".to_owned()))
        } else if signed {
            Some((3, false, "int64_t".to_owned()))
        } else {
            let name = match raw_ty.trim() {
                "uintptr_t" => "uintptr_t",
                "size_t" => "size_t",
                _ => "uint64_t",
            };
            Some((4, true, name.to_owned()))
        }
    };
    let c11_int_binop_type = |lhs_ty: &str, op: &str, rhs_ty: &str| -> Option<String> {
        let (lr, _lu, lnorm) = c11_promoted_scalar(lhs_ty)?;
        let (rr, _ru, rnorm) = c11_promoted_scalar(rhs_ty)?;
        if matches!(op, "<<" | ">>") {
            return Some(lnorm);
        }
        Some(if lr >= rr { lnorm } else { rnorm })
    };
    let has_disallowed_top_op = {
        let mut d = 0usize;
        let mut iq: Option<u8> = None;
        let mut bad = false;
        let mut idx = 0usize;
        while idx < bytes.len() {
            if let Some(q) = iq {
                if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if bytes[idx] == q {
                    iq = None;
                }
                idx += 1;
                continue;
            }
            match bytes[idx] {
                b'"' | b'\'' => iq = Some(bytes[idx]),
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                b'?' | b':' | b',' | b'=' if d == 0 => {
                    bad = true;
                    break;
                }
                b'!' | b'<' | b'>' if d == 0 => {
                    if !((bytes[idx] == b'<' && bytes[idx..].starts_with(b"<<"))
                        || (bytes[idx] == b'>'
                            && (bytes[idx..].starts_with(b">>")
                                || (idx > 0 && bytes[idx - 1] == b'-'))))
                    {
                        bad = true;
                        break;
                    }
                    if bytes[idx..].starts_with(b"<<") || bytes[idx..].starts_with(b">>") {
                        idx += 2;
                        continue;
                    }
                }
                b'&' if d == 0 && bytes[idx..].starts_with(b"&&") => {
                    bad = true;
                    break;
                }
                b'|' if d == 0 && bytes[idx..].starts_with(b"||") => {
                    bad = true;
                    break;
                }
                _ => {}
            }
            idx += 1;
        }
        bad
    };
    if let Some(after_unary) = t.strip_prefix('-').or_else(|| t.strip_prefix('+'))
        && !after_unary.starts_with(['-', '+'])
        && c11_fp_lit_type(t).is_some()
    {
        return c11_fp_lit_type(t);
    }
    if let Some(after_unary) = t.strip_prefix('-').or_else(|| t.strip_prefix('+'))
        && !after_unary.starts_with(['-', '+'])
        && !has_disallowed_top_op
        && find_top_level_binop(
            after_unary.trim_start(),
            &[
                " | ", " ^ ", " & ", " + ", " - ", " * ", " / ", " % ", " << ", " >> ",
            ],
        )
        .is_none()
        && let Some(inner_ty) = expr_c_type_with_fields_inner(
            after_unary.trim_start(),
            var_c_types,
            field_types,
            call_depth + 1,
        )
        && c11_fp_type(&inner_ty).is_some()
    {
        return Some(inner_ty);
    }
    if !has_disallowed_top_op {
        // Scan lowest-precedence binary ops at depth 0:
        // 1: | , 2: ^ , 3: & , 4: + - , 5: << >> , 6: * / %
        let mut ops: Vec<(u8, usize, usize, &'static str)> = Vec::new();
        let mut d = 0usize;
        let mut iq: Option<u8> = None;
        let mut idx = 0usize;
        while idx < bytes.len() {
            if let Some(q) = iq {
                if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if bytes[idx] == q {
                    iq = None;
                }
                idx += 1;
                continue;
            }
            match bytes[idx] {
                b'"' | b'\'' => iq = Some(bytes[idx]),
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                _ if d == 0 && idx > 0 && idx + 2 < bytes.len() && bytes[idx - 1] == b' ' => {
                    if bytes[idx..].starts_with(b"<<") && bytes.get(idx + 2) == Some(&b' ') {
                        ops.push((5, idx, idx + 2, "<<"));
                        idx += 2;
                        continue;
                    } else if bytes[idx..].starts_with(b">>") && bytes.get(idx + 2) == Some(&b' ') {
                        ops.push((5, idx, idx + 2, ">>"));
                        idx += 2;
                        continue;
                    } else if bytes[idx + 1] == b' ' {
                        let entry = match bytes[idx] {
                            b'|' => Some((1, "|")),
                            b'^' => Some((2, "^")),
                            b'&' => Some((3, "&")),
                            b'+' => Some((4, "+")),
                            b'-' => Some((4, "-")),
                            b'*' => Some((6, "*")),
                            b'/' => Some((6, "/")),
                            b'%' => Some((6, "%")),
                            _ => None,
                        };
                        if let Some((prec, sym)) = entry {
                            ops.push((prec, idx, idx + 1, sym));
                        }
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        if !ops.is_empty() && ops.len() <= 64 {
            let is_typed_ptr = |ty: &str| {
                is_pointer_c_type(ty) && !is_fn_ptr_c_type(ty) && normalize_c_type(ty) != "void *"
            };
            let strip_const_ptr_norm = |ty: &str| -> String {
                normalize_c_type(ty)
                    .trim_start_matches("const ")
                    .trim()
                    .to_owned()
            };
            let min_prec = ops.iter().map(|&(p, _, _, _)| p).min().unwrap_or(6);
            let top_ops: Vec<_> = ops
                .into_iter()
                .filter(|&(p, _, _, _)| p == min_prec)
                .collect();
            let mut saw_known = false;
            let eval_operand = |slice: &str, saw_known: &mut bool| -> Option<String> {
                if let Some(ty) =
                    expr_c_type_with_fields_inner(slice, var_c_types, field_types, call_depth + 1)
                {
                    if let Some(decayed) = array_decayed_ptr_type(&ty) {
                        *saw_known = true;
                        return Some(decayed);
                    }
                    if c11_promoted_scalar(&ty).is_some()
                        || c11_fp_type(&ty).is_some()
                        || is_pointer_c_type(&ty)
                    {
                        *saw_known = true;
                        return Some(ty);
                    }
                }
                c11_lit_type(slice)
            };
            let combine_binop = |lhs_ty: &str, op: &str, rhs_ty: &str| -> Option<String> {
                let l_ptr = is_pointer_c_type(lhs_ty);
                let r_ptr = is_pointer_c_type(rhs_ty);
                let l_fp = c11_fp_type(lhs_ty);
                let r_fp = c11_fp_type(rhs_ty);
                if matches!(op, "+" | "-" | "*" | "/") && (l_fp.is_some() || r_fp.is_some()) {
                    if l_ptr || r_ptr {
                        return None;
                    }
                    let l_ok = l_fp.is_some() || c11_promoted_scalar(lhs_ty).is_some();
                    let r_ok = r_fp.is_some() || c11_promoted_scalar(rhs_ty).is_some();
                    if l_ok && r_ok {
                        return Some(
                            if l_fp == Some("double") || r_fp == Some("double") {
                                "double"
                            } else {
                                "float"
                            }
                            .to_owned(),
                        );
                    }
                    return None;
                }
                if l_fp.is_some() || r_fp.is_some() {
                    return None;
                }
                match (op, l_ptr, r_ptr) {
                    ("+" | "-", true, false) => Some(lhs_ty.to_owned()),
                    ("+", false, true) => Some(rhs_ty.to_owned()),
                    ("-", true, true)
                        if is_typed_ptr(lhs_ty)
                            && is_typed_ptr(rhs_ty)
                            && strip_const_ptr_norm(lhs_ty) == strip_const_ptr_norm(rhs_ty) =>
                    {
                        Some("int64_t".to_owned())
                    }
                    (_, false, false) => c11_int_binop_type(lhs_ty, op, rhs_ty),
                    _ => None,
                }
            };
            let first_slice = t[..top_ops[0].1].trim();
            let mut acc = eval_operand(first_slice, &mut saw_known);
            for (w, &(_, _, op_end, sym)) in top_ops.iter().enumerate() {
                let next_end = top_ops.get(w + 1).map_or(t.len(), |&(_, s, _, _)| s);
                let rhs_slice = t[op_end..next_end].trim();
                let r_ty = eval_operand(rhs_slice, &mut saw_known);
                acc = match (acc, sym, r_ty) {
                    (Some(lt), _, Some(rt)) => combine_binop(&lt, sym, &rt),
                    (Some(lt), "+" | "-", None) if is_pointer_c_type(&lt) => Some(lt),
                    (None, "+", Some(rt)) if is_pointer_c_type(&rt) => Some(rt),
                    _ => None,
                };
                if acc.is_none() {
                    break;
                }
            }
            if saw_known && let Some(res_ty) = acc {
                return Some(res_ty);
            }
        }
    }
    // Top-level ternary `cond ? a : b` type inference.
    let mut q_idx = None;
    let mut c_idx = None;
    let mut depth = 0usize;
    let mut tern_depth = 0usize;
    let mut in_q: Option<u8> = None;
    let mut k = 0usize;
    while k < bytes.len() {
        if let Some(q) = in_q {
            if bytes[k] == b'\\' && k + 1 < bytes.len() {
                k += 2;
                continue;
            }
            if bytes[k] == q {
                in_q = None;
            }
            k += 1;
            continue;
        }
        match bytes[k] {
            b'"' | b'\'' => in_q = Some(bytes[k]),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'?' if depth == 0 => {
                if q_idx.is_none() && tern_depth == 0 {
                    q_idx = Some(k);
                }
                tern_depth += 1;
            }
            b':' if depth == 0 && tern_depth > 0 => {
                tern_depth -= 1;
                if tern_depth == 0 && q_idx.is_some() && c_idx.is_none() {
                    c_idx = Some(k);
                    break;
                }
            }
            _ => {}
        }
        k += 1;
    }
    if let (Some(qi), Some(ci)) = (q_idx, c_idx)
        && qi + 1 < ci
        && ci + 1 < bytes.len()
    {
        let a_slice = t[qi + 1..ci].trim();
        let b_slice = t[ci + 1..].trim();
        let aty = expr_c_type_with_fields_inner(a_slice, var_c_types, field_types, call_depth + 1);
        let bty = expr_c_type_with_fields_inner(b_slice, var_c_types, field_types, call_depth + 1);
        let a_fp = aty
            .as_deref()
            .and_then(c11_fp_type)
            .map(str::to_owned)
            .or_else(|| c11_fp_lit_type(a_slice));
        let b_fp = bty
            .as_deref()
            .and_then(c11_fp_type)
            .map(str::to_owned)
            .or_else(|| c11_fp_lit_type(b_slice));
        if a_fp.is_some() || b_fp.is_some() {
            let a_ptr = aty.as_deref().is_some_and(is_pointer_c_type);
            let b_ptr = bty.as_deref().is_some_and(is_pointer_c_type);
            if !a_ptr && !b_ptr {
                let a_num = a_fp.is_some()
                    || aty.as_deref().and_then(c11_promoted_scalar).is_some()
                    || c11_int_lit_type(a_slice).is_some();
                let b_num = b_fp.is_some()
                    || bty.as_deref().and_then(c11_promoted_scalar).is_some()
                    || c11_int_lit_type(b_slice).is_some();
                if a_num && b_num {
                    return Some(
                        if a_fp.as_deref() == Some("double") || b_fp.as_deref() == Some("double") {
                            "double"
                        } else {
                            "float"
                        }
                        .to_owned(),
                    );
                }
            }
        }
        match (aty, bty) {
            (Some(a), Some(b)) => {
                if a == b {
                    return Some(a);
                }
                if is_pointer_c_type(&a) && is_pointer_c_type(&b) {
                    let na = normalize_c_type(&a);
                    let nb = normalize_c_type(&b);
                    if na == nb {
                        return Some(na);
                    }
                    if !na.contains("(*)") && !nb.contains("(*)") {
                        return Some("void *".into());
                    }
                }
                if let Some(comb) = c11_int_binop_type(&a, "+", &b) {
                    return Some(comb);
                }
            }
            (Some(ty), None) if is_pointer_c_type(&ty) && is_zero_literal(b_slice) => {
                return Some(ty);
            }
            (None, Some(ty)) if is_pointer_c_type(&ty) && is_zero_literal(a_slice) => {
                return Some(ty);
            }
            (Some(ty), None) if c11_lit_type(b_slice).as_deref() == Some("int32_t") => {
                if !is_pointer_c_type(&ty) && scalar_c_int_bits(&ty).is_some_and(|(b, _)| b >= 32) {
                    return Some(ty);
                }
            }
            (None, Some(ty)) if c11_lit_type(a_slice).as_deref() == Some("int32_t") => {
                if !is_pointer_c_type(&ty) && scalar_c_int_bits(&ty).is_some_and(|(b, _)| b >= 32) {
                    return Some(ty);
                }
            }
            (None, None)
                if c11_lit_type(a_slice).as_deref() == Some("int32_t")
                    && c11_lit_type(b_slice).as_deref() == Some("int32_t") =>
            {
                return Some("int32_t".into());
            }
            _ => {}
        }
    }
    None
}

pub(super) fn is_zero_literal(s: &str) -> bool {
    matches!(
        strip_outer_parens(s).trim(),
        "0" | "0x0" | "0U" | "0ULL" | "NULL"
    )
}

pub(crate) fn is_narrow_int_c_type(ty: &str) -> bool {
    scalar_c_int_bits(ty).is_some_and(|(bits, _)| bits <= 32)
}

pub(crate) fn is_narrow_int_expr_with_fields(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> bool {
    let t = strip_outer_parens(expr).trim();
    if t.is_empty() || is_zero_literal(t) {
        return false;
    }
    if t.starts_with("*(uint32_t *)")
        || t.starts_with("*(int32_t *)")
        || t.starts_with("*(uint16_t *)")
        || t.starts_with("*(int16_t *)")
        || t.starts_with("*(uint8_t *)")
        || t.starts_with("*(int8_t *)")
    {
        return true;
    }
    if let Some((cty, _)) = split_whole_scalar_cast(t) {
        return is_narrow_int_c_type(cty);
    }
    if let Some(ty) = expr_c_type_with_fields(t, var_c_types, field_types) {
        if is_pointer_c_type(&ty) {
            return false;
        }
        return is_narrow_int_c_type(&ty);
    }
    if t.starts_with("1 <<") || t.starts_with("1u <<") || t.starts_with("1U <<") {
        return true;
    }
    // Reject expressions that visibly reference 64-bit / pointer-width types or suffixes.
    if t.contains("uintptr_t")
        || t.contains("uint64_t")
        || t.contains("int64_t")
        || t.contains("size_t")
        || t.contains("intptr_t")
        || t.contains("ssize_t")
        || t.contains("ULL")
        || t.contains("LL")
    {
        return false;
    }
    // Only inspect additive/bitwise first term when it explicitly carries a narrow cast or deref
    // (or is a known narrow-int variable) and no term is a pointer.
    if let Some(first_term) = t.split(['+', '-', '&', '|', '^']).next() {
        let ft = strip_outer_parens(first_term).trim();
        let ft_narrow = split_whole_scalar_cast(ft)
            .is_some_and(|(cty, _)| is_narrow_int_c_type(cty))
            || ft.starts_with("*(uint32_t *)")
            || ft.starts_with("*(int32_t *)")
            || ft.starts_with("*(uint16_t *)")
            || ft.starts_with("*(int16_t *)")
            || ft.starts_with("*(uint8_t *)")
            || ft.starts_with("*(int8_t *)")
            || expr_c_type_with_fields(ft, var_c_types, field_types)
                .is_some_and(|ty| !is_pointer_c_type(&ty) && is_narrow_int_c_type(&ty));
        if ft_narrow {
            let has_ptr_term = t.split(['+', '-', '&', '|', '^']).skip(1).any(|part| {
                let pt = strip_outer_parens(part).trim();
                expr_c_type_with_fields(pt, var_c_types, field_types)
                    .is_some_and(|ty| is_pointer_c_type(&ty) || !is_narrow_int_c_type(&ty))
            });
            if !has_ptr_term {
                return true;
            }
        }
    }
    // Do NOT wrap small integer literals like `(uint8_t *)2` (GCC does not warn on constant literals).
    false
}

pub(crate) fn collect_packed_struct_fields(struct_defs: &[String]) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for def in struct_defs {
        let head = def.lines().next().unwrap_or("");
        let Some(sname) = extract_struct_def_name(head) else {
            continue;
        };
        let struct_packed = head
            .split('{')
            .next()
            .is_some_and(|pre| pre.contains("__attribute__((packed))"))
            || def.trim_end().ends_with("} __attribute__((packed));");
        if struct_packed {
            out.insert((sname.to_owned(), "*".to_owned()));
            continue;
        }
        if !def.contains("__attribute__((packed))") {
            continue;
        }
        for line in def.lines() {
            if !line.contains("__attribute__((packed))") {
                continue;
            }
            for seg in line.split(';') {
                if !seg.contains("__attribute__((packed))") {
                    continue;
                }
                let cleaned = seg.replace("__attribute__((packed))", "");
                for (fname, _) in parse_c_field_decls(cleaned.trim()) {
                    out.insert((sname.to_owned(), fname));
                }
            }
        }
    }
    out
}

/// Promotes local `uint8_t *` variables (never parameters with known signatures, structs, or stack buffers)
/// to a homogeneous typed pointer (`uint16_t *`, `uint32_t *`, `uint64_t *`) when:
/// - All `Load`/`Store` dereferences in the connected copy/phi/aligned-add group predominantly share width `W`
///   (`>= 3` derefs and `>= 80%` of derefs at width `W`, non-float).
/// - Every `Add`/`Sub` on every variable in the group is strictly aligned to `W` (constant divisible by `W`,
///   or `Mul`/`Shl` stride divisible by `W`).
/// - Net cast savings (`derefs_at_W` minus cross-type assignments) is `>= 2`.
pub(super) fn promote_homogeneous_typed_pointer_locals(
    zir: &ZirFunction,
    param_map: &BTreeMap<String, String>,
    ssa_names: &BTreeMap<SsaKey, String>,
    var_c_types: &mut BTreeMap<String, String>,
    typed_pointer_elems: &mut BTreeMap<String, (u16, bool)>,
    excluded: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let ptr_bytes = u16::from(zir.architecture.bits() / 8).max(4);
    let resolve_name = |v: &VarNode| -> Option<String> {
        if v.is_ssa_trackable() && v.version > 0 {
            return ssa_names.get(&(v.space, v.offset, v.version)).cloned();
        }
        if v.space == Space::Register && v.version == 0 {
            return v.name.as_deref().and_then(|n| param_map.get(n).cloned());
        }
        None
    };

    // Build def lookup for constant/scaled stride inspection.
    let mut defs: BTreeMap<SsaKey, &ZirInsn> = BTreeMap::new();
    for block in &zir.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                defs.insert((out.space, out.offset, out.version), insn);
            }
        }
    }

    // Returns Some(gcd-like divisibility) if `v` is provably a multiple of `w` (`2`, `4`, or `8`).
    fn is_divisible_by(
        v: &VarNode,
        w: u64,
        defs: &BTreeMap<SsaKey, &ZirInsn>,
        depth: usize,
    ) -> bool {
        if v.space == Space::Constant {
            return v.offset.is_multiple_of(w);
        }
        if depth == 0 || !v.is_ssa_trackable() || v.version == 0 {
            return false;
        }
        let Some(def) = defs.get(&(v.space, v.offset, v.version)) else {
            return false;
        };
        match def.op {
            Op::Copy | Op::ZExt | Op::SExt | Op::Trunc => def
                .inputs
                .first()
                .is_some_and(|i| is_divisible_by(i, w, defs, depth - 1)),
            Op::Mul => def
                .inputs
                .iter()
                .take(2)
                .any(|i| i.space == Space::Constant && i.offset % w == 0),
            Op::Shl => def.inputs.get(1).is_some_and(|sh| {
                sh.space == Space::Constant
                    && sh.offset < 64
                    && (1u64 << sh.offset).is_multiple_of(w)
            }),
            Op::Add | Op::Sub => {
                if def.op == Op::Add
                    && w == 2
                    && def.inputs.len() >= 2
                    && def.inputs[0] == def.inputs[1]
                {
                    return true;
                }
                def.inputs
                    .iter()
                    .take(2)
                    .all(|i| is_divisible_by(i, w, defs, depth - 1))
            }
            _ => false,
        }
    }

    // Collect candidates: local `uint8_t *` / `void *` / `uintptr_t` (and `uint32_t` on 32-bit
    // targets) variables not in `excluded`.
    let candidates: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(name, ty)| {
            let norm = normalize_c_type(ty);
            !excluded.contains(name.as_str())
                && !param_map.values().any(|p| p == name.as_str())
                && (matches!(norm.as_str(), "uint8_t *" | "void *" | "uintptr_t")
                    || (ptr_bytes == 4 && norm == "uint32_t"))
                && !typed_pointer_elems
                    .get(name.as_str())
                    .is_some_and(|&(b, _)| b > 1)
        })
        .map(|(n, _)| n.clone())
        .collect();
    if candidates.is_empty() {
        return BTreeMap::new();
    }

    // Map each SSA key derived from a candidate via Add/Sub back to (base_name, known_const_off_ok_for_w).
    let mut deref_counts: BTreeMap<String, BTreeMap<u16, usize>> = BTreeMap::new();
    let mut addr_align_bad: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut arith_bad: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut float_deref: BTreeSet<String> = BTreeSet::new();
    let mut non_ptr_use: BTreeSet<String> = BTreeSet::new();

    // Helper: trace an address varnode back to a candidate base + accumulated constant offset +
    // dynamic offset divisibility flags for widths [2, 4, 8].
    let trace_base = |start: &VarNode| -> Option<(String, i64, [bool; 3])> {
        let mut cur = start;
        let mut off = 0i64;
        let mut dynamic_ok_2 = true;
        let mut dynamic_ok_4 = true;
        let mut dynamic_ok_8 = true;
        for _ in 0..6 {
            if let Some(name) = resolve_name(cur)
                && candidates.contains(&name)
            {
                return Some((name, off, [dynamic_ok_2, dynamic_ok_4, dynamic_ok_8]));
            }
            if !cur.is_ssa_trackable() || cur.version == 0 {
                return None;
            }
            let def = *defs.get(&(cur.space, cur.offset, cur.version))?;
            match def.op {
                Op::Copy => cur = def.inputs.first()?,
                Op::Add | Op::Sub if def.inputs.len() >= 2 => {
                    if def.inputs[1].space == Space::Constant {
                        let c = def.inputs[1].offset as i64;
                        off = off.checked_add(if def.op == Op::Add { c } else { -c })?;
                        cur = &def.inputs[0];
                    } else if def.op == Op::Add && def.inputs[0].space == Space::Constant {
                        off = off.checked_add(def.inputs[0].offset as i64)?;
                        cur = &def.inputs[1];
                    } else {
                        let rhs = &def.inputs[1];
                        dynamic_ok_2 &= is_divisible_by(rhs, 2, &defs, 4);
                        dynamic_ok_4 &= is_divisible_by(rhs, 4, &defs, 4);
                        dynamic_ok_8 &= is_divisible_by(rhs, 8, &defs, 4);
                        cur = &def.inputs[0];
                    }
                }
                _ => return None,
            }
        }
        None
    };

    for block in &zir.blocks {
        for insn in &block.insns {
            if matches!(
                insn.op,
                Op::And
                    | Op::Or
                    | Op::Xor
                    | Op::Shl
                    | Op::LShr
                    | Op::AShr
                    | Op::Mul
                    | Op::UMulH
                    | Op::SMulH
                    | Op::UDiv
                    | Op::SDiv
                    | Op::URem
                    | Op::SRem
                    | Op::Neg
                    | Op::Not
            ) {
                for inp in &insn.inputs {
                    if let Some(nm) = resolve_name(inp)
                        && candidates.contains(&nm)
                    {
                        non_ptr_use.insert(nm);
                    }
                }
            }
            if matches!(insn.op, Op::ULt | Op::ULe | Op::SLt | Op::SLe) && insn.inputs.len() >= 2 {
                let lhs = &insn.inputs[0];
                let rhs = &insn.inputs[1];
                let small_nz_const =
                    |v: &VarNode| v.space == Space::Constant && v.offset >= 1 && v.offset <= 0xFFFF;
                if small_nz_const(rhs)
                    && let Some(nm) = resolve_name(lhs)
                    && candidates.contains(&nm)
                {
                    non_ptr_use.insert(nm);
                }
                if small_nz_const(lhs)
                    && let Some(nm) = resolve_name(rhs)
                    && candidates.contains(&nm)
                {
                    non_ptr_use.insert(nm);
                }
            }
            match insn.op {
                Op::Load | Op::Store => {
                    let Some(addr) = insn.inputs.first() else {
                        continue;
                    };
                    let width = if insn.op == Op::Load {
                        insn.output.as_ref().map_or(0, |o| o.size)
                    } else {
                        insn.inputs.get(1).map_or(0, |v| v.size)
                    };
                    if let Some((base, off, dyn_ok)) = trace_base(addr) {
                        if matches!(width, 1 | 2 | 4 | 8) {
                            *deref_counts
                                .entry(base.clone())
                                .or_default()
                                .entry(width)
                                .or_default() += 1;
                            for (i, w) in [2u16, 4u16, 8u16].into_iter().enumerate() {
                                if !dyn_ok[i]
                                    || (width == w && off.unsigned_abs() % u64::from(w) != 0)
                                {
                                    addr_align_bad.entry(base.clone()).or_default().insert(w);
                                }
                            }
                            if insn.note.as_deref().is_some_and(|n| n.contains("float")) {
                                float_deref.insert(base);
                            }
                        } else {
                            float_deref.insert(base);
                        }
                    }
                }
                Op::Copy | Op::Phi => {
                    let out_name = insn.output.as_ref().and_then(resolve_name);
                    if let Some(on) = out_name
                        && candidates.contains(&on)
                    {
                        if insn.op == Op::Copy
                            && insn
                                .inputs
                                .first()
                                .is_some_and(|v| v.space == Space::Constant && v.offset != 0)
                        {
                            non_ptr_use.insert(on.clone());
                        }
                        for inp in &insn.inputs {
                            if inp.size == ptr_bytes
                                && let Some(inm) = resolve_name(inp)
                                && candidates.contains(&inm)
                                && inm != on
                            {
                                edges.entry(on.clone()).or_default().insert(inm.clone());
                                edges.entry(inm).or_default().insert(on.clone());
                            }
                        }
                    }
                }
                Op::Add | Op::Sub if insn.inputs.len() >= 2 => {
                    let lhs = &insn.inputs[0];
                    let rhs = &insn.inputs[1];
                    if insn.op == Op::Sub
                        && let Some(rn) = resolve_name(rhs)
                        && candidates.contains(&rn)
                    {
                        non_ptr_use.insert(rn);
                    }
                    if let Some(ln) = resolve_name(lhs)
                        && candidates.contains(&ln)
                    {
                        for w in [2u16, 4u16, 8u16] {
                            if !is_divisible_by(rhs, u64::from(w), &defs, 4) {
                                arith_bad.entry(ln.clone()).or_default().insert(w);
                            }
                        }
                        if let Some(on) = insn.output.as_ref().and_then(resolve_name)
                            && candidates.contains(&on)
                            && on != ln
                        {
                            edges.entry(on.clone()).or_default().insert(ln.clone());
                            edges.entry(ln).or_default().insert(on);
                        }
                    }
                    if insn.op == Op::Add
                        && let Some(rn) = resolve_name(rhs)
                        && candidates.contains(&rn)
                    {
                        for w in [2u16, 4u16, 8u16] {
                            if !is_divisible_by(lhs, u64::from(w), &defs, 4) {
                                arith_bad.entry(rn.clone()).or_default().insert(w);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Run per-width clean connected components so a mixed scratch local (e.g. odd +0x2B)
    // cannot poison unrelated clean typed-pointer walkers.
    let mut promoted: BTreeMap<String, String> = BTreeMap::new();
    for best_w in [2u16, 4u16, 8u16] {
        let is_eligible = |n: &String, promoted: &BTreeMap<String, String>| -> bool {
            !promoted.contains_key(n)
                && !float_deref.contains(n)
                && !non_ptr_use.contains(n)
                && !addr_align_bad.get(n).is_some_and(|s| s.contains(&best_w))
                && !arith_bad.get(n).is_some_and(|s| s.contains(&best_w))
        };
        let mut visited: BTreeSet<String> = BTreeSet::new();
        for start in &candidates {
            if visited.contains(start) || !is_eligible(start, &promoted) {
                continue;
            }
            let mut comp = Vec::new();
            let mut stack = vec![start.clone()];
            visited.insert(start.clone());
            while let Some(cur) = stack.pop() {
                comp.push(cur.clone());
                if let Some(nbrs) = edges.get(&cur) {
                    for nb in nbrs {
                        if is_eligible(nb, &promoted) && visited.insert(nb.clone()) {
                            stack.push(nb.clone());
                        }
                    }
                }
            }
            let mut total_derefs = 0usize;
            let mut best_cnt = 0usize;
            for n in &comp {
                if let Some(m) = deref_counts.get(n) {
                    for (&w, &c) in m {
                        total_derefs += c;
                        if w == best_w {
                            best_cnt += c;
                        }
                    }
                }
            }
            if total_derefs < 3 || best_cnt < 3 || best_cnt * 5 < total_derefs * 4 {
                continue;
            }
            let new_ty = match best_w {
                2 => "uint16_t *",
                4 => "uint32_t *",
                8 => "uint64_t *",
                _ => continue,
            };
            for n in comp {
                var_c_types.insert(n.clone(), new_ty.to_owned());
                typed_pointer_elems.insert(n.clone(), (best_w, true));
                promoted.insert(n, new_ty.to_owned());
            }
        }
    }
    promoted
}

pub(super) fn resolve_struct_field_addr_type(
    field_types: &BTreeMap<(String, String), String>,
    sname: &str,
    fname: &str,
) -> Option<String> {
    if fname.ends_with(']')
        && let Some((base, _)) = fname.split_once('[')
    {
        let fty = field_types.get(&(sname.to_owned(), base.trim().to_owned()))?;
        let (elem_ty, _) = fty.split_once('[')?;
        return Some(normalize_c_type(elem_ty.trim()));
    }
    let fty = field_types.get(&(sname.to_owned(), fname.to_owned()))?;
    if fty.contains('[') {
        return None;
    }
    Some(fty.clone())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn rewrite_struct_field_addr_casts(
    hir: &mut HirFunction,
    var_c_types: &BTreeMap<String, String>,
    struct_fields: &BTreeMap<String, BTreeMap<u64, String>>,
    union_fields: &BTreeMap<String, BTreeMap<(u64, u16), String>>,
    field_types: &BTreeMap<(String, String), String>,
    packed_struct_fields: &BTreeSet<(String, String)>,
    unprototyped_externs: &BTreeSet<String>,
    pointer_bytes: u16,
) {
    if struct_fields.is_empty() && union_fields.is_empty() {
        return;
    }
    let is_packed = |ptr_ty: &str, fname: &str| -> bool {
        let Some(sname) = ptr_ty
            .trim()
            .strip_suffix('*')
            .map(str::trim)
            .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())
        else {
            return false;
        };
        let bare = sname
            .strip_prefix("struct ")
            .or_else(|| sname.strip_prefix("union "))
            .unwrap_or(sname);
        packed_struct_fields.contains(&(bare.to_owned(), "*".to_owned()))
            || packed_struct_fields.contains(&(bare.to_owned(), fname.to_owned()))
            || fname.split(['.', '[']).next().is_some_and(|root| {
                packed_struct_fields.contains(&(bare.to_owned(), root.to_owned()))
            })
    };
    let resolve_field_access = |base: &str,
                                sname: &str,
                                off: u64,
                                cast_elem_sz: Option<u16>,
                                allow_dotted: bool|
     -> Option<(String, String)> {
        if let Some(fname) = struct_fields
            .get(base)
            .and_then(|f| f.get(&off))
            .filter(|fnm| allow_dotted || !fnm.contains('.'))
            && let Some(fty) = resolve_struct_field_addr_type(field_types, sname, fname)
        {
            return Some((fname.clone(), fty));
        }
        // Check array fields declared at `prev_off < off` (`field_X[N]` or `T[]`).
        if let Some(fmap) = struct_fields.get(base) {
            for (&prev_off, fname) in fmap.range(..off).rev() {
                let raw_name = fname.split('[').next().unwrap_or(fname);
                if (!allow_dotted && raw_name.contains('.')) || raw_name.contains('[') {
                    continue;
                }
                let Some(fty_raw) = field_types.get(&(sname.to_owned(), raw_name.to_owned()))
                else {
                    continue;
                };
                if let Some(lb) = fty_raw.find('[')
                    && let Some(rb) = fty_raw[lb + 1..].find(']')
                {
                    let elem_ty = normalize_c_type(fty_raw[..lb].trim());
                    let Some(elem_sz) = scalar_c_int_bits(&elem_ty)
                        .map(|(b, _)| u64::from(b / 8))
                        .or_else(|| {
                            (elem_ty.ends_with('*') && !elem_ty.contains("(*)"))
                                .then_some(u64::from(pointer_bytes))
                        })
                    else {
                        continue;
                    };
                    let len_str = fty_raw[lb + 1..lb + 1 + rb].trim();
                    let arr_len_opt = if len_str.is_empty() {
                        fmap.range((prev_off + 1)..)
                            .next()
                            .map(|(&next_off, _)| (next_off.saturating_sub(prev_off)) / elem_sz)
                            .or(Some(4096))
                    } else {
                        len_str.parse::<u64>().ok()
                    };
                    if let Some(arr_len) = arr_len_opt
                        && elem_sz > 0
                    {
                        let delta = off - prev_off;
                        if delta.is_multiple_of(elem_sz) {
                            let idx = delta / elem_sz;
                            if idx < arr_len {
                                return Some((format!("{raw_name}[{idx}]"), elem_ty));
                            }
                        }
                    }
                }
            }
        }
        if let Some(sz) = cast_elem_sz
            && let Some(uname) = union_fields
                .get(base)
                .and_then(|u| u.get(&(off, sz)))
                .filter(|fnm| allow_dotted || !fnm.contains('['))
            && let Some(fty) = resolve_struct_field_addr_type(field_types, sname, uname)
        {
            return Some((uname.clone(), fty));
        }
        None
    };
    let same_width_int_or_eq = |ncast_elem: &str, fty: &str| -> bool {
        let nf = normalize_c_type(fty);
        if nf == ncast_elem {
            return true;
        }
        if matches!(ncast_elem, "void *" | "const void *") {
            return false;
        }
        if let (Some((cb, _)), Some((fb, _))) =
            (scalar_c_int_bits(ncast_elem), scalar_c_int_bits(&nf))
        {
            return cb == fb;
        }
        false
    };
    let is_bare_unprototyped_call_arg = |text: &str, start: usize, end: usize| -> bool {
        let before = text[..start].trim_end();
        let after = text[end..].trim_start();
        if !(before.ends_with(['(', ',']) && after.starts_with([',', ')'])) {
            return false;
        }
        let mut depth = 0i32;
        let bytes = before.as_bytes();
        let mut open_pos = None;
        let mut k = bytes.len();
        while k > 0 {
            k -= 1;
            match bytes[k] {
                b')' => depth += 1,
                b'(' => {
                    if depth == 0 {
                        open_pos = Some(k);
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        let Some(op) = open_pos else {
            return false;
        };
        let fname = before[..op]
            .trim_end()
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        !fname.is_empty() && unprototyped_externs.contains(fname)
    };
    let resolve_indexed_array_field =
        |base: &str, sname: &str, off: u64, stride: u64, cast_elem_ty: &str| -> Option<String> {
            let fmap = struct_fields.get(base)?;
            for (&prev_off, fname) in fmap.range(..=off).rev() {
                let raw_name = fname.split('[').next().unwrap_or(fname);
                if raw_name.contains('[') {
                    continue;
                }
                let Some(fty_raw) = field_types.get(&(sname.to_owned(), raw_name.to_owned()))
                else {
                    continue;
                };
                if let Some(lb) = fty_raw.find('[')
                    && let Some(rb) = fty_raw[lb + 1..].find(']')
                {
                    let elem_ty = normalize_c_type(fty_raw[..lb].trim());
                    let Some(elem_sz) = scalar_c_int_bits(&elem_ty)
                        .map(|(b, _)| u64::from(b / 8))
                        .or_else(|| {
                            (elem_ty.ends_with('*') && !elem_ty.contains("(*)"))
                                .then_some(u64::from(pointer_bytes))
                        })
                    else {
                        continue;
                    };
                    let len_str = fty_raw[lb + 1..lb + 1 + rb].trim();
                    let arr_len_opt = if len_str.is_empty() {
                        fmap.range((prev_off + 1)..)
                            .next()
                            .map(|(&next_off, _)| (next_off.saturating_sub(prev_off)) / elem_sz)
                            .or(Some(4096))
                    } else {
                        len_str.parse::<u64>().ok()
                    };
                    if let Some(arr_len) = arr_len_opt
                        && elem_sz == stride
                        && stride > 0
                        && same_width_int_or_eq(cast_elem_ty, &elem_ty)
                    {
                        let delta = off - prev_off;
                        if delta.is_multiple_of(stride) {
                            let idx = delta / stride;
                            if idx < arr_len {
                                return Some(
                                    (raw_name.to_owned(), idx).0
                                        + &if idx == 0 {
                                            String::new()
                                        } else {
                                            format!(":{idx}")
                                        },
                                );
                            }
                        }
                    }
                }
            }
            None
        };
    let fold_deref_byte_offsets = |src: &str| -> String {
        if !(src.contains("(uint8_t *)") || src.contains("(uintptr_t)")) || !src.contains(" + ") {
            return src.to_owned();
        }
        let mut s = src.to_owned();
        // Match `*((T *)((uint8_t *)base + OFF))`, `*(T *)((uint8_t *)base + OFF)`,
        // and indexed array-field accesses `*(T *)((uint8_t *)base + (idx * S) + OFF)`.
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find("*(") {
            let start = search_from + rel;
            let after_star = start + 2;
            // Shape A: `*((uint8_t *)base + idx + OFF)` (single outer `*(...)` around sum).
            if s.as_bytes().get(after_star) == Some(&b'(')
                && let Some(outer_close) = find_matching_paren(&s, start + 1)
            {
                let expr_in = s[start + 2..outer_close].trim();
                if let Some(after_u8) = expr_in.strip_prefix("(uint8_t *)")
                    && let Some((base_raw, rest_raw)) = after_u8.split_once(" + ")
                    && let Some((mid_raw, off_raw)) = rest_raw.trim().rsplit_once(" + ")
                    && let Some(off) = parse_u64_int_lit(off_raw.trim())
                {
                    let base = strip_outer_parens(base_raw).trim();
                    let mid = strip_outer_parens(mid_raw.trim()).trim();
                    if let Some(base_ty) = var_c_types.get(base)
                        && let Some(sname) = base_ty
                            .trim()
                            .strip_suffix('*')
                            .map(str::trim)
                            .map(|st| st.strip_prefix("const ").unwrap_or(st).trim())
                    {
                        let parsed_idx = if let Some((idx_raw, sc_raw)) = mid.split_once(" * ")
                            && let Some(sc) = parse_u64_int_lit(sc_raw.trim())
                        {
                            Some((strip_outer_parens(idx_raw).trim().to_owned(), sc))
                        } else if !mid.contains(['+', '-', '*', '/', '(', ')'])
                            && expr_c_type_with_fields(mid, var_c_types, field_types)
                                .as_deref()
                                .is_some_and(|t| !is_pointer_c_type(t))
                        {
                            Some((mid.to_owned(), 1u64))
                        } else {
                            None
                        };
                        if let Some((idx_expr, stride)) = parsed_idx
                            && let Some(hit) =
                                resolve_indexed_array_field(base, sname, off, stride, "uint8_t")
                        {
                            let (fname, add_k) = match hit.split_once(':') {
                                Some((n, k)) => (n, k),
                                None => (hit.as_str(), ""),
                            };
                            let repl = if add_k.is_empty() {
                                format!("{base}->{fname}[{idx_expr}]")
                            } else {
                                format!("{base}->{fname}[{idx_expr} + {add_k}]")
                            };
                            s.replace_range(start..=outer_close, &repl);
                            search_from = start + repl.len();
                            continue;
                        }
                    }
                }
            }
            let double_paren = s.as_bytes().get(after_star) == Some(&b'(');
            let cast_open = if double_paren {
                after_star
            } else {
                after_star - 1
            };
            let Some(cast_close) = find_matching_paren(&s, cast_open) else {
                search_from = after_star;
                continue;
            };
            let cast_ty = s[cast_open + 1..cast_close].trim();
            if !cast_ty.ends_with('*') || is_fn_ptr_c_type(cast_ty) || cast_ty.starts_with('*') {
                search_from = after_star;
                continue;
            }
            let after_cast = cast_close + 1;
            let ws = s[after_cast..].len() - s[after_cast..].trim_start().len();
            let arg_open = after_cast + ws;
            if s.as_bytes().get(arg_open) != Some(&b'(') {
                search_from = after_star;
                continue;
            }
            let Some(arg_close) = find_matching_paren(&s, arg_open) else {
                search_from = after_star;
                continue;
            };
            let total_end = if double_paren {
                let tail = arg_close + 1;
                let ws2 = s[tail..].len() - s[tail..].trim_start().len();
                if s.as_bytes().get(tail + ws2) != Some(&b')') {
                    search_from = after_star;
                    continue;
                }
                tail + ws2 + 1
            } else {
                arg_close + 1
            };
            let inner = s[arg_open + 1..arg_close].trim();
            let ncast = normalize_c_type(cast_ty);
            let cast_elem_ty = ncast.strip_suffix('*').map(str::trim).unwrap_or("");
            let cast_elem_sz = pointer_elem_size(&ncast).and_then(|b| u16::try_from(b).ok());
            if let Some(after_u8) = inner
                .strip_prefix("(uint8_t *)")
                .or_else(|| inner.strip_prefix("(uintptr_t)"))
                && let Some((base_raw, off_raw)) = after_u8.split_once(" + ")
            {
                let base = strip_outer_parens(base_raw).trim();
                if let Some(off) = parse_u64_int_lit(off_raw.trim())
                    && let Some(base_ty) = var_c_types.get(base)
                    && let Some(sname) = base_ty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .map(|st| st.strip_prefix("const ").unwrap_or(st).trim())
                    && let Some((fname, fty)) =
                        resolve_field_access(base, sname, off, cast_elem_sz, true)
                {
                    let ptr_int_match = scalar_c_int_bits(cast_elem_ty)
                        .is_some_and(|(cb, _)| cb == pointer_bytes.saturating_mul(8))
                        && is_pointer_c_type(&fty)
                        && !is_fn_ptr_c_type(&fty);
                    let fold_ptr_field =
                        ptr_int_match && is_bare_unprototyped_call_arg(&s, start, total_end);
                    if same_width_int_or_eq(cast_elem_ty, &fty) || fold_ptr_field {
                        let repl = format!("{base}->{fname}");
                        s.replace_range(start..total_end, &repl);
                        search_from = start + repl.len();
                        continue;
                    }
                    if ptr_int_match
                        && s[..start].trim().is_empty()
                        && let Some(rhs_raw) = s[total_end..].trim_start().strip_prefix('=')
                        && !s[total_end..].trim_start().starts_with("==")
                    {
                        let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
                        let rhs_ty = expr_c_type_with_fields(rhs_t, var_c_types, field_types);
                        let is_ptr_rhs = rhs_t == "0"
                            || rhs_t == "NULL"
                            || rhs_ty
                                .as_deref()
                                .is_some_and(|rt| is_pointer_c_type(rt) && !is_fn_ptr_c_type(rt))
                            || rhs_t.starts_with("(uintptr_t)");
                        let is_same_w_int_rhs = pointer_bytes == 8
                            && rhs_ty
                                .as_deref()
                                .is_some_and(|rt| matches!(rt.trim(), "int64_t" | "uint64_t"));
                        if is_ptr_rhs || is_same_w_int_rhs {
                            let inner_rhs = strip_outer_parens(
                                rhs_t.strip_prefix("(uintptr_t)").unwrap_or(rhs_t).trim(),
                            )
                            .trim();
                            let repl = format!("{base}->{fname}");
                            let new_rhs = if is_same_w_int_rhs {
                                format!("({fty}){inner_rhs}")
                            } else if inner_rhs == "0"
                                || inner_rhs == "NULL"
                                || expr_c_type_with_fields(inner_rhs, var_c_types, field_types)
                                    .as_deref()
                                    .is_some_and(|rt| {
                                        let nrt = normalize_c_type(rt);
                                        nrt == normalize_c_type(&fty)
                                            || nrt == "void *"
                                            || nrt == "const void *"
                                    })
                            {
                                inner_rhs.to_owned()
                            } else {
                                format!("({fty}){inner_rhs}")
                            };
                            let semi = rhs_raw.trim_end().ends_with(';');
                            let stmt = format!("{repl} = {new_rhs}{}", if semi { ";" } else { "" });
                            s = stmt;
                            break;
                        }
                    }
                }
                // Check indexed array field: `(uint8_t *)base + (idx * S) + OFF` or `(uint8_t *)base + idx + OFF`.
                if let Some((mid_raw, off_raw)) = off_raw.trim().rsplit_once(" + ")
                    && let Some(off) = parse_u64_int_lit(off_raw.trim())
                    && let Some(base_ty) = var_c_types.get(base)
                    && let Some(sname) = base_ty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .map(|st| st.strip_prefix("const ").unwrap_or(st).trim())
                {
                    let mid = strip_outer_parens(mid_raw.trim()).trim();
                    let parsed_idx = if let Some((idx_raw, sc_raw)) = mid.split_once(" * ")
                        && let Some(sc) = parse_u64_int_lit(sc_raw.trim())
                    {
                        Some((strip_outer_parens(idx_raw).trim().to_owned(), sc))
                    } else if !mid.contains(['+', '-', '*', '/', '(', ')'])
                        && expr_c_type_with_fields(mid, var_c_types, field_types)
                            .as_deref()
                            .is_some_and(|t| !is_pointer_c_type(t))
                    {
                        Some((mid.to_owned(), 1u64))
                    } else {
                        None
                    };
                    if let Some((idx_expr, stride)) = parsed_idx
                        && let Some(hit) =
                            resolve_indexed_array_field(base, sname, off, stride, cast_elem_ty)
                    {
                        let (fname, add_k) = match hit.split_once(':') {
                            Some((n, k)) => (n, k),
                            None => (hit.as_str(), ""),
                        };
                        let repl = if add_k.is_empty() {
                            format!("{base}->{fname}[{idx_expr}]")
                        } else {
                            format!("{base}->{fname}[{idx_expr} + {add_k}]")
                        };
                        s.replace_range(start..total_end, &repl);
                        search_from = start + repl.len();
                        continue;
                    }
                }
            }
            // Also check `*(uint8_t *)(((uintptr_t)base + (uintptr_t)idx) + OFF)`.
            if cast_elem_ty == "uint8_t"
                && let Some((lhs_raw, off_raw)) = inner.rsplit_once(" + ")
                && let Some(off) = parse_u64_int_lit(off_raw.trim())
                && let Some((b_raw, i_raw)) = strip_outer_parens(lhs_raw.trim()).split_once(" + ")
            {
                let b_clean = strip_outer_parens(
                    b_raw
                        .trim()
                        .strip_prefix("(uintptr_t)")
                        .unwrap_or(b_raw.trim()),
                )
                .trim();
                let i_clean = strip_outer_parens(
                    i_raw
                        .trim()
                        .strip_prefix("(uintptr_t)")
                        .unwrap_or(i_raw.trim()),
                )
                .trim();
                if let Some(base_ty) = var_c_types.get(b_clean)
                    && let Some(sname) = base_ty
                        .trim()
                        .strip_suffix('*')
                        .map(str::trim)
                        .map(|st| st.strip_prefix("const ").unwrap_or(st).trim())
                    && !i_clean.contains(['+', '-', '*', '/', '(', ')'])
                    && let Some(ity) = expr_c_type_with_fields(i_clean, var_c_types, field_types)
                    && let Some(hit) =
                        resolve_indexed_array_field(b_clean, sname, off, 1, "uint8_t")
                {
                    let (fname, add_k) = match hit.split_once(':') {
                        Some((n, k)) => (n, k),
                        None => (hit.as_str(), ""),
                    };
                    let idx_fmt = if is_pointer_c_type(&ity) {
                        format!("(uintptr_t){i_clean}")
                    } else {
                        i_clean.to_owned()
                    };
                    let repl = if add_k.is_empty() {
                        format!("{b_clean}->{fname}[{idx_fmt}]")
                    } else {
                        format!("{b_clean}->{fname}[{idx_fmt} + {add_k}]")
                    };
                    s.replace_range(start..total_end, &repl);
                    search_from = start + repl.len();
                    continue;
                }
            }
            search_from = after_star;
        }
        s
    };
    let try_rewrite_rhs = |rhs: &str, dst_ty_opt: Option<&str>| -> Option<String> {
        let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
        let (cast_ty_opt, inner) = if let Some((cast_ty, inner_raw)) = split_whole_ptr_cast(rt) {
            if is_fn_ptr_c_type(&cast_ty) {
                return None;
            }
            (Some(cast_ty), strip_outer_parens(inner_raw).trim())
        } else {
            (None, rt)
        };
        let (cast_ty_opt, after_u8) = if let Some(rest) = inner
            .strip_prefix("(uint8_t *)")
            .or_else(|| inner.strip_prefix("(uintptr_t)"))
        {
            (cast_ty_opt, rest)
        } else if cast_ty_opt
            .as_deref()
            .is_some_and(|c| matches!(c.trim(), "uint8_t *" | "const uint8_t *" | "uintptr_t"))
            && inner.contains(" + ")
        {
            (None, inner)
        } else {
            return None;
        };
        let (base_raw, off_raw) = after_u8.split_once(" + ")?;
        let base = strip_outer_parens(base_raw).trim();
        let off = parse_u64_int_lit(off_raw.trim())?;
        if off == 0 {
            return None;
        }
        let base_ty = var_c_types.get(base)?;
        let base_is_const = base_ty.trim_start().starts_with("const ");
        let sname = base_ty
            .trim()
            .strip_suffix('*')
            .map(str::trim)
            .map(|s| s.strip_prefix("const ").unwrap_or(s).trim())?;
        let ncast_opt = cast_ty_opt.as_deref().map(normalize_c_type);
        let cast_elem_sz = ncast_opt
            .as_deref()
            .and_then(pointer_elem_size)
            .and_then(|b| u16::try_from(b).ok());
        let (fname, fty) = resolve_field_access(base, sname, off, cast_elem_sz, false)?;
        if is_packed(base_ty, &fname) {
            return None;
        }
        let nfptr = normalize_c_type(&format!("{fty} *"));
        let const_nfptr = format!("const {nfptr}");
        let dst_is_void = dst_ty_opt.is_some_and(|d| d.trim() == "void *");
        let dst_is_const_void = dst_ty_opt.is_some_and(|d| d.trim() == "const void *");
        let target_ty = dst_ty_opt
            .map(normalize_c_type)
            .or_else(|| ncast_opt.clone())?;
        if base_is_const {
            if dst_is_const_void || target_ty == const_nfptr {
                return Some(format!("&{base}->{fname}"));
            }
            if let Some(ncast) = ncast_opt
                && let Some(dsz) = pointer_elem_size(&ncast)
                && let Some(fsz) = scalar_c_int_bits(&fty)
                    .map(|(b, _)| u64::from(b / 8))
                    .or_else(|| {
                        (is_pointer_c_type(&fty) && !is_fn_ptr_c_type(&fty))
                            .then_some(u64::from(pointer_bytes))
                    })
                && dsz == fsz
            {
                return Some(format!("({ncast})&{base}->{fname}"));
            }
            return None;
        }
        if dst_is_void || dst_is_const_void || target_ty == nfptr {
            return Some(format!("&{base}->{fname}"));
        }
        if let Some(ncast) = ncast_opt
            && let Some(dsz) = pointer_elem_size(&ncast)
            && let Some(fsz) = scalar_c_int_bits(&fty)
                .map(|(b, _)| u64::from(b / 8))
                .or_else(|| {
                    (is_pointer_c_type(&fty) && !is_fn_ptr_c_type(&fty))
                        .then_some(u64::from(pointer_bytes))
                })
            && dsz == fsz
        {
            return Some(format!("({ncast})&{base}->{fname}"));
        }
        None
    };
    let fold_call_arg_field_addrs = |src: &str| -> String {
        if !(src.contains("(uintptr_t)") || src.contains("(uint8_t *)"))
            || !src.contains(" + ")
            || unprototyped_externs.is_empty()
        {
            return src.to_owned();
        }
        let mut s = src.to_owned();
        let mut sf = 0usize;
        while sf < s.len() {
            let b = s.as_bytes();
            let mut i = sf;
            let mut open_idx = None;
            while i < b.len() {
                if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                    let st = i;
                    i += 1;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    let rest = s[i..].trim_start();
                    if rest.starts_with('(') && unprototyped_externs.contains(&s[st..i]) {
                        open_idx = Some(i + (s[i..].len() - rest.len()));
                        break;
                    }
                    continue;
                }
                i += 1;
            }
            let Some(op) = open_idx else { break };
            let Some(cp) = find_matching_paren(&s, op) else {
                sf = op + 1;
                continue;
            };
            let mut depth = 0usize;
            let mut commas = Vec::new();
            for k in op + 1..cp {
                match s.as_bytes()[k] {
                    b'(' | b'[' => depth += 1,
                    b')' | b']' => depth = depth.saturating_sub(1),
                    b',' if depth == 0 => commas.push(k),
                    _ => {}
                }
            }
            let mut spans = Vec::new();
            let mut astart = op + 1;
            for cpos in commas {
                spans.push((astart, cpos));
                astart = cpos + 1;
            }
            spans.push((astart, cp));
            let mut args: Vec<String> = spans.iter().map(|&(a, e)| s[a..e].to_owned()).collect();
            let mut changed = false;
            for arg in &mut args {
                let raw = strip_outer_parens(arg.trim()).trim();
                let Some(after) = raw
                    .strip_prefix("(uintptr_t)")
                    .or_else(|| raw.strip_prefix("(uint8_t *)"))
                else {
                    continue;
                };
                let Some((b_raw, off_raw)) = after.split_once(" + ") else {
                    continue;
                };
                let base = strip_outer_parens(b_raw.trim()).trim();
                let Some(off) = parse_u64_int_lit(off_raw.trim()) else {
                    continue;
                };
                if off == 0 {
                    continue;
                }
                let Some(base_ty) = var_c_types.get(base) else {
                    continue;
                };
                let Some(sname) = base_ty
                    .trim()
                    .strip_suffix('*')
                    .map(str::trim)
                    .map(|x| x.strip_prefix("const ").unwrap_or(x).trim())
                else {
                    continue;
                };
                if let Some((fname, _)) = resolve_field_access(base, sname, off, None, false)
                    && !is_packed(base_ty, &fname)
                {
                    let lead = &arg[..arg.len() - arg.trim_start().len()];
                    let trail = &arg[arg.trim_end().len()..];
                    *arg = format!("{lead}&{base}->{fname}{trail}");
                    changed = true;
                }
            }
            if changed {
                let joined = args.join(",");
                s.replace_range(op + 1..cp, &joined);
                sf = op + 1 + joined.len() + 1;
            } else {
                sf = cp + 1;
            }
        }
        s
    };

    for st in &mut hir.statements {
        let StatementKind::Instruction { instruction } = &mut st.kind else {
            continue;
        };
        let orig = instruction.format_override.clone().unwrap_or_else(|| {
            crate::hir::printer::render_instruction(&hir.expressions, instruction)
        });
        if !(orig.contains("(uint8_t *)") || orig.contains("(uintptr_t)")) || !orig.contains(" + ")
        {
            continue;
        }
        let folded = fold_deref_byte_offsets(&orig);
        let mut updated = (folded != orig).then_some(folded);
        let cur = updated.as_deref().unwrap_or(&orig);
        let call_folded = fold_call_arg_field_addrs(cur);
        if call_folded != cur {
            updated = Some(call_folded);
        }
        let cur = updated.as_deref().unwrap_or(&orig);
        if (cur.contains("(uint8_t *)") || cur.contains("(uintptr_t)"))
            && cur.contains(" + ")
            && let Some((lhs, rhs)) = split_top_level_assign(cur)
        {
            let dst_ty = expr_c_type_with_fields(lhs.trim(), var_c_types, field_types);
            if let Some(new_rhs) = try_rewrite_rhs(rhs.trim(), dst_ty.as_deref()) {
                updated = Some(format!("{} = {new_rhs};", lhs.trim()));
            }
        }
        if let Some(u) = updated {
            instruction.format_override = Some(u);
        }
    }
    for expr in &mut hir.expressions {
        if let Some(ov) = &expr.format_override
            && (ov.contains("(uint8_t *)") || ov.contains("(uintptr_t)"))
            && ov.contains(" + ")
        {
            let folded = fold_deref_byte_offsets(ov);
            if folded != *ov {
                expr.format_override = Some(folded);
            }
        }
    }
}

pub(crate) fn coerce_for_target(
    expr: &str,
    target_ty: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    coerce_for_target_with_fields(expr, target_ty, var_c_types, empty_field_types())
}

pub(super) fn coerce_for_target_with_fields(
    expr: &str,
    target_ty: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = expr.trim();
    let norm_target = normalize_c_type(target_ty);
    let src_ty = expr_c_type_with_fields(trimmed, var_c_types, field_types);
    if let Some(ref sty) = src_ty {
        let st = sty.trim();
        if st.starts_with("struct ") && !st.contains('*') && !st.contains('[') {
            if is_pointer_c_type(&norm_target) {
                return format!("({norm_target})&{}", wrap_cast_atom_ssa(trimmed));
            }
            if norm_target != "void" && !norm_target.starts_with("struct ") {
                let scalar_ty = match norm_target.as_str() {
                    "bool" | "_Bool" | "int8_t" | "uint8_t" | "char" => "uint8_t",
                    "int16_t" | "uint16_t" | "short" | "unsigned short" => "uint16_t",
                    "int32_t" | "uint32_t" | "int" | "unsigned int" => "uint32_t",
                    "float" => "float",
                    "double" => "double",
                    _ => "uint64_t",
                };
                return format!("*({scalar_ty} *)&{}", wrap_cast_atom_ssa(trimmed));
            }
        }
    }
    if matches!(norm_target.as_str(), "float" | "double")
        && src_ty.as_deref().is_some_and(is_pointer_c_type)
    {
        return format!("({norm_target})(uintptr_t){}", wrap_cast_atom_ssa(trimmed));
    }
    if is_pointer_c_type(&norm_target) {
        if is_zero_literal(trimmed) {
            return trimmed.to_owned();
        }
        let inner_trim = strip_outer_parens(trimmed).trim();
        if is_fn_ptr_c_type(&norm_target)
            && let Some((existing_fn, rest)) = split_whole_fn_ptr_cast(inner_trim)
        {
            let rest_t = strip_outer_parens(rest).trim();
            let rest_is_narrow = is_narrow_int_expr_with_fields(rest_t, var_c_types, field_types);
            if normalize_c_type(&existing_fn) == norm_target && !rest_is_narrow {
                return inner_trim.to_owned();
            }
            if rest_is_narrow {
                return format!("({norm_target})(uintptr_t){}", wrap_cast_atom_ssa(rest_t));
            }
            return format!("({norm_target}){rest}");
        }
        if let Some((existing_ptr, rest)) = split_whole_ptr_cast(inner_trim) {
            if normalize_c_type(&existing_ptr) == norm_target {
                return inner_trim.to_owned();
            }
            if !is_fn_ptr_c_type(&existing_ptr) && !is_fn_ptr_c_type(&norm_target) {
                return format!("({norm_target}){rest}");
            }
        }
        if src_ty.as_deref() == Some(norm_target.as_str()) {
            return trimmed.to_owned();
        }
        if trimmed.starts_with('"')
            && trimmed.ends_with('"')
            && matches!(
                norm_target.as_str(),
                "char *" | "const char *" | "void *" | "const void *"
            )
        {
            return trimmed.to_owned();
        }
        if let Some(ref sty) = src_ty
            && is_pointer_or_array_c_type(sty)
        {
            let target_is_fn = is_fn_ptr_c_type(&norm_target);
            let src_is_fn = is_fn_ptr_c_type(sty);
            let sty_decayed = array_decayed_ptr_type(sty).or_else(|| {
                sty.trim()
                    .strip_suffix("[]")
                    .map(|elem| format!("{elem} *"))
            });
            let sty_cmp = sty_decayed.as_deref().unwrap_or(sty.as_str());
            if sty_cmp == norm_target || (target_is_fn && src_is_fn) {
                return trimmed.to_owned();
            }
            if !target_is_fn
                && !src_is_fn
                && ((norm_target == "void *" && !sty_cmp.starts_with("const "))
                    || norm_target == "const void *"
                    || (sty_cmp == "void *" && !norm_target.starts_with("const ")))
            {
                return trimmed.to_owned();
            }
            if target_is_fn != src_is_fn && src_is_fn {
                return format!("({norm_target})(uintptr_t){}", wrap_cast_atom_ssa(trimmed));
            }
            return format!("({norm_target}){}", wrap_cast_atom_ssa(trimmed));
        }
        let inner = strip_outer_parens(trimmed).trim();
        if let Some(("uintptr_t", rest)) = split_whole_scalar_cast(inner) {
            let rest_t = rest.trim();
            return format!("({norm_target}){}", wrap_cast_atom_ssa(rest_t));
        }
        let inner_stripped = strip_outer_parens(trimmed).trim();
        if is_fn_ptr_c_type(&norm_target)
            && (inner_stripped.starts_with('*') || inner_stripped.starts_with('&'))
        {
            if is_narrow_int_expr_with_fields(inner_stripped, var_c_types, field_types) {
                return format!("({norm_target})(uintptr_t)({inner_stripped})");
            }
            return format!("({norm_target}){inner_stripped}");
        }
        let atom = wrap_cast_atom_ssa(trimmed);
        if src_ty
            .as_deref()
            .is_some_and(|s| matches!(s.trim(), "float" | "double"))
            || is_narrow_int_expr_with_fields(inner_stripped, var_c_types, field_types)
        {
            return format!("({norm_target})(uintptr_t){atom}");
        }
        return format!("({norm_target}){atom}");
    }
    if norm_target != "void" && src_ty.as_deref().is_some_and(is_pointer_or_array_c_type) {
        let inner = strip_outer_parens(trimmed);
        if matches!(split_whole_scalar_cast(inner), Some(("uintptr_t", _))) {
            return inner.to_owned();
        }
        if let Some((_cast, rest)) = split_whole_ptr_cast(inner) {
            let rest_clean = strip_outer_parens(rest).trim();
            let is_num = rest_clean
                .strip_prefix("0x")
                .or_else(|| rest_clean.strip_prefix("0X"))
                .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
                || (!rest_clean.is_empty() && rest_clean.chars().all(|c| c.is_ascii_digit()));
            if is_num
                || expr_c_type_with_fields(rest_clean, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|rt| !is_pointer_c_type(rt))
            {
                return rest.trim().to_owned();
            }
            return format!("(uintptr_t){}", rest.trim());
        }
        return format!("(uintptr_t){}", wrap_cast_atom_ssa(trimmed));
    }
    trimmed.to_owned()
}

fn parse_u64_int_lit(s: &str) -> Option<u64> {
    let mut c = strip_outer_parens(s).trim();
    if c.is_empty() {
        return None;
    }
    for suf in ["ULL", "ull", "UL", "ul", "LL", "ll", "U", "u", "L", "l"] {
        if let Some(x) = c.strip_suffix(suf) {
            c = x;
            break;
        }
    }
    if let Some(hex) = c.strip_prefix("0x").or_else(|| c.strip_prefix("0X")) {
        (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(hex, 16).ok())
            .flatten()
    } else {
        (!c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
            .then(|| c.parse::<u64>().ok())
            .flatten()
    }
}

pub(super) fn format_exact_fp_const_bits(bits: u64, is_f32: bool) -> Option<String> {
    if is_f32 {
        if bits > u64::from(u32::MAX) {
            return None;
        }
        let b = bits as u32;
        let n = f32::from_bits(b);
        if !n.is_finite() || (n == 0.0 && n.is_sign_negative()) {
            return None;
        }
        let lit = format!("{n:?}");
        if lit.parse::<f32>().ok().is_some_and(|p| p.to_bits() == b) {
            Some(format!("{lit}f"))
        } else {
            None
        }
    } else {
        let n = f64::from_bits(bits);
        if !n.is_finite() || (n == 0.0 && n.is_sign_negative()) {
            return None;
        }
        let lit = format!("{n:?}");
        if lit.parse::<f64>().ok().is_some_and(|p| p.to_bits() == bits) {
            Some(lit)
        } else {
            None
        }
    }
}

pub(super) fn is_fp_expr_or_lit(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> bool {
    let inner = strip_outer_parens(expr.trim()).trim();
    if inner.starts_with("float_from_bits(")
        || inner.starts_with("double_from_bits(")
        || inner.starts_with("(float)")
        || inner.starts_with("(double)")
    {
        return true;
    }
    if (inner.contains('.')
        && !inner.contains("->")
        && !inner.starts_with('"')
        && !inner.contains(' '))
        || (inner.ends_with('f')
            && inner.len() > 1
            && inner[..inner.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '+'))
    {
        return true;
    }
    expr_c_type_with_fields(inner, var_c_types, field_types)
        .as_deref()
        .is_some_and(|t| matches!(t.trim(), "float" | "double"))
}

pub(super) fn coerce_fp_bits_if_needed(
    expr: &str,
    target_ty: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = expr.trim();
    let nt = normalize_c_type(target_ty);
    if !matches!(nt.as_str(), "float" | "double") {
        return trimmed.to_owned();
    }
    let is_f32 = nt == "float";
    let helper = if is_f32 {
        "float_from_bits"
    } else {
        "double_from_bits"
    };
    let inner = strip_outer_parens(trimmed).trim();
    let has_balanced_parens = |s: &str| -> bool {
        let mut depth = 0isize;
        let mut in_quote: Option<u8> = None;
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        depth == 0
    };
    if nt == "double"
        && let Some(raw) = inner
            .strip_prefix("double_to_bits(")
            .and_then(|s| s.strip_suffix(')'))
        && has_balanced_parens(raw)
    {
        return strip_outer_parens(raw).trim().to_owned();
    }
    if nt == "float"
        && let Some(raw) = inner
            .strip_prefix("float_to_bits(")
            .and_then(|s| s.strip_suffix(')'))
        && has_balanced_parens(raw)
    {
        return strip_outer_parens(raw).trim().to_owned();
    }
    if inner.starts_with("float_from_bits(")
        || inner.starts_with("double_from_bits(")
        || inner.starts_with("(float)")
        || inner.starts_with("(double)")
    {
        return trimmed.to_owned();
    }
    if is_zero_literal(inner) {
        return if is_f32 {
            "0.0f".to_owned()
        } else {
            "0.0".to_owned()
        };
    }
    if let Some(bits) = parse_u64_int_lit(inner) {
        if let Some(lit) = format_exact_fp_const_bits(bits, is_f32) {
            return lit;
        }
        return format!("{helper}({inner})");
    }
    let is_fp_lit = (inner.contains('.')
        && !inner.contains("->")
        && !inner.starts_with('"')
        && !inner.contains(' '))
        || (inner.ends_with('f')
            && inner.len() > 1
            && inner[..inner.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '+'));
    if is_fp_lit {
        return trimmed.to_owned();
    }
    if let Some((cond, t_arm, f_arm)) = split_top_level_ternary(inner) {
        let t_is_fp = is_fp_expr_or_lit(t_arm, var_c_types, field_types);
        let f_is_fp = is_fp_expr_or_lit(f_arm, var_c_types, field_types);
        let t_is_lit = parse_u64_int_lit(t_arm).is_some() || is_zero_literal(t_arm);
        let f_is_lit = parse_u64_int_lit(f_arm).is_some() || is_zero_literal(f_arm);
        if (t_is_fp || f_is_fp) && (t_is_fp || t_is_lit) && (f_is_fp || f_is_lit) {
            let t_co = coerce_fp_bits_if_needed(t_arm, &nt, var_c_types, field_types);
            let f_co = coerce_fp_bits_if_needed(f_arm, &nt, var_c_types, field_types);
            let wrapped = trimmed.starts_with('(') && trimmed.ends_with(')');
            return if wrapped {
                format!("({cond} ? {t_co} : {f_co})")
            } else {
                format!("{cond} ? {t_co} : {f_co}")
            };
        }
    }
    if let Some(sty) = expr_c_type_with_fields(trimmed, var_c_types, field_types) {
        let st = sty.trim();
        if st == nt {
            return trimmed.to_owned();
        }
        if matches!(st, "float" | "double") {
            return format!("({nt}){}", wrap_cast_atom_ssa(trimmed));
        }
    }
    format!("{helper}({inner})")
}

pub(super) fn split_top_level_ternary(expr: &str) -> Option<(&str, &str, &str)> {
    let inner = strip_outer_parens(expr.trim());
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut q_pos = None;
    let mut nested = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'?' if depth == 0 && q_pos.is_none() => q_pos = Some(i),
            b'?' if depth == 0 => nested += 1,
            b':' if depth == 0 && q_pos.is_some() => {
                if nested == 0 {
                    let q = q_pos?;
                    return Some((
                        inner[..q].trim(),
                        inner[q + 1..i].trim(),
                        inner[i + 1..].trim(),
                    ));
                }
                nested -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn reconcile_ternary_rhs(
    rhs: &str,
    lhs_ty: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    let (cond, t_arm, f_arm) = split_top_level_ternary(rhs)?;
    let mut t_co = coerce_for_target_with_fields(t_arm, lhs_ty, var_c_types, field_types);
    let mut f_co = coerce_for_target_with_fields(f_arm, lhs_ty, var_c_types, field_types);
    let t_ty = expr_c_type_with_fields(&t_co, var_c_types, field_types);
    let f_ty = expr_c_type_with_fields(&f_co, var_c_types, field_types);
    let t_ptr = t_ty.as_deref().is_some_and(is_pointer_c_type);
    let f_ptr = f_ty.as_deref().is_some_and(is_pointer_c_type);
    let lhs_is_ptr = is_pointer_c_type(lhs_ty);
    if (!lhs_is_ptr && (t_ptr || f_ptr))
        || (t_ptr != f_ptr
            && !(t_ptr && is_zero_literal(&f_co))
            && !(f_ptr && is_zero_literal(&t_co)))
    {
        t_co = coerce_for_target_with_fields(&t_co, "uintptr_t", var_c_types, field_types);
        f_co = coerce_for_target_with_fields(&f_co, "uintptr_t", var_c_types, field_types);
    } else if t_ptr && f_ptr && t_ty != f_ty && !is_zero_literal(&t_co) && !is_zero_literal(&f_co) {
        let strip_byte_str_cast = |s: &str| -> Option<String> {
            let (cty, inner) = split_whole_ptr_cast(s.trim())?;
            let inn = strip_outer_parens(inner).trim();
            if matches!(
                cty.trim(),
                "int8_t *" | "uint8_t *" | "const int8_t *" | "const uint8_t *"
            ) && inn.starts_with('"')
                && inn.ends_with('"')
            {
                Some(inn.to_owned())
            } else {
                None
            }
        };
        let t_is_char = t_ty
            .as_deref()
            .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
        let f_is_char = f_ty
            .as_deref()
            .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
        if t_is_char && let Some(bare_str) = strip_byte_str_cast(&f_co) {
            f_co = bare_str;
        } else if f_is_char && let Some(bare_str) = strip_byte_str_cast(&t_co) {
            t_co = bare_str;
        } else {
            let target = if lhs_is_ptr { lhs_ty } else { "void *" };
            t_co = coerce_for_target_with_fields(&t_co, target, var_c_types, field_types);
            f_co = coerce_for_target_with_fields(&f_co, target, var_c_types, field_types);
        }
    }
    let out = format!("{cond} ? {t_co} : {f_co}");
    Some(coerce_for_target_with_fields(
        &out,
        lhs_ty,
        var_c_types,
        field_types,
    ))
}

pub(super) fn cast_ptr_to_uintptr(expr: &str, var_c_types: &BTreeMap<String, String>) -> String {
    let trimmed = expr.trim();
    if expr_c_type(trimmed, var_c_types)
        .as_deref()
        .is_some_and(is_pointer_c_type)
    {
        let inner = strip_outer_parens(trimmed);
        if inner.starts_with("(uintptr_t)") {
            return inner.to_owned();
        }
        return format!("(uintptr_t)({inner})");
    }
    trimmed.to_owned()
}

pub(super) fn has_unsigned_decl_c_type(ty: &str) -> bool {
    matches!(
        ty.trim(),
        "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "uintptr_t"
            | "size_t"
            | "unsigned int"
            | "unsigned long"
            | "unsigned long long"
            | "unsigned char"
    )
}

fn is_already_masked_to_bits(s: &str, bits: u16) -> bool {
    let t = strip_outer_parens(s).trim();
    if let Some((_, mask_rhs)) = t.rsplit_once('&') {
        let m = strip_outer_parens(mask_rhs).trim();
        let m_clean = m.trim_end_matches(['u', 'U', 'l', 'L']);
        let parsed = if let Some(hex) = m_clean
            .strip_prefix("0x")
            .or_else(|| m_clean.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()
        } else {
            m_clean.parse::<u64>().ok()
        };
        if let Some(val) = parsed {
            let max_for_bits = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << u32::from(bits)) - 1
            };
            if val <= max_for_bits {
                return true;
            }
        }
    }
    false
}

fn needs_subword_unsigned_cast(t: &str, bits: u16, ty_opt: Option<&str>) -> bool {
    if !matches!(bits, 8 | 16 | 32) {
        return false;
    }
    let u_ty = c_int_type(false, bits);
    if t.starts_with(&format!("({u_ty})")) || is_already_masked_to_bits(t, bits) {
        return false;
    }
    ty_opt.is_some_and(|ty| {
        !is_pointer_c_type(ty)
            && scalar_c_int_bits(ty).is_some_and(|(decl_bits, _)| decl_bits > bits)
    })
}

pub(super) fn maybe_coerce_cmp_pointers(
    lhs: &str,
    rhs: &str,
    var_c_types: &BTreeMap<String, String>,
) -> (String, String) {
    let l_ty = expr_c_type(lhs, var_c_types);
    let r_ty = expr_c_type(rhs, var_c_types);
    let l_ptr = l_ty.as_deref().is_some_and(is_pointer_c_type);
    let r_ptr = r_ty.as_deref().is_some_and(is_pointer_c_type);
    if !l_ptr && !r_ptr {
        return (lhs.to_owned(), rhs.to_owned());
    }
    if (l_ptr && is_zero_literal(rhs)) || (r_ptr && is_zero_literal(lhs)) {
        return (lhs.to_owned(), rhs.to_owned());
    }
    if l_ptr && r_ptr {
        let strip_ptr_qual = |ty: &Option<String>| {
            ty.as_deref().map(|s| {
                let mut t = s.trim();
                t = t.strip_prefix("const ").unwrap_or(t).trim();
                if let Some(elem) = t.strip_suffix("[]") {
                    format!("{elem} *")
                } else {
                    t.to_owned()
                }
            })
        };
        let lb = strip_ptr_qual(&l_ty);
        let rb = strip_ptr_qual(&r_ty);
        if lb == rb || lb.as_deref() == Some("void *") || rb.as_deref() == Some("void *") {
            return (lhs.to_owned(), rhs.to_owned());
        }
    }
    (
        cast_ptr_to_uintptr(lhs, var_c_types),
        cast_ptr_to_uintptr(rhs, var_c_types),
    )
}

pub(super) fn maybe_coerce_cmp_with_signed(
    lhs: &str,
    rhs: &str,
    is_signed_order: bool,
    width: u16,
    var_c_types: &BTreeMap<String, String>,
) -> (String, String) {
    let (mut l, mut r) = maybe_coerce_cmp_pointers(lhs, rhs, var_c_types);
    let bits = match width {
        1 => 8,
        2 => 16,
        4 => 32,
        16 => 128,
        _ => 64,
    };
    let resolve_ty = |t: &str| -> Option<String> {
        var_c_types.get(t).cloned().or_else(|| {
            let is_lit = is_safe_c_arith_literal(t, true, bits as u32)
                || (t.starts_with('-') && t[1..].chars().all(|c| c.is_ascii_digit()));
            (!is_lit).then(|| expr_c_type(t, var_c_types)).flatten()
        })
    };
    if is_signed_order {
        let int_ty = c_int_type(true, bits);
        let cast_signed_width = |s: String| -> String {
            let t = strip_outer_parens(&s).trim();
            let ty_opt = resolve_ty(t);
            if ty_opt.as_deref().is_some_and(is_pointer_c_type) {
                if bits < 64 && bits != 128 {
                    if t.starts_with(&format!("({int_ty})(intptr_t)")) {
                        s
                    } else {
                        format!("({int_ty})(intptr_t)({t})")
                    }
                } else if t.starts_with("(intptr_t)") {
                    s
                } else {
                    format!("(intptr_t)({t})")
                }
            } else if !t.starts_with(&format!("({int_ty})"))
                && !t.starts_with("(__int128)")
                && ty_opt.as_deref().is_some_and(|ty| {
                    has_unsigned_decl_c_type(ty)
                        || scalar_c_int_bits(ty).is_some_and(|(decl_bits, _)| decl_bits > bits)
                })
            {
                format!("({int_ty})({t})")
            } else {
                s
            }
        };
        l = cast_signed_width(l);
        r = cast_signed_width(r);
    } else if matches!(bits, 8 | 16 | 32) {
        let u_ty = c_int_type(false, bits);
        let cast_subword = |s: String| -> String {
            let t = strip_outer_parens(&s).trim();
            let ty_opt = resolve_ty(t);
            if needs_subword_unsigned_cast(t, bits, ty_opt.as_deref()) {
                format!("({u_ty})({t})")
            } else {
                s
            }
        };
        l = cast_subword(l);
        r = cast_subword(r);
    }
    (l, r)
}

pub(super) fn format_fn_header(
    ret_c_type: &str,
    fn_name: &str,
    param_decls: &[(String, String)],
) -> String {
    let param_items: Vec<String> = param_decls
        .iter()
        .map(|(name, ty)| {
            let norm = normalize_c_type(ty);
            if norm.contains("(*)") {
                norm.replacen("(*)", &format!("(*{name})"), 1)
            } else if norm.ends_with('*') {
                format!("{norm}{name}")
            } else {
                format!("{norm} {name}")
            }
        })
        .collect();
    let params = if param_items.is_empty() {
        "void".to_owned()
    } else {
        param_items.join(", ")
    };
    let ret = normalize_c_type(ret_c_type);
    let prefix = if ret.ends_with('*') {
        format!("{ret}{fn_name}(")
    } else {
        format!("{ret} {fn_name}(")
    };
    let single = format!("{prefix}{params}) {{");
    if single.len() <= 160 || param_items.is_empty() {
        return single;
    }
    let mut out = String::with_capacity(single.len() + param_items.len() * 6);
    out.push_str(&prefix);
    out.push('\n');
    let mut line = String::from("    ");
    for (idx, item) in param_items.iter().enumerate() {
        let sep = if idx + 1 < param_items.len() { "," } else { "" };
        let piece_len = item.len() + sep.len();
        if line.len() > 4 && line.len() + 1 + piece_len > 140 {
            out.push_str(&line);
            out.push('\n');
            line = String::from("    ");
        } else if line.len() > 4 {
            line.push(' ');
        }
        line.push_str(item);
        line.push_str(sep);
    }
    if !line.trim().is_empty() {
        out.push_str(&line);
    }
    out.push_str(") {");
    out
}

pub(super) fn read_rodata_table(
    analysis: &Analysis,
    addr: u64,
    used_rodata_addrs: &BTreeSet<u64>,
) -> Option<Vec<u8>> {
    let sec = analysis.layout.section(addr)?;
    let is_data_rel_ro = sec.name == ".data.rel.ro" || sec.name.starts_with(".data.rel.ro.");
    if sec.executable || (sec.writable && !is_data_rel_ro) || is_metadata_section_name(&sec.name) {
        return None;
    }
    let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    let sec_bytes = sec.bytes(payload);
    let start_off = usize::try_from(addr.checked_sub(sec.address)?.checked_mul(unit)?).ok()?;
    if start_off >= sec_bytes.len() {
        return None;
    }
    let sec_end = sec.address.saturating_add((sec_bytes.len() as u64) / unit);
    let mut end_addr = sec_end;
    if let Some(&next_g) = used_rodata_addrs.range((addr + 1)..).next() {
        end_addr = end_addr.min(next_g);
    }
    for s in &analysis.strings {
        if s.address > addr && s.address < end_addr {
            end_addr = s.address;
        }
    }
    let max_bytes = usize::try_from(end_addr.saturating_sub(addr).saturating_mul(unit))
        .unwrap_or(4096)
        .clamp(1, 4096);
    let end_off = (start_off + max_bytes).min(sec_bytes.len());
    Some(sec_bytes[start_off..end_off].to_vec())
}

pub(super) fn format_rodata_preview(bytes: &[u8]) -> String {
    let mut text = String::new();
    let mut truncated = false;
    let mut rest = bytes;
    'outer: while !rest.is_empty() {
        let valid = match std::str::from_utf8(rest) {
            Ok(s) => s,
            Err(e) => {
                if e.valid_up_to() == 0 {
                    break;
                }
                std::str::from_utf8(&rest[..e.valid_up_to()]).unwrap_or("")
            }
        };
        if valid.is_empty() {
            break;
        }
        for ch in valid.chars() {
            if ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) {
                break 'outer;
            }
            if text.chars().count() >= 48 {
                truncated = true;
                break 'outer;
            }
            text.push(ch);
        }
        rest = &rest[valid.len()..];
    }
    if text.chars().count() >= 4 {
        let mut esc = String::with_capacity(text.len() + 4);
        for ch in text.chars() {
            match ch {
                '\\' => esc.push_str("\\\\"),
                '"' => esc.push_str("\\\""),
                '\n' => esc.push_str("\\n"),
                '\r' => esc.push_str("\\r"),
                '\t' => esc.push_str("\\t"),
                _ => esc.push(ch),
            }
        }
        let safe = esc.replace("*/", "*\\/");
        let suffix = if truncated { "..." } else { "" };
        return format!("\"{safe}{suffix}\"");
    }
    let hex_preview: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02X}")).collect();
    if bytes.len() > 8 {
        format!("{}...", hex_preview.join(" "))
    } else {
        hex_preview.join(" ")
    }
}

pub(super) fn parse_const_len_arg(arg: &str) -> Option<usize> {
    let t = arg.trim();
    let val = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()?
    } else {
        t.parse::<usize>().ok()?
    };
    (1..=128).contains(&val).then_some(val)
}

pub(super) fn try_read_rodata_utf8_slice(
    analysis: &Analysis,
    addr: u64,
    len: usize,
) -> Option<String> {
    if !(1..=128).contains(&len) {
        return None;
    }
    let sec = analysis.layout.section(addr)?;
    let is_wasm_active_data = analysis.layout.architecture == zeus_core::arch::Architecture::Wasm
        && sec.name.starts_with(".data")
        && sec.file_size > 0;
    if sec.executable
        || (sec.writable && !is_wasm_active_data)
        || is_metadata_section_name(&sec.name)
    {
        return None;
    }
    if is_wasm_active_data && len < 2 {
        return None;
    }
    let unit = usize::from(analysis.layout.address_unit_bytes().max(1));
    let payload = analysis.bytes.get(analysis.layout.slice.clone())?;
    let sec_bytes = sec.bytes(payload);
    let start_off = usize::try_from(addr.checked_sub(sec.address)?).ok()? * unit;
    let end_off = start_off.checked_add(len)?;
    if is_wasm_active_data && end_off > sec.file_size {
        return None;
    }
    let slice = sec_bytes.get(start_off..end_off)?;
    if slice.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(slice).ok()?;
    if s.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        && (!is_wasm_active_data || s.chars().any(|c| c.is_ascii_alphanumeric()))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

pub(super) fn has_inlined_bitwise_dep(
    insn: &ZirInsn,
    ssa_defs: &BTreeMap<SsaKey, &ZirInsn>,
    inlined_keys: &BTreeSet<SsaKey>,
) -> bool {
    insn.inputs.iter().any(|inp| {
        let ik = (inp.space, inp.offset, inp.version);
        if inlined_keys.contains(&ik) {
            return true;
        }
        ssa_defs.get(&ik).is_some_and(|child| {
            child
                .inputs
                .iter()
                .any(|g| inlined_keys.contains(&(g.space, g.offset, g.version)))
        })
    })
}

pub(super) fn is_safe_c_arith_literal(s: &str, signed: bool, bits: u32) -> bool {
    let t = strip_outer_parens(s).trim();
    if t.is_empty() {
        return false;
    }
    let clean = t.trim_end_matches(['u', 'U', 'l', 'L']);
    let parsed = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok().map(|v| (false, v))
    } else if let Some(neg) = clean.strip_prefix('-') {
        neg.parse::<u64>().ok().map(|v| (true, v))
    } else {
        clean.parse::<u64>().ok().map(|v| (false, v))
    };
    let Some((is_neg, val)) = parsed else {
        return false;
    };
    if signed {
        if is_neg {
            val <= (i32::MAX as u64) + 1
        } else {
            val <= i32::MAX as u64
        }
    } else if is_neg {
        false
    } else {
        bits >= 32 && (val <= i32::MAX as u64 || t.ends_with('U') || t.ends_with('u'))
    }
}

pub(super) fn format_shift_source(
    insn: &ZirInsn,
    value: String,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    let is_signed = match insn.op {
        Op::AShr => true,
        Op::LShr | Op::Shl => false,
        _ => return value,
    };
    let prefix = if is_signed { "int" } else { "uint" };
    let raw_bits = insn
        .output
        .as_ref()
        .or(insn.inputs.first())
        .map_or(64, |value| u32::from(value.size) * 8);
    let bits = match raw_bits {
        8 | 16 | 32 | 64 => raw_bits,
        _ => 64,
    };
    let target = format!("{prefix}{bits}_t");
    let inner = strip_outer_parens(&value).trim();
    if is_safe_c_arith_literal(inner, is_signed, bits)
        || var_c_types.get(inner).is_some_and(|t| {
            let tt = t.trim();
            tt == target || (!is_signed && bits == 64 && matches!(tt, "size_t" | "uintptr_t"))
        })
        || inner.starts_with(&format!("({target})"))
    {
        return value;
    }
    format!("({target}){}", wrap_cast_atom_ssa(&value))
}

pub(super) fn format_binary_operands_c11(
    insn: &ZirInsn,
    lhs: String,
    rhs: String,
    var_c_types: &BTreeMap<String, String>,
) -> (String, String) {
    let raw_bits = insn
        .output
        .as_ref()
        .or(insn.inputs.first())
        .map_or(64, |v| u32::from(v.size) * 8);
    let bits = match raw_bits {
        8 | 16 | 32 | 64 => raw_bits,
        _ => 64,
    };
    let maybe_cast = |val: String, target: String, signed: bool| {
        let inner = strip_outer_parens(&val).trim();
        if is_safe_c_arith_literal(inner, signed, bits)
            || var_c_types.get(inner).is_some_and(|t| t.trim() == target)
            || inner.starts_with(&format!("({target})"))
        {
            val
        } else {
            format!("({target}){}", wrap_cast_atom_ssa(&val))
        }
    };
    match insn.op {
        Op::AShr | Op::LShr | Op::Shl => (format_shift_source(insn, lhs, var_c_types), rhs),
        Op::UDiv | Op::URem => (
            maybe_cast(lhs, format!("uint{bits}_t"), false),
            maybe_cast(rhs, format!("uint{bits}_t"), false),
        ),
        Op::SDiv | Op::SRem => (
            maybe_cast(lhs, format!("int{bits}_t"), true),
            maybe_cast(rhs, format!("int{bits}_t"), true),
        ),
        _ => (lhs, rhs),
    }
}

pub(super) fn collect_pred_casts(
    expressions: &[HirExpression],
    mut work: Vec<&mut Predicate>,
    var_c_types: &BTreeMap<String, String>,
    wrap_casts: &mut Vec<(ExprId, String)>,
) {
    while let Some(p) = work.pop() {
        if let Some(cmp) = &mut p.comparison {
            let lhs = render_expr(expressions, cmp.left);
            let rhs = render_expr(expressions, cmp.right);
            let is_signed_order = cmp.signed && matches!(cmp.symbol, "<" | "<=" | ">" | ">=");
            let (l_ptr, r_ptr) = maybe_coerce_cmp_pointers(&lhs, &rhs, var_c_types);
            let l_is_struct_val =
                expr_c_type(lhs.trim(), var_c_types)
                    .as_deref()
                    .is_some_and(|t| {
                        let tr = t.trim();
                        tr.starts_with("struct ") && !tr.contains('*') && !tr.contains('[')
                    });
            let r_is_struct_val =
                expr_c_type(rhs.trim(), var_c_types)
                    .as_deref()
                    .is_some_and(|t| {
                        let tr = t.trim();
                        tr.starts_with("struct ") && !tr.contains('*') && !tr.contains('[')
                    });
            let cmp_bits = match cmp.width {
                1 => 8,
                2 => 16,
                4 => 32,
                _ => 64,
            };
            let resolve_pred_ty = |t: &str| -> Option<String> {
                let is_lit = is_safe_c_arith_literal(t, true, cmp_bits as u32)
                    || (t.starts_with('-') && t[1..].chars().all(|c| c.is_ascii_digit()));
                var_c_types
                    .get(t)
                    .cloned()
                    .or_else(|| (!is_lit).then(|| expr_c_type(t, var_c_types)).flatten())
            };
            if l_is_struct_val {
                wrap_casts.push((cmp.left, "__struct_u64__".into()));
            } else if l_ptr != lhs.trim() {
                wrap_casts.push((cmp.left, "uintptr_t".into()));
            } else if is_signed_order {
                let lt = strip_outer_parens(&lhs).trim();
                let ty_opt = resolve_pred_ty(lt);
                if ty_opt.as_deref().is_some_and(is_pointer_c_type) {
                    wrap_casts.push((
                        cmp.left,
                        if cmp_bits < 64 {
                            format!("int{cmp_bits}_t")
                        } else {
                            "intptr_t".into()
                        },
                    ));
                } else if ty_opt.as_deref().is_some_and(|ty| {
                    has_unsigned_decl_c_type(ty)
                        || scalar_c_int_bits(ty).is_some_and(|(decl_bits, _)| decl_bits > cmp_bits)
                }) {
                    wrap_casts.push((cmp.left, format!("int{cmp_bits}_t")));
                }
            } else if matches!(cmp_bits, 8 | 16 | 32) {
                let lt = strip_outer_parens(&lhs).trim();
                let ty_opt = resolve_pred_ty(lt);
                if needs_subword_unsigned_cast(lt, cmp_bits, ty_opt.as_deref()) {
                    wrap_casts.push((cmp.left, format!("uint{cmp_bits}_t")));
                }
            }
            if r_is_struct_val {
                wrap_casts.push((cmp.right, "__struct_u64__".into()));
            } else if r_ptr != rhs.trim() {
                wrap_casts.push((cmp.right, "uintptr_t".into()));
            } else if is_signed_order {
                let rt = strip_outer_parens(&rhs).trim();
                let ty_opt = resolve_pred_ty(rt);
                if ty_opt.as_deref().is_some_and(is_pointer_c_type) {
                    wrap_casts.push((
                        cmp.right,
                        if cmp_bits < 64 {
                            format!("int{cmp_bits}_t")
                        } else {
                            "intptr_t".into()
                        },
                    ));
                } else if ty_opt.as_deref().is_some_and(|ty| {
                    has_unsigned_decl_c_type(ty)
                        || scalar_c_int_bits(ty).is_some_and(|(decl_bits, _)| decl_bits > cmp_bits)
                }) {
                    wrap_casts.push((cmp.right, format!("int{cmp_bits}_t")));
                }
            } else if matches!(cmp_bits, 8 | 16 | 32) {
                let rt = strip_outer_parens(&rhs).trim();
                let ty_opt = resolve_pred_ty(rt);
                if needs_subword_unsigned_cast(rt, cmp_bits, ty_opt.as_deref()) {
                    wrap_casts.push((cmp.right, format!("uint{cmp_bits}_t")));
                }
            }
        }
        if let Some(tree) = &mut p.tree {
            match tree {
                PredicateTree::And(items) | PredicateTree::Or(items) => {
                    work.extend(items.iter_mut());
                }
            }
        }
    }
}

pub(super) fn unsigned_decl_bits(ty: &str) -> Option<u16> {
    match ty.trim() {
        "bool" | "_Bool" | "uint8_t" | "unsigned char" => Some(8),
        "uint16_t" | "unsigned short" => Some(16),
        "uint32_t" | "unsigned int" => Some(32),
        "uint64_t" | "unsigned long" | "uintptr_t" | "size_t" => Some(64),
        _ => None,
    }
}

pub(crate) fn scalar_c_int_bits(ty: &str) -> Option<(u16, bool)> {
    match ty.trim() {
        "bool" | "_Bool" | "uint8_t" | "unsigned char" => Some((8, false)),
        "int8_t" | "signed char" | "char" => Some((8, true)),
        "uint16_t" | "unsigned short" => Some((16, false)),
        "int16_t" | "short" => Some((16, true)),
        "uint32_t" | "unsigned int" => Some((32, false)),
        "int32_t" | "int" => Some((32, true)),
        "uint64_t" | "unsigned long" | "unsigned long long" | "uintptr_t" | "size_t" => {
            Some((64, false))
        }
        "int64_t" | "long" | "long long" | "intptr_t" | "ssize_t" => Some((64, true)),
        _ => None,
    }
}

pub(super) fn split_whole_scalar_cast(expr: &str) -> Option<(&str, &str)> {
    let t = expr.trim();
    if !t.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    let mut close_idx = None;
    for (i, ch) in t.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = close_idx?;
    let cast_ty = t[1..end].trim();
    scalar_c_int_bits(cast_ty)?;
    let rest = t[end + 1..].trim();
    if rest.is_empty() {
        return None;
    }
    if rest.starts_with('(') {
        let mut d = 0usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '(' => d += 1,
                ')' => {
                    d = d.saturating_sub(1);
                    if d == 0 {
                        let tail = rest[idx + 1..].trim();
                        if tail.is_empty() {
                            return Some((cast_ty, rest));
                        }
                        if is_simple_c_atom_ssa(tail) || split_whole_scalar_cast(tail).is_some() {
                            let cast_inner = rest[1..idx].trim();
                            if scalar_c_int_bits(cast_inner).is_some()
                                || matches!(cast_inner, "uintptr_t" | "intptr_t")
                            {
                                return Some((cast_ty, rest));
                            }
                        }
                        return None;
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    is_simple_c_atom_ssa(rest).then_some((cast_ty, rest))
}

pub(crate) fn simplify_redundant_assign_rhs(
    rhs: &str,
    lhs_ty: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = rhs.trim();
    let Some((lhs_bits, lhs_signed)) = scalar_c_int_bits(lhs_ty) else {
        return trimmed.to_owned();
    };
    let Some((cast_ty, inner_raw)) = split_whole_scalar_cast(trimmed) else {
        return trimmed.to_owned();
    };
    let Some((cast_bits, cast_signed)) = scalar_c_int_bits(cast_ty) else {
        return trimmed.to_owned();
    };
    let inner = strip_outer_parens(inner_raw).trim();
    if lhs_bits == 64
        && cast_ty == "uintptr_t"
        && let Some(inner_cast) = inner.strip_prefix("((")
        && let Some((ret_ty, rest_fn)) = inner_cast.split_once(" (*)(")
        && inner.ends_with(')')
    {
        let rt = ret_ty.trim();
        if !rt.contains(['(', ')']) && is_pointer_c_type(rt) {
            return format!("((uintptr_t (*)({rest_fn}");
        }
    }
    if let Some(ity) = expr_c_type_with_fields(inner, var_c_types, field_types) {
        if is_pointer_c_type(&ity) || matches!(ity.trim(), "float" | "double") {
            return trimmed.to_owned();
        }
        if let Some((in_bits, in_signed)) = scalar_c_int_bits(&ity) {
            if lhs_bits <= 32 && cast_bits >= lhs_bits {
                return inner.to_owned();
            }
            if lhs_bits == 64
                && cast_bits == 64
                && (!in_signed || in_bits >= 64 || (lhs_signed && cast_signed))
            {
                return inner.to_owned();
            }
            if lhs_bits == 64
                && in_bits <= cast_bits
                && ((!in_signed && !cast_signed)
                    || (!in_signed && in_bits < cast_bits)
                    || (in_signed && cast_signed))
            {
                return inner.to_owned();
            }
        }
    } else if lhs_bits <= 32 && cast_bits >= lhs_bits {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

pub(super) fn split_top_level_compound_assign(stmt: &str) -> Option<(&str, &str, &str)> {
    let body = stmt.trim().strip_suffix(';')?;
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    let mut i = 1usize;
    while i + 3 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 => {
                for op in [
                    "<<= ", ">>= ", "&= ", "|= ", "^= ", "+= ", "-= ", "*= ", "/= ", "%= ",
                ] {
                    if body[i + 1..].starts_with(op) {
                        return Some((
                            body[..i].trim(),
                            &op[..op.len() - 1],
                            body[i + 1 + op.len()..].trim(),
                        ));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn wrap_bswap_ptr_args(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    if !stmt.contains("__builtin_bswap") {
        return stmt.to_owned();
    }
    let mut cur = stmt.to_owned();
    for bswap in [
        "__builtin_bswap16(",
        "__builtin_bswap32(",
        "__builtin_bswap64(",
    ] {
        if !cur.contains(bswap) {
            continue;
        }
        let mut out = String::with_capacity(cur.len());
        let mut rest = cur.as_str();
        let mut changed = false;
        while let Some(pos) = rest.find(bswap) {
            out.push_str(&rest[..pos]);
            out.push_str(bswap);
            let after = &rest[pos + bswap.len()..];
            let mut d = 1usize;
            let mut end = None;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '(' => d += 1,
                    ')' => {
                        d -= 1;
                        if d == 0 {
                            end = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(e) = end {
                let inner = after[..e].trim();
                let unwrapped = strip_outer_parens(inner).trim();
                if !unwrapped.starts_with("(uintptr_t)")
                    && !unwrapped.starts_with("(uint")
                    && expr_c_type_with_fields(unwrapped, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                {
                    out.push_str("(uintptr_t)");
                    out.push_str(&wrap_cast_atom_ssa(unwrapped));
                    out.push(')');
                    changed = true;
                } else {
                    out.push_str(&after[..e]);
                    out.push(')');
                }
                rest = &after[e + 1..];
            } else {
                rest = after;
                break;
            }
        }
        out.push_str(rest);
        if changed {
            cur = out;
        }
    }
    cur
}

pub(super) fn find_top_level_binop<'a>(t: &str, ops: &[&'a str]) -> Option<(usize, &'a str)> {
    let bytes = t.as_bytes();
    for &op in ops {
        let opb = op.as_bytes();
        let mut d = 0usize;
        let mut in_q = false;
        let mut i = 1usize;
        while i + opb.len() < bytes.len() {
            if bytes[i] == b'"' && bytes[i - 1] != b'\\' {
                in_q = !in_q;
                i += 1;
                continue;
            }
            if in_q {
                i += 1;
                continue;
            }
            match bytes[i] {
                b'(' | b'[' => d += 1,
                b')' | b']' => d = d.saturating_sub(1),
                _ if d == 0 && bytes[i..].starts_with(opb) => {
                    return Some((i, op));
                }
                _ => {}
            }
            i += 1;
        }
    }
    None
}

pub(crate) fn rewrite_bw_or_sub_expr(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    depth: usize,
) -> String {
    if depth >= 16
        || !(expr.contains(" & ")
            || expr.contains(" ^ ")
            || expr.contains(" | ")
            || expr.contains(" + ")
            || expr.contains(" - ")
            || expr.contains(" * "))
    {
        return expr.to_owned();
    }
    let t = expr.trim();
    if let Some((cast_ty, rest)) = split_whole_ptr_cast(t)
        .or_else(|| split_whole_scalar_cast(t).map(|(ty, r)| (ty.to_owned(), r)))
    {
        let rest_t = rest.trim();
        if rest_t.len() < t.len() {
            let rw = rewrite_bw_or_sub_expr(rest_t, var_c_types, field_types, depth + 1);
            if rw != rest_t {
                return format!("({cast_ty}){rw}");
            }
        }
    } else if let Some(cast_ty) = extract_leading_ptr_cast(t)
        && is_fn_ptr_c_type(&cast_ty)
        && let Some(close_idx) = {
            let mut d = 0usize;
            let mut c_idx = None;
            for (i, ch) in t.char_indices() {
                match ch {
                    '(' => d += 1,
                    ')' => {
                        d = d.saturating_sub(1);
                        if d == 0 {
                            c_idx = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            c_idx
        }
    {
        let rest_t = t[close_idx + 1..].trim();
        if !rest_t.is_empty() && rest_t.len() < t.len() {
            let rw = rewrite_bw_or_sub_expr(rest_t, var_c_types, field_types, depth + 1);
            if rw != rest_t {
                return format!("({cast_ty}){rw}");
            }
        }
    }
    let stripped = strip_outer_parens(t).trim();
    if stripped.len() < t.len() {
        let rw = rewrite_bw_or_sub_expr(stripped, var_c_types, field_types, depth + 1);
        if rw != stripped {
            return format!("({rw})");
        }
        return expr.to_owned();
    }
    if let Some((p, op)) = find_top_level_binop(
        t,
        &[" || ", " && ", " == ", " != ", " <= ", " >= ", " < ", " > "],
    ) {
        let lhs = rewrite_bw_or_sub_expr(t[..p].trim(), var_c_types, field_types, depth + 1);
        let rhs = rewrite_bw_or_sub_expr(
            t[p + op.len()..].trim(),
            var_c_types,
            field_types,
            depth + 1,
        );
        return format!("{lhs}{op}{rhs}");
    }
    if let Some((p, op)) = find_top_level_binop(t, &[" | ", " ^ ", " & "]) {
        let lhs = rewrite_bw_or_sub_expr(t[..p].trim(), var_c_types, field_types, depth + 1);
        let rhs = rewrite_bw_or_sub_expr(
            t[p + op.len()..].trim(),
            var_c_types,
            field_types,
            depth + 1,
        );
        let coerce_bw_side = |s: String| -> String {
            let st = strip_outer_parens(&s).trim();
            if st.starts_with("(uintptr_t)") || st.starts_with("(uint64_t)") {
                return s;
            }
            if let Some(ty) = expr_c_type_with_fields(st, var_c_types, field_types) {
                if is_pointer_c_type(&ty) {
                    return format!("(uintptr_t)({st})");
                }
                if matches!(ty.trim(), "float" | "double") {
                    let helper = if ty.trim() == "float" {
                        "float_to_bits"
                    } else {
                        "double_to_bits"
                    };
                    return format!("{helper}({st})");
                }
            }
            s
        };
        return format!("{}{op}{}", coerce_bw_side(lhs), coerce_bw_side(rhs));
    }
    if let Some((p, op)) = find_top_level_binop(t, &[" + "]) {
        let lhs = rewrite_bw_or_sub_expr(t[..p].trim(), var_c_types, field_types, depth + 1);
        let rhs = rewrite_bw_or_sub_expr(
            t[p + op.len()..].trim(),
            var_c_types,
            field_types,
            depth + 1,
        );
        let lt_s = strip_outer_parens(&lhs).trim();
        let rt_s = strip_outer_parens(&rhs).trim();
        let lty = (!lt_s.starts_with("(uintptr_t)"))
            .then(|| expr_c_type_with_fields(lt_s, var_c_types, field_types))
            .flatten();
        let rty = (!rt_s.starts_with("(uintptr_t)"))
            .then(|| expr_c_type_with_fields(rt_s, var_c_types, field_types))
            .flatten();
        let l_is_ptr = lty.as_deref().is_some_and(is_pointer_c_type);
        let r_is_ptr = rty.as_deref().is_some_and(is_pointer_c_type);
        if l_is_ptr && r_is_ptr {
            return format!("(uintptr_t)({lt_s}){op}(uintptr_t)({rt_s})");
        }
        return format!("{lhs}{op}{rhs}");
    }
    if let Some((p, op)) = find_top_level_binop(t, &[" - "]) {
        let lhs = rewrite_bw_or_sub_expr(t[..p].trim(), var_c_types, field_types, depth + 1);
        let rhs = rewrite_bw_or_sub_expr(
            t[p + op.len()..].trim(),
            var_c_types,
            field_types,
            depth + 1,
        );
        let lt_s = strip_outer_parens(&lhs).trim();
        let rt_s = strip_outer_parens(&rhs).trim();
        let lty = (!lt_s.starts_with("(uintptr_t)"))
            .then(|| expr_c_type_with_fields(lt_s, var_c_types, field_types))
            .flatten();
        let rty = (!rt_s.starts_with("(uintptr_t)"))
            .then(|| expr_c_type_with_fields(rt_s, var_c_types, field_types))
            .flatten();
        let l_is_ptr = lty.as_deref().is_some_and(is_pointer_c_type);
        let r_is_ptr = rty.as_deref().is_some_and(is_pointer_c_type);
        let (lc, rc) = if !l_is_ptr && r_is_ptr {
            (lhs, format!("(uintptr_t)({rt_s})"))
        } else if l_is_ptr
            && r_is_ptr
            && lty.as_deref().map(normalize_c_type) != rty.as_deref().map(normalize_c_type)
        {
            (
                format!("(uintptr_t)({lt_s})"),
                format!("(uintptr_t)({rt_s})"),
            )
        } else {
            (lhs, rhs)
        };
        return format!("{lc}{op}{rc}");
    }
    if let Some((p, op)) = find_top_level_binop(t, &[" * "]) {
        let lhs = rewrite_bw_or_sub_expr(t[..p].trim(), var_c_types, field_types, depth + 1);
        let rhs = rewrite_bw_or_sub_expr(
            t[p + op.len()..].trim(),
            var_c_types,
            field_types,
            depth + 1,
        );
        let coerce_mul_side = |s: String| -> String {
            let st = strip_outer_parens(&s).trim();
            if !st.starts_with("(uintptr_t)")
                && expr_c_type_with_fields(st, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(is_pointer_c_type)
            {
                return format!("(uintptr_t)({st})");
            }
            s
        };
        return format!("{}{op}{}", coerce_mul_side(lhs), coerce_mul_side(rhs));
    }
    if t.starts_with('(') && t.ends_with(')') {
        let inner = strip_outer_parens(t).trim();
        if inner.len() < t.len() {
            let rw = rewrite_bw_or_sub_expr(inner, var_c_types, field_types, depth + 1);
            if rw != inner {
                return format!("({rw})");
            }
        }
    }
    t.to_owned()
}

pub(super) fn wrap_ptr_float_bitwise_and_neg(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    if !(stmt.contains(" & ")
        || stmt.contains(" ^ ")
        || stmt.contains(" | ")
        || stmt.contains(" - ")
        || stmt.contains(" * ")
        || stmt.contains("-(")
        || stmt.contains("(double)")
        || stmt.contains("(float)")
        || stmt.contains("__builtin_bswap"))
    {
        return stmt.to_owned();
    }
    let mut cur = wrap_bswap_ptr_args(stmt, var_c_types, field_types);
    // 1) `(double)(ptr)` / `(float)(ptr)` -> `(double)(uintptr_t)(ptr)`
    for fp_cast in ["(double)(", "(float)("] {
        let mut out = String::with_capacity(cur.len());
        let mut rest = cur.as_str();
        let mut changed = false;
        while let Some(pos) = rest.find(fp_cast) {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + fp_cast.len()..];
            let mut d = 1usize;
            let mut end = None;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '(' => d += 1,
                    ')' => {
                        d -= 1;
                        if d == 0 {
                            end = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(e) = end {
                let inner = after[..e].trim();
                if !inner.starts_with("(uintptr_t)")
                    && expr_c_type_with_fields(inner, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                {
                    out.push_str(&fp_cast[..fp_cast.len() - 1]);
                    out.push_str("(uintptr_t)(");
                    out.push_str(inner);
                    out.push(')');
                    changed = true;
                } else {
                    out.push_str(fp_cast);
                    out.push_str(&after[..e]);
                    out.push(')');
                }
                rest = &after[e + 1..];
            } else {
                out.push_str(fp_cast);
                rest = after;
            }
        }
        out.push_str(rest);
        if changed {
            cur = out;
        }
    }
    // 2) `-(ptr)` (not preceded by ident/digit/`)`/`]`) -> `-(uintptr_t)(ptr)`
    {
        let mut out = String::with_capacity(cur.len());
        let mut rest = cur.as_str();
        let mut changed = false;
        while let Some(pos) = rest.find("-(") {
            let prev_char = rest[..pos].chars().next_back();
            let valid_unary = prev_char
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != ')' && c != ']');
            out.push_str(&rest[..pos]);
            let after = &rest[pos + 2..];
            let mut d = 1usize;
            let mut end = None;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '(' => d += 1,
                    ')' => {
                        d -= 1;
                        if d == 0 {
                            end = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if valid_unary && let Some(e) = end {
                let inner = after[..e].trim();
                if !inner.starts_with("(uintptr_t)")
                    && expr_c_type_with_fields(inner, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                {
                    out.push_str("-(uintptr_t)(");
                    out.push_str(inner);
                    out.push(')');
                    changed = true;
                } else {
                    out.push_str("-(");
                    out.push_str(&after[..e]);
                    out.push(')');
                }
                rest = &after[e + 1..];
            } else {
                out.push_str("-(");
                rest = after;
            }
        }
        out.push_str(rest);
        if changed {
            cur = out;
        }
    }
    // 3) Recursive pass for binary ` & `, ` ^ `, ` | `, ` + `, ` - `, ` * ` even under outer casts / logical ops.
    if cur.contains(" & ")
        || cur.contains(" ^ ")
        || cur.contains(" | ")
        || cur.contains(" + ")
        || cur.contains(" - ")
        || cur.contains(" * ")
    {
        if let Some((lhs, rhs_semi)) = split_top_level_assign(&cur) {
            let new_r = rewrite_bw_or_sub_expr(rhs_semi.trim(), var_c_types, field_types, 0);
            if new_r != rhs_semi.trim() {
                return format!("{lhs} = {new_r};");
            }
        } else if let Some(inner_if) = cur.trim().strip_prefix("if (")
            && let Some(cond_body) = inner_if.strip_suffix(") {")
        {
            let new_c = rewrite_bw_or_sub_expr(cond_body, var_c_types, field_types, 0);
            if new_c != cond_body {
                return format!("if ({new_c}) {{");
            }
        } else if let Some(inner_ret) = cur
            .trim()
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
        {
            let new_r = rewrite_bw_or_sub_expr(inner_ret, var_c_types, field_types, 0);
            if new_r != inner_ret {
                return format!("return {new_r};");
            }
        } else if !cur.trim_end().ends_with(';') {
            let new_e = rewrite_bw_or_sub_expr(cur.trim(), var_c_types, field_types, 0);
            if new_e != cur.trim() {
                return new_e;
            }
        } else if let Some(body) = cur.trim().strip_suffix(';') {
            let new_e = rewrite_bw_or_sub_expr(body, var_c_types, field_types, 0);
            if new_e != body {
                return format!("{new_e};");
            }
        }
    }
    cur
}

pub(super) fn rewrite_ptr_bit_complement(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    let mut out = String::with_capacity(stmt.len());
    let mut rest = stmt;
    while let Some(pos) = rest.find("~(") {
        out.push_str(&rest[..pos]);
        let after_tilde = &rest[pos + 2..];
        let mut depth = 1usize;
        let mut end = None;
        for (idx, ch) in after_tilde.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = end {
            let arg_s = after_tilde[..e].trim();
            if expr_c_type(arg_s, var_c_types)
                .as_deref()
                .is_some_and(is_pointer_c_type)
            {
                out.push_str("~((uintptr_t)(");
                out.push_str(arg_s);
                out.push_str("))");
            } else {
                out.push_str("~(");
                out.push_str(&after_tilde[..e]);
                out.push(')');
            }
            rest = &after_tilde[e + 1..];
        } else {
            out.push_str("~(");
            rest = after_tilde;
        }
    }
    out.push_str(rest);
    out
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn collect_hir_stmt_texts(hir: &HirFunction) -> Vec<String> {
    let mut texts = Vec::with_capacity(hir.statements.len());
    for st in &hir.statements {
        match &st.kind {
            StatementKind::Instruction { instruction }
                if !matches!(instruction.op, Op::Nop) || instruction.format_override.is_some() =>
            {
                texts.push(crate::hir::printer::render_instruction(
                    &hir.expressions,
                    instruction,
                ));
            }
            StatementKind::ConditionalJump { test, .. } => {
                texts.push(crate::hir::printer::render_predicate(
                    &hir.expressions,
                    test,
                ));
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                texts.push(crate::hir::printer::render_region_header(
                    &hir.expressions,
                    header,
                ));
                if let Some(pt) = post_test {
                    texts.push(crate::hir::printer::render_predicate(&hir.expressions, pt));
                }
            }
            _ => {}
        }
    }
    texts
}

#[inline(never)]
fn apply_local_type_updates(
    hir: &mut HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    updates: &BTreeMap<String, String>,
) {
    if updates.is_empty() {
        return;
    }
    for (v, new_ty) in updates {
        var_c_types.insert(v.clone(), new_ty.clone());
    }
    for info in raw_local_vars.iter_mut() {
        if let Some(new_ty) = updates.get(&info.display_name) {
            info.c_type = new_ty.clone();
        }
    }
    for st in &mut hir.statements {
        if let StatementKind::Declaration { name, c_type } = &mut st.kind
            && let Some(new_ty) = updates.get(name)
        {
            *c_type = new_ty.clone();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn demote_int_biased_byte_ptr_locals(
    hir: &HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    self_fn_ident: &str,
    pointer_bytes: u16,
    include_void_ptr: bool,
) -> bool {
    let _ = hir;
    let candidates: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(name, ty)| {
            let t = ty.trim();
            (matches!(t, "uint8_t *" | "int8_t *" | "char *")
                || (include_void_ptr && t == "void *"))
                && (!name.starts_with("local_") || name.contains("_w") || pointer_bytes == 4)
                && !name.starts_with("g_")
                && !stack_buffer_names.contains(name.as_str())
                && !param_decls.iter().any(|(p, _)| p == *name)
                && raw_local_vars.iter().any(|r| r.display_name == **name)
        })
        .map(|(name, _)| name.clone())
        .collect();
    if candidates.is_empty() {
        return false;
    }

    let mut disqualified: BTreeSet<String> = BTreeSet::new();
    let mut int_saved_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut same_byte_ptr_assigns: BTreeMap<String, usize> = BTreeMap::new();
    let ret_is_ptr = is_pointer_c_type(ret_c_type);

    let call_span_contains_std_or_self = |txt: &str, span_start: usize| -> bool {
        let b = txt.as_bytes();
        let mut depth = 0isize;
        let mut j = span_start;
        while j > 0 {
            j -= 1;
            match b[j] {
                b')' => depth += 1,
                b'(' => {
                    if depth == 0 {
                        let before = txt[..j].trim_end();
                        let cname_start = before
                            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .map_or(0, |p| p + 1);
                        let cname = &before[cname_start..];
                        return cname == self_fn_ident
                            || is_c_preamble_std_func(cname)
                            || c_std_param_type(cname, 0).is_some();
                    }
                    depth -= 1;
                }
                b';' | b',' => {}
                _ => {}
            }
        }
        false
    };

    for txt in texts {
        let trimmed = txt.trim();
        let bytes = txt.as_bytes();
        let mut i = 0usize;
        let mut in_q = false;
        while i < bytes.len() {
            let ch = bytes[i];
            if (ch == b'"' || ch == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = !in_q;
                i += 1;
                continue;
            }
            if !in_q && (ch.is_ascii_alphabetic() || ch == b'_') {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &txt[start..i];
                if candidates.contains(ident) && !disqualified.contains(ident) {
                    let before = txt[..start].trim_end();
                    let after = txt[i..].trim_start();
                    let prev_prev_non_ws = before
                        .strip_suffix('*')
                        .and_then(|s| s.trim_end().chars().next_back());
                    let is_bare_addr = before.ends_with('&') && !before.ends_with("&&");
                    let is_bare_deref = before.ends_with('*')
                        && !prev_prev_non_ws.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                    let is_cast_deref = {
                        let b_strip = before.strip_suffix('(').map_or(before, str::trim_end);
                        b_strip.ends_with("*)")
                            && find_matching_open_paren(b_strip, b_strip.len() - 1).is_some_and(
                                |open| open > 0 && b_strip.as_bytes()[open - 1] == b'*',
                            )
                    };
                    let is_member_or_idx = after.starts_with("->") || after.starts_with('[');
                    if is_bare_addr
                        || is_bare_deref
                        || is_cast_deref
                        || is_member_or_idx
                        || call_span_contains_std_or_self(txt, start)
                    {
                        disqualified.insert(ident.to_owned());
                    } else {
                        if before.ends_with("(uintptr_t)")
                            || before.ends_with("(uintptr_t)(")
                            || before.ends_with("(uint64_t)")
                            || before.ends_with("(uint64_t)(")
                            || before.ends_with("(int64_t)")
                            || before.ends_with("(uint32_t)(uintptr_t)")
                            || before.ends_with("(uint32_t)(uintptr_t)(")
                        {
                            *int_saved_casts.entry(ident.to_owned()).or_default() += 1;
                        }
                        if (after.starts_with('&') && !after.starts_with("&&"))
                            || (after.starts_with('|') && !after.starts_with("||"))
                            || after.starts_with('^')
                            || after.starts_with("<<")
                            || after.starts_with(">>")
                            || (before.ends_with('&') && !before.ends_with("&&"))
                            || (before.ends_with('|') && !before.ends_with("||"))
                            || before.ends_with('^')
                            || before.ends_with("<<")
                            || before.ends_with(">>")
                        {
                            *int_saved_casts.entry(ident.to_owned()).or_default() += 1;
                        }
                    }
                }
                continue;
            }
            i += 1;
        }
        let trimmed_nc = trimmed
            .split("/*")
            .next()
            .unwrap_or(trimmed)
            .split("//")
            .next()
            .unwrap_or(trimmed)
            .trim();
        if ret_is_ptr
            && let Some(ret_expr) = trimmed_nc
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
        {
            let rt = strip_outer_parens(ret_expr).trim();
            if candidates.contains(rt) {
                disqualified.insert(rt.to_owned());
            }
        }
        if let Some((lhs, rhs)) = split_top_level_assign(trimmed_nc) {
            let rhs_t = rhs.trim();
            let rhs_clean = strip_outer_parens(rhs_t).trim();
            let rhs_inner_uptr = rhs_clean
                .strip_prefix("(uintptr_t)")
                .map(|r| strip_outer_parens(r.trim()).trim());
            if let Some(rv) = rhs_inner_uptr.or(Some(rhs_clean))
                && candidates.contains(rv)
                && !disqualified.contains(rv)
                && let Some(lty) = expr_c_type_with_fields(lhs, var_c_types, field_types)
            {
                if is_pointer_c_type(&lty) {
                    if rhs_inner_uptr.is_none() {
                        disqualified.insert(rv.to_owned());
                    }
                } else {
                    *int_saved_casts.entry(rv.to_owned()).or_default() += 1;
                }
            }
            if candidates.contains(lhs)
                && !disqualified.contains(lhs)
                && !is_zero_literal(rhs_t)
                && let Some(v_ty) = var_c_types.get(lhs).map(|s| normalize_c_type(s))
            {
                if let Some((cast, rest)) = split_whole_ptr_cast(rhs_clean) {
                    let mut rc = strip_outer_parens(rest).trim();
                    if let Some(("uintptr_t", after_u)) = split_whole_scalar_cast(rc) {
                        rc = strip_outer_parens(after_u).trim();
                    }
                    let is_num = rc
                        .strip_prefix("0x")
                        .or_else(|| rc.strip_prefix("0X"))
                        .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
                        || (!rc.is_empty() && rc.chars().all(|c| c.is_ascii_digit()));
                    if (is_byte_pointer_c_type(&cast) || cast.trim() == "void *")
                        && (is_num
                            || expr_c_type_with_fields(rc, var_c_types, field_types)
                                .as_deref()
                                .is_some_and(|t| !is_pointer_c_type(t)))
                    {
                        *int_saved_casts.entry(lhs.to_owned()).or_default() += 1;
                    } else if expr_c_type_with_fields(rc, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(is_pointer_c_type)
                    {
                        disqualified.insert(lhs.to_owned());
                    }
                    // Otherwise it needs a cast either way (tie).
                } else if rhs_t.starts_with('"') {
                    if v_ty == "int8_t *" || v_ty == "char *" {
                        *same_byte_ptr_assigns.entry(lhs.to_owned()).or_default() += 1;
                    }
                } else if rhs_clean == format!("{lhs} + 1") || rhs_clean == format!("{lhs} - 1") {
                    // Self-increment/decrement is neutral between integer index and byte pointer.
                } else if let Some(rty) = expr_c_type_with_fields(rhs_t, var_c_types, field_types) {
                    if is_pointer_c_type(&rty) {
                        disqualified.insert(lhs.to_owned());
                        let norm_rty = normalize_c_type(&rty);
                        if norm_rty == v_ty || norm_rty == "void *" {
                            *same_byte_ptr_assigns.entry(lhs.to_owned()).or_default() += 1;
                        }
                    } else {
                        *int_saved_casts.entry(lhs.to_owned()).or_default() += 1;
                    }
                } else if !rhs_t.starts_with('&') {
                    *int_saved_casts.entry(lhs.to_owned()).or_default() += 1;
                }
            }
        }
    }

    let mut demoted_any = false;
    for v in candidates {
        if disqualified.contains(&v) {
            continue;
        }
        let saved = int_saved_casts.get(&v).copied().unwrap_or(0);
        let same_ptr = same_byte_ptr_assigns.get(&v).copied().unwrap_or(0);
        let is_plain_local = v.starts_with("local_") && !v.contains("_w");
        let should_demote = if is_plain_local {
            saved >= 3 && saved > same_ptr + 1
        } else {
            saved > same_ptr
        };
        if should_demote {
            let new_ty = if is_plain_local {
                "uintptr_t"
            } else if pointer_bytes == 4 {
                "uint32_t"
            } else {
                "uint64_t"
            };
            var_c_types.insert(v.clone(), new_ty.to_owned());
            for info in raw_local_vars.iter_mut() {
                if info.display_name == v {
                    info.c_type = new_ty.to_owned();
                }
            }
            demoted_any = true;
        }
    }
    demoted_any
}

pub(crate) fn find_matching_open_paren(s: &str, close_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(close_idx) != Some(&b')') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_q = false;
    for i in (0..=close_idx).rev() {
        let b = bytes[i];
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_q = !in_q;
            continue;
        }
        if in_q {
            continue;
        }
        match b {
            b')' => depth += 1,
            b'(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn preceding_explicit_cast(before: &str, after: &str) -> (Option<String>, usize) {
    // Check direct `(T)v` or `(T)(v)`. Return (Some(cast_type), char_len_consumed_of_parens_and_cast)
    // when this occurrence of `v` is directly wrapped as a cast operand without trailing postfix.
    if after.starts_with(['(', '[', '.'])
        || after.starts_with("->")
        || after.starts_with("++")
        || after.starts_with("--")
    {
        return (None, 0);
    }
    let check_close = |s: &str| -> Option<String> {
        let s = s.trim_end();
        if !s.ends_with(')') {
            return None;
        }
        let open = find_matching_open_paren(s, s.len() - 1)?;
        let before_cast = s[..open].trim_end();
        let prev_word = before_cast
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if before_cast.chars().next_back().is_some_and(|c| {
            ((c.is_ascii_alphanumeric() || c == '_')
                && !matches!(prev_word, "return" | "else" | "do" | "case"))
                || c == ')'
                || c == ']'
        }) {
            return None;
        }
        let inner = s[open + 1..s.len() - 1].trim();
        if is_valid_cast_type_ssa(inner) {
            Some(inner.to_owned())
        } else {
            None
        }
    };
    if let Some(ty) = check_close(before) {
        return (Some(ty), 0);
    }
    let bt = before.trim_end();
    if bt.ends_with('(')
        && after.starts_with(')')
        && let Some(ty) = check_close(&bt[..bt.len() - 1])
    {
        return (Some(ty), 1);
    }
    (None, 0)
}

pub(super) fn is_valid_cast_type_ssa(ty: &str) -> bool {
    !ty.is_empty()
        && ty.len() <= 48
        && !ty.contains([';', '{', '}', '=', ',', '?', ':', '+', '-', '&', '|', '^'])
        && (ty.ends_with('*')
            || scalar_c_int_bits(ty).is_some()
            || matches!(ty, "__int128" | "unsigned __int128" | "float" | "double"))
}

fn enclosing_call_arg_slot(txt: &str, ident_start: usize) -> Option<(&str, usize)> {
    let bytes = txt.as_bytes();
    let mut depth = 0usize;
    let mut commas = 0usize;
    let mut k = ident_start;
    while k > 0 {
        k -= 1;
        match bytes[k] {
            b')' | b']' => depth += 1,
            b'(' | b'[' => {
                if depth > 0 {
                    depth -= 1;
                } else if bytes[k] == b'(' {
                    let head = txt[..k].trim_end();
                    let rev_len = head
                        .bytes()
                        .rev()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if rev_len == 0 {
                        return None;
                    }
                    let cname = &head[head.len() - rev_len..];
                    if matches!(
                        cname,
                        "if" | "while" | "for" | "switch" | "return" | "sizeof"
                    ) {
                        return None;
                    }
                    return Some((cname, commas));
                } else {
                    return None;
                }
            }
            b',' if depth == 0 => commas += 1,
            b';' | b'{' | b'}' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn bare_adjacent_64_or_ptr(
    before: &str,
    after: &str,
    var_c_types: &BTreeMap<String, String>,
) -> bool {
    let is_64_or_ptr_tok = |tok: &str| -> bool {
        !tok.is_empty()
            && var_c_types.get(tok).is_some_and(|t| {
                is_pointer_c_type(t) || scalar_c_int_bits(t).is_some_and(|(b, _)| b >= 64)
            })
    };
    let check_rhs = |rest: &str| {
        let r = rest.trim_start().trim_start_matches('(').trim_start();
        let len = r
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        len > 0 && is_64_or_ptr_tok(&r[..len])
    };
    let check_lhs = |lhs_part: &str| {
        let lp = lhs_part.trim_end().trim_end_matches(')').trim_end();
        let rev_len = lp
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        rev_len > 0 && is_64_or_ptr_tok(&lp[lp.len() - rev_len..])
    };
    if let Some(rest) = after
        .strip_prefix("==")
        .or_else(|| after.strip_prefix("!="))
        .or_else(|| after.strip_prefix('+').filter(|r| !r.starts_with('+')))
        .or_else(|| {
            after
                .strip_prefix('-')
                .filter(|r| !r.starts_with(['-', '>']))
        })
        .or_else(|| after.strip_prefix('*').filter(|r| !r.starts_with('=')))
        .or_else(|| after.strip_prefix('|').filter(|r| !r.starts_with('|')))
        .or_else(|| after.strip_prefix('&').filter(|r| !r.starts_with('&')))
        .or_else(|| after.strip_prefix('^'))
        && check_rhs(rest)
    {
        return true;
    }
    if let Some(lp) = before
        .strip_suffix("==")
        .or_else(|| before.strip_suffix("!="))
        .or_else(|| before.strip_suffix('+').filter(|p| !p.ends_with('+')))
        .or_else(|| {
            before
                .strip_suffix('-')
                .filter(|p| !p.ends_with(['-', '>']))
        })
        .or_else(|| before.strip_suffix('*').filter(|p| !p.ends_with('/')))
        .or_else(|| before.strip_suffix('|').filter(|p| !p.ends_with('|')))
        .or_else(|| before.strip_suffix('&').filter(|p| !p.ends_with('&')))
        .or_else(|| before.strip_suffix('^'))
        && check_lhs(lp)
    {
        return true;
    }
    false
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn promote_unsigned_biased_int_locals(
    hir: &HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
) {
    let texts = collect_hir_stmt_texts(hir);
    promote_unsigned_biased_int_locals_with_texts(
        hir,
        &texts,
        var_c_types,
        raw_local_vars,
        param_decls,
        stack_buffer_names,
        ret_c_type,
        field_types,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn promote_unsigned_biased_int_locals_with_texts(
    hir: &HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let candidates: BTreeMap<String, bool> = var_c_types
        .iter()
        .filter(|(name, ty)| {
            matches!(ty.trim(), "int32_t" | "int64_t")
                && raw_names.contains(name.as_str())
                && !name.starts_with("g_")
                && !stack_buffer_names.contains(name.as_str())
                && !param_decls.iter().any(|(p, _)| p == *name)
        })
        .map(|(name, ty)| (name.clone(), ty.trim() == "int32_t"))
        .collect();
    if candidates.is_empty() {
        return;
    }

    let mut disqualified: BTreeSet<String> = BTreeSet::new();
    let mut u_cast_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut s_cast_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut nonneg_cmp_vars: BTreeSet<String> = BTreeSet::new();
    let mut signed_rhs_vars: BTreeSet<String> = BTreeSet::new();
    let mut unsigned_rhs_vars: BTreeMap<String, usize> = BTreeMap::new();
    let ret_is_wide_or_ptr = is_pointer_c_type(ret_c_type)
        || scalar_c_int_bits(ret_c_type).is_some_and(|(b, _)| b >= 64)
        || matches!(ret_c_type.trim(), "float" | "double");

    if ret_is_wide_or_ptr {
        for st in &hir.statements {
            if let StatementKind::Instruction { instruction } = &st.kind
                && instruction.op == Op::Return
                && let Some(&op_id) = instruction.operands.first()
            {
                let s = render_expr(&hir.expressions, op_id);
                let inner = strip_outer_parens(&s).trim();
                if candidates.get(inner).copied() == Some(true) {
                    disqualified.insert(inner.to_owned());
                }
            }
        }
    }

    // Lexical / type-context checks across all rendered texts.
    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
            && ret_is_wide_or_ptr
        {
            let r_bare = strip_outer_parens(ret_rhs).trim();
            if candidates.contains_key(r_bare) {
                disqualified.insert(r_bare.to_owned());
            }
        }
        if let Some((lhs, rhs)) = split_top_level_assign(trimmed) {
            let rt = rhs.trim();
            if candidates.contains_key(lhs) {
                if rt.starts_with('-') {
                    disqualified.insert(lhs.to_owned());
                } else {
                    let rb_expr = strip_outer_parens(rt.trim_end_matches(';')).trim();
                    let is_nonneg_lit = rb_expr
                        .strip_prefix("0x")
                        .or_else(|| rb_expr.strip_prefix("0X"))
                        .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
                        || (!rb_expr.is_empty() && rb_expr.chars().all(|c| c.is_ascii_digit()));
                    if !is_nonneg_lit {
                        if let Some(rty) =
                            expr_c_type_with_fields(rb_expr, var_c_types, field_types)
                        {
                            if matches!(
                                normalize_c_type(&rty).as_str(),
                                "uint8_t" | "uint16_t" | "uint32_t" | "bool"
                            ) {
                                *unsigned_rhs_vars.entry(lhs.to_owned()).or_default() += 1;
                            } else if scalar_c_int_bits(&rty).is_some_and(|(_, signed)| signed) {
                                signed_rhs_vars.insert(lhs.to_owned());
                            }
                        } else if rb_expr.starts_with("*(uint32_t *)")
                            || rb_expr.starts_with("*(uint16_t *)")
                            || rb_expr.starts_with("*(uint8_t *)")
                            || rb_expr.contains(".as_u32")
                            || rb_expr.contains("->u_")
                        {
                            *unsigned_rhs_vars.entry(lhs.to_owned()).or_default() += 1;
                        }
                    }
                }
            }
            let r_bare = strip_outer_parens(rt).trim();
            if candidates.get(r_bare).copied() == Some(true)
                && !disqualified.contains(r_bare)
                && expr_c_type_with_fields(lhs, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|t| {
                        is_pointer_c_type(t)
                            || scalar_c_int_bits(t).is_some_and(|(b, _)| b >= 64)
                            || matches!(t.trim(), "float" | "double")
                    })
            {
                disqualified.insert(r_bare.to_owned());
            }
        }

        let bytes = txt.as_bytes();
        let mut i = 0usize;
        let mut in_q = false;
        while i < bytes.len() {
            let b = bytes[i];
            if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = !in_q;
                i += 1;
                continue;
            }
            if !in_q && (b.is_ascii_alphabetic() || b == b'_') {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &txt[start..i];
                let Some(&is_32) = candidates.get(ident) else {
                    continue;
                };
                if disqualified.contains(ident) {
                    continue;
                }
                let before = txt[..start].trim_end();
                let after = txt[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                if before.ends_with('&') && !before.ends_with("&&") {
                    disqualified.insert(ident.to_owned());
                    continue;
                }
                let (cast_wrap, _) = preceding_explicit_cast(before, after);
                let target_u = if is_32 { "uint32_t" } else { "uint64_t" };
                let target_s = if is_32 { "int32_t" } else { "int64_t" };
                if cast_wrap.as_deref() == Some(target_u) {
                    *u_cast_counts.entry(ident.to_owned()).or_default() += 1;
                    continue;
                }
                if cast_wrap.as_deref() == Some(target_s) {
                    *s_cast_counts.entry(ident.to_owned()).or_default() += 1;
                    continue;
                }
                if matches!(
                    cast_wrap.as_deref(),
                    Some("__int128" | "unsigned __int128" | "float" | "double")
                ) {
                    disqualified.insert(ident.to_owned());
                    continue;
                }
                if is_32
                    && matches!(
                        cast_wrap.as_deref(),
                        Some(
                            "uint64_t"
                                | "int64_t"
                                | "uintptr_t"
                                | "intptr_t"
                                | "size_t"
                                | "ssize_t"
                        )
                    )
                {
                    disqualified.insert(ident.to_owned());
                    continue;
                }
                if cast_wrap.is_some() {
                    continue;
                }
                // Bare (uncast) usage checks
                let is_unary_minus = before.ends_with('-')
                    && !before[..before.len() - 1]
                        .trim_end()
                        .chars()
                        .next_back()
                        .is_some_and(|c| {
                            c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']'
                        });
                let bare_cmp_before = (before.ends_with('<') && !before.ends_with("<<"))
                    || (before.ends_with('>')
                        && !before.ends_with(">>")
                        && !before.ends_with("->"))
                    || before.ends_with("<=")
                    || before.ends_with(">=");
                let bare_cmp_after = (after.starts_with('<') && !after.starts_with("<<"))
                    || (after.starts_with('>') && !after.starts_with(">>"))
                    || after.starts_with("<=")
                    || after.starts_with(">=");
                let bare_div_shift = before.ends_with(['/', '%'])
                    || after.starts_with(['/', '%'])
                    || after.starts_with(">>");
                let bare_64 = is_32 && bare_adjacent_64_or_ptr(before, after, var_c_types);
                let bare_stdlib = enclosing_call_arg_slot(txt, start)
                    .is_some_and(|(callee, _)| is_c_preamble_std_func(callee));
                let is_nonneg_cmp = if bare_cmp_after && !bare_cmp_before {
                    let rhs_after = after.trim_start_matches(['<', '>', '=']).trim_start();
                    let tok: String = rhs_after
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    let val_opt = tok
                        .strip_prefix("0x")
                        .or_else(|| tok.strip_prefix("0X"))
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .or_else(|| tok.parse::<u64>().ok());
                    val_opt.is_some_and(|v| v > 0 && v < (1u64 << 31))
                } else {
                    false
                };
                if is_nonneg_cmp {
                    nonneg_cmp_vars.insert(ident.to_owned());
                }
                if is_unary_minus
                    || bare_cmp_before
                    || (bare_cmp_after && !is_nonneg_cmp)
                    || bare_div_shift
                    || bare_64
                    || bare_stdlib
                {
                    disqualified.insert(ident.to_owned());
                }
                continue;
            }
            i += 1;
        }
    }

    for (v, is_32) in candidates {
        if disqualified.contains(&v) {
            continue;
        }
        let u_cnt = u_cast_counts.get(&v).copied().unwrap_or(0);
        let s_cnt = s_cast_counts.get(&v).copied().unwrap_or(0);
        if u_cnt <= s_cnt || u_cnt == 0 {
            continue;
        }
        if nonneg_cmp_vars.contains(&v) {
            let u_rhs = unsigned_rhs_vars.get(&v).copied().unwrap_or(0);
            if !is_32 || u_cnt < 3 || s_cnt > 0 || u_rhs == 0 || signed_rhs_vars.contains(&v) {
                continue;
            }
        }
        let new_ty = if is_32 { "uint32_t" } else { "uint64_t" };
        var_c_types.insert(v.clone(), new_ty.to_owned());
        for info in raw_local_vars.iter_mut() {
            if info.display_name == v {
                info.c_type = new_ty.to_owned();
            }
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn narrow_32bit_cast_biased_locals(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            matches!(t.trim(), "uint64_t" | "int64_t" | "uintptr_t")
                && raw_names.contains(n.as_str())
                && !n.starts_with("g_")
                && !param_decls.iter().any(|(p, _)| p == *n)
        })
        .map(|(n, _)| n.clone())
        .collect();
    if cands.is_empty() {
        return;
    }
    let ret_is_64_or_ptr = is_pointer_c_type(ret_c_type)
        || scalar_c_int_bits(ret_c_type).is_some_and(|(b, _)| b >= 64)
        || matches!(ret_c_type.trim(), "float" | "double");

    let is_narrow_atom = |s: &str| -> bool {
        let r = strip_outer_parens(s).trim();
        if r.is_empty() {
            return false;
        }
        if matches!(
            split_whole_scalar_cast(r),
            Some((
                "uint32_t" | "int32_t" | "uint16_t" | "int16_t" | "uint8_t" | "int8_t",
                _
            ))
        ) {
            return true;
        }
        if [
            "*(uint8_t *)",
            "*(int8_t *)",
            "*(uint16_t *)",
            "*(int16_t *)",
            "*(uint32_t *)",
            "*(int32_t *)",
        ]
        .iter()
        .any(|p| r.starts_with(p))
        {
            return true;
        }
        if parse_c_int(r).is_some_and(|v| (0..=0x7FFF_FFFF).contains(&v)) {
            return true;
        }
        if let Some(paren) = r.find('(')
            && r.ends_with(')')
        {
            let fname = r[..paren].trim();
            if !fname.is_empty()
                && fname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !void_ptr_externs.contains(fname)
                && !matches!(
                    fname,
                    "malloc"
                        | "calloc"
                        | "realloc"
                        | "memcpy"
                        | "memmove"
                        | "memset"
                        | "strdup"
                        | "strndup"
                        | "strerror"
                        | "getenv"
                        | "fopen"
                )
            {
                let lib_ok = default_type_library()
                    .get_function_with_builtins(fname)
                    .is_none_or(|sig| match sig.return_type.as_ref() {
                        zeus_types::TypeKind::Int { bits, .. } => *bits <= 32,
                        zeus_types::TypeKind::Bool => true,
                        _ => false,
                    });
                if lib_ok {
                    return true;
                }
            }
        }
        if let Some(rt) = expr_c_type_with_fields(r, var_c_types, field_types) {
            return !is_pointer_c_type(&rt) && scalar_c_int_bits(&rt).is_some_and(|(b, _)| b <= 32);
        }
        false
    };
    let is_32_expr = |s: &str, deps: &mut Vec<String>| -> bool {
        let r = strip_outer_parens(s).trim();
        if cands.contains(r) {
            deps.push(r.to_owned());
            return true;
        }
        if is_narrow_atom(r) {
            return true;
        }
        let bytes = r.as_bytes();
        let mut depth = 0usize;
        let mut parts: Vec<&str> = Vec::new();
        let mut start = 0usize;
        let mut i = 0usize;
        // Handle ternary `cond ? then_expr : else_expr` at depth 0.
        let mut q_pos = None;
        let mut c_pos = None;
        let mut tdepth = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            match b {
                b'(' | b'[' => tdepth += 1,
                b')' | b']' => tdepth = tdepth.saturating_sub(1),
                b'?' if tdepth == 0 && q_pos.is_none() => q_pos = Some(idx),
                b':' if tdepth == 0 && q_pos.is_some() && c_pos.is_none() => {
                    c_pos = Some(idx);
                    break;
                }
                _ => {}
            }
        }
        if let (Some(qp), Some(cp)) = (q_pos, c_pos) {
            let t_expr = strip_outer_parens(r[qp + 1..cp].trim()).trim();
            let e_expr = strip_outer_parens(r[cp + 1..].trim()).trim();
            let t_ok = if cands.contains(t_expr) {
                deps.push(t_expr.to_owned());
                true
            } else {
                is_narrow_atom(t_expr)
            };
            let e_ok = if cands.contains(e_expr) {
                deps.push(e_expr.to_owned());
                true
            } else {
                is_narrow_atom(e_expr)
            };
            return t_ok && e_ok;
        }
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'
                    if depth == 0
                        && i > start
                        && !matches!(bytes.get(i + 1), Some(b'&' | b'|'))
                        && !matches!(bytes[i - 1], b'&' | b'|')
                        && !(bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'>'))
                        && !(bytes[i] == b'*' && r[..i].trim().is_empty()) =>
                {
                    parts.push(r[start..i].trim());
                    start = i + 1;
                }
                b'<' | b'>'
                    if depth == 0
                        && i > start
                        && bytes.get(i + 1) == Some(&bytes[i])
                        && bytes.get(i + 2) != Some(&b'=') =>
                {
                    let lhs_p = strip_outer_parens(r[start..i].trim()).trim();
                    let rhs_p = strip_outer_parens(r[i + 2..].trim()).trim();
                    let is_rshift = bytes[i] == b'>';
                    let lhs_ok = if cands.contains(lhs_p) {
                        deps.push(lhs_p.to_owned());
                        true
                    } else {
                        is_narrow_atom(lhs_p)
                    };
                    let rhs_ok = parse_c_int(rhs_p).is_some_and(|n| (0..32).contains(&n))
                        || (is_rshift && is_narrow_atom(rhs_p));
                    return lhs_ok && rhs_ok;
                }
                _ => {}
            }
            i += 1;
        }
        if parts.is_empty() {
            return false;
        }
        parts.push(r[start..].trim());
        parts.into_iter().all(|p| {
            let pt = strip_outer_parens(p).trim();
            if cands.contains(pt) {
                deps.push(pt.to_owned());
                true
            } else {
                is_narrow_atom(pt)
            }
        })
    };

    let mut u32_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut i32_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut disq: BTreeSet<String> = BTreeSet::new();
    let mut dep_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
            && ret_is_64_or_ptr
        {
            let r_bare = strip_outer_parens(ret_rhs).trim();
            if cands.contains(r_bare) {
                disq.insert(r_bare.to_owned());
            }
        }
        if let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs_raw).trim();
            let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
            if cands.contains(lhs_t) {
                let r_clean = strip_outer_parens(rhs_t).trim();
                match split_whole_scalar_cast(r_clean) {
                    Some(("uint32_t", _)) => *u32_casts.entry(lhs_t.to_owned()).or_default() += 1,
                    Some(("int32_t", _)) => *i32_casts.entry(lhs_t.to_owned()).or_default() += 1,
                    _ => {}
                }
                let mut deps = Vec::new();
                if !is_32_expr(r_clean, &mut deps) && lhs_t != r_clean {
                    disq.insert(lhs_t.to_owned());
                } else if !deps.is_empty() {
                    dep_edges.entry(lhs_t.to_owned()).or_default().extend(deps);
                }
            }
            let r_bare = strip_outer_parens(rhs_t).trim();
            if cands.contains(r_bare)
                && expr_c_type_with_fields(lhs_t, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|lty| {
                        is_pointer_c_type(lty)
                            || scalar_c_int_bits(lty).is_some_and(|(b, _)| b >= 64)
                    })
            {
                disq.insert(r_bare.to_owned());
            }
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                if !cands.contains(ident) || disq.contains(ident) {
                    continue;
                }
                let before = trimmed[..start].trim_end();
                let after = trimmed[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                if before.ends_with('&') && !before.ends_with("&&") {
                    disq.insert(ident.to_owned());
                    continue;
                }
                if before.is_empty() && after.starts_with('=') && !after.starts_with("==") {
                    continue;
                }
                let (cast_wrap, _) = preceding_explicit_cast(before, after);
                match cast_wrap.as_deref() {
                    Some("uint32_t") => *u32_casts.entry(ident.to_owned()).or_default() += 1,
                    Some("int32_t") => *i32_casts.entry(ident.to_owned()).or_default() += 1,
                    Some("uint64_t" | "int64_t" | "uintptr_t" | "intptr_t") => {
                        disq.insert(ident.to_owned());
                    }
                    Some(ct) if ct.ends_with('*') => {
                        disq.insert(ident.to_owned());
                    }
                    None => {
                        if after.starts_with(">>")
                            && let Some(sh_s) =
                                after[2..].trim_start().split([' ', ')', ';', ',']).next()
                            && parse_c_int(sh_s).is_some_and(|n| n >= 32)
                        {
                            disq.insert(ident.to_owned());
                        } else if enclosing_call_arg_slot(trimmed, start)
                            .is_some_and(|(callee, _)| is_c_preamble_std_func(callee))
                            || bare_adjacent_64_or_ptr(before, after, var_c_types)
                        {
                            disq.insert(ident.to_owned());
                        }
                    }
                    _ => {}
                }
                continue;
            }
            i += 1;
        }
    }

    // Propagate disqualifications across provisional candidate dependency edges.
    loop {
        let mut changed = false;
        for (lhs, deps) in &dep_edges {
            if !disq.contains(lhs) && deps.iter().any(|d| disq.contains(d)) {
                disq.insert(lhs.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut narrowed: BTreeMap<String, String> = BTreeMap::new();
    for v in cands {
        if disq.contains(&v) {
            continue;
        }
        let u = u32_casts.get(&v).copied().unwrap_or(0);
        let s = i32_casts.get(&v).copied().unwrap_or(0);
        if s + u >= 1 {
            if s > u {
                narrowed.insert(v, "int32_t".to_owned());
            } else {
                narrowed.insert(v, "uint32_t".to_owned());
            }
        }
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &narrowed);
}

/// Promote `uint8_t *` / `void *` locals that are consistently dereferenced as a single scalar
/// pointer type `T *` (`*(T *)v` or `*(T *)(v +/- K)` with aligned `K`), yielding net cast savings.
#[allow(clippy::too_many_arguments)]
pub(super) fn promote_typed_deref_byte_ptrs(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    ret_c_type: &str,
    void_ptr_externs: &BTreeSet<String>,
) -> bool {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            matches!(t.trim(), "uint8_t *" | "void *")
                && raw_names.contains(n.as_str())
                && !n.starts_with("g_")
                && !stack_buffer_names.contains(n.as_str())
                && !param_decls.iter().any(|(p, _)| p == *n)
        })
        .map(|(n, _)| n.clone())
        .collect();
    if cands.is_empty() {
        return false;
    }

    let scalar_elem_size = |ty: &str| -> Option<u64> {
        match ty {
            "uint16_t" | "int16_t" => Some(2),
            "uint32_t" | "int32_t" | "float" => Some(4),
            "uint64_t" | "int64_t" | "double" => Some(8),
            _ => None,
        }
    };

    let mut deref_ty: BTreeMap<String, String> = BTreeMap::new();
    let mut deref_cnt: BTreeMap<String, usize> = BTreeMap::new();
    let mut assign_extra_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut disq: BTreeSet<String> = BTreeSet::new();

    for txt in texts {
        let trimmed = txt.trim();
        if let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs_raw).trim();
            let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
            if cands.contains(lhs_t) {
                let r_clean = strip_outer_parens(rhs_t).trim();
                let is_null = matches!(r_clean, "0" | "0x0" | "0U" | "0ULL" | "NULL");
                let is_void_call = r_clean.find('(').is_some_and(|p| {
                    let fname = r_clean[..p].trim();
                    matches!(
                        fname,
                        "malloc"
                            | "calloc"
                            | "realloc"
                            | "memcpy"
                            | "memmove"
                            | "memset"
                            | "memchr"
                    ) || void_ptr_externs.contains(fname)
                });
                let has_u8_cast = r_clean.starts_with("(uint8_t *)");
                if !is_null && !is_void_call && !has_u8_cast {
                    *assign_extra_casts.entry(lhs_t.to_owned()).or_default() += 1;
                }
            }
            if cands.contains(rhs_t)
                && let Some(lty) = var_c_types.get(lhs_t)
                && !matches!(lty.trim(), "void *" | "const void *")
            {
                disq.insert(rhs_t.to_owned());
            }
        }
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
        {
            let r_clean = strip_outer_parens(ret_rhs).trim();
            if cands.contains(r_clean) && ret_c_type.trim() != "void *" {
                disq.insert(r_clean.to_owned());
            }
        }

        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            // Match `*(T *)ident` or `*(T *)(ident +/- K)`
            if b == b'*'
                && bytes.get(i + 1) == Some(&b'(')
                && let Some(close_pos) = find_matching_paren(trimmed, i + 1)
            {
                let inside = trimmed[i + 2..close_pos].trim();
                if let Some(base_ty) = inside.strip_suffix('*').map(str::trim)
                    && let Some(elem_sz) = scalar_elem_size(base_ty)
                {
                    let after_c = &trimmed[close_pos + 1..];
                    let ws = after_c.len() - after_c.trim_start().len();
                    let pos = close_pos + 1 + ws;
                    let mut matched_var: Option<(String, usize)> = None;
                    if pos < bytes.len() && (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_')
                    {
                        let mut end = pos + 1;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        let ident = &trimmed[pos..end];
                        let after_id = trimmed[end..].trim_start();
                        if cands.contains(ident)
                            && !after_id.starts_with(['+', '-', '[', '(', '*', '/', '%', '.'])
                            && !after_id.starts_with("->")
                        {
                            matched_var = Some((ident.to_owned(), end));
                        }
                    } else if bytes.get(pos) == Some(&b'(')
                        && let Some(p_end) = find_matching_paren(trimmed, pos)
                    {
                        let inner = strip_outer_parens(trimmed[pos + 1..p_end].trim()).trim();
                        if let Some((b_raw, off_raw)) =
                            inner.split_once(" + ").or_else(|| inner.split_once(" - "))
                        {
                            let b_t = b_raw.trim();
                            if cands.contains(b_t)
                                && let Some(off) = parse_c_int(off_raw.trim())
                                && off >= 0
                                && (off as u64).is_multiple_of(elem_sz)
                            {
                                matched_var = Some((b_t.to_owned(), p_end + 1));
                            }
                        }
                    }
                    if let Some((vname, next_i)) = matched_var {
                        match deref_ty.get(&vname) {
                            None => {
                                deref_ty.insert(vname.clone(), base_ty.to_owned());
                            }
                            Some(prev) if prev == base_ty => {}
                            Some(_) => {
                                disq.insert(vname.clone());
                            }
                        }
                        *deref_cnt.entry(vname).or_default() += 1;
                        i = next_i;
                        continue;
                    }
                }
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                if !cands.contains(ident) || disq.contains(ident) {
                    continue;
                }
                let before = trimmed[..start].trim_end();
                let after = trimmed[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                // Bare assignment LHS `ident = ...` is allowed (rewritten below).
                if before.is_empty() && after.starts_with('=') && !after.starts_with("==") {
                    continue;
                }
                // Safe null comparison `ident == 0` / `ident != 0`.
                if (after.starts_with("== 0") || after.starts_with("!= 0"))
                    && (before.ends_with('(')
                        || before.is_empty()
                        || before.ends_with("&&")
                        || before.ends_with("||"))
                {
                    continue;
                }
                // Safe `void *` stdlib call argument.
                if let Some((callee, arg_idx)) = enclosing_call_arg_slot(trimmed, start)
                    && c_std_param_type(callee, arg_idx)
                        .is_some_and(|pt| matches!(pt, "void *" | "const void *"))
                {
                    continue;
                }
                // Anything else (bare `*v`, `v[...]`, `v + ...`, `(uint8_t *)v`, etc.) disqualifies.
                disq.insert(ident.to_owned());
                continue;
            }
            i += 1;
        }
    }

    let mut promoted: BTreeMap<String, String> = BTreeMap::new();
    for (v, base_ty) in deref_ty {
        if disq.contains(&v) {
            continue;
        }
        let d = deref_cnt.get(&v).copied().unwrap_or(0);
        let extra = assign_extra_casts.get(&v).copied().unwrap_or(0);
        if d >= extra + 2 {
            promoted.insert(v, format!("{base_ty} *"));
        }
    }
    if promoted.is_empty() {
        return false;
    }

    // Rewrite assignment RHS for promoted variables so output stays 100% C11 clean.
    let mut mutated = false;
    for st in &mut hir.statements {
        let StatementKind::Instruction { instruction } = &mut st.kind else {
            continue;
        };
        let orig = instruction.format_override.clone().unwrap_or_else(|| {
            crate::hir::printer::render_instruction(&hir.expressions, instruction)
        });
        let trimmed = orig.trim();
        let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) else {
            continue;
        };
        let lhs_t = strip_outer_parens(lhs_raw).trim();
        let Some(new_ptr_ty) = promoted.get(lhs_t) else {
            continue;
        };
        let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
        let r_clean = strip_outer_parens(rhs_t).trim();
        let is_null = matches!(r_clean, "0" | "0x0" | "0U" | "0ULL" | "NULL");
        let is_void_call = r_clean.find('(').is_some_and(|p| {
            let fname = r_clean[..p].trim();
            matches!(
                fname,
                "malloc" | "calloc" | "realloc" | "memcpy" | "memmove" | "memset" | "memchr"
            ) || void_ptr_externs.contains(fname)
        });
        if is_null || is_void_call {
            continue;
        }
        let has_semi = trimmed.ends_with(';');
        let new_rhs = if let Some(rest) = r_clean.strip_prefix("(uint8_t *)") {
            let inner = rest.trim();
            if inner.starts_with('(') {
                format!("({new_ptr_ty}){inner}")
            } else {
                format!("({new_ptr_ty})({r_clean})")
            }
        } else {
            format!("({new_ptr_ty})({r_clean})")
        };
        instruction.format_override = Some(if has_semi {
            format!("{lhs_t} = {new_rhs};")
        } else {
            format!("{lhs_t} = {new_rhs}")
        });
        mutated = true;
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &promoted);
    mutated
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn narrow_8bit_16bit_cast_biased_locals(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            matches!(t.trim(), "uint64_t" | "int64_t" | "uint32_t" | "int32_t")
                && raw_names.contains(n.as_str())
                && !n.starts_with("g_")
                && !stack_buffer_names.contains(n.as_str())
                && !param_decls.iter().any(|(p, _)| p == *n)
        })
        .map(|(n, _)| n.clone())
        .collect();
    if cands.is_empty() {
        return;
    }
    let ret_bad = is_pointer_c_type(ret_c_type) || matches!(ret_c_type.trim(), "float" | "double");
    let mut u8_ok: BTreeSet<String> = cands.clone();
    let mut u16_ok: BTreeSet<String> = cands.clone();
    let mut u8_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut u16_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_assign: BTreeSet<String> = BTreeSet::new();
    let mut disq: BTreeSet<String> = BTreeSet::new();

    for txt in texts {
        let trimmed = txt.trim();
        if ret_bad
            && let Some(ret_rhs) = trimmed
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
        {
            let rb = strip_outer_parens(ret_rhs).trim();
            if cands.contains(rb) {
                disq.insert(rb.to_owned());
            }
        }
        if let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs_raw).trim();
            let rhs_t = strip_outer_parens(rhs_raw.trim().trim_end_matches(';')).trim();
            if cands.contains(lhs_t) && lhs_t != rhs_t {
                has_assign.insert(lhs_t.to_owned());
                let lit = parse_c_int(rhs_t);
                let rty = expr_c_type_with_fields(rhs_t, var_c_types, field_types);
                let is_u8 = matches!(split_whole_scalar_cast(rhs_t), Some(("uint8_t", _)))
                    || rhs_t.starts_with("*(uint8_t *)")
                    || lit.is_some_and(|v| (0..=0xFF).contains(&v))
                    || rty
                        .as_deref()
                        .is_some_and(|t| matches!(t.trim(), "uint8_t" | "bool" | "_Bool"));
                let is_u16 = is_u8
                    || matches!(split_whole_scalar_cast(rhs_t), Some(("uint16_t", _)))
                    || rhs_t.starts_with("*(uint16_t *)")
                    || lit.is_some_and(|v| (0..=0xFFFF).contains(&v))
                    || rty.as_deref().is_some_and(|t| t.trim() == "uint16_t");
                if !is_u8 {
                    u8_ok.remove(lhs_t);
                }
                if !is_u16 {
                    u16_ok.remove(lhs_t);
                }
            }
            if cands.contains(rhs_t)
                && expr_c_type_with_fields(lhs_t, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|lty| {
                        is_pointer_c_type(lty) || matches!(lty.trim(), "float" | "double")
                    })
            {
                disq.insert(rhs_t.to_owned());
            }
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let s = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[s..i];
                if !cands.contains(ident) || disq.contains(ident) {
                    continue;
                }
                let before = trimmed[..s].trim_end();
                let after = trimmed[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                if before.ends_with('&') && !before.ends_with("&&") {
                    disq.insert(ident.to_owned());
                    continue;
                }
                if before.is_empty() && after.starts_with('=') && !after.starts_with("==") {
                    continue;
                }
                let (cw, _) = preceding_explicit_cast(before, after);
                match cw.as_deref() {
                    Some("uint8_t") => *u8_hits.entry(ident.to_owned()).or_default() += 1,
                    Some("uint16_t") => *u16_hits.entry(ident.to_owned()).or_default() += 1,
                    Some(ct) if ct.ends_with('*') => {
                        disq.insert(ident.to_owned());
                    }
                    Some(
                        "uint64_t" | "int64_t" | "uintptr_t" | "intptr_t" | "uint32_t" | "int32_t",
                    ) => {
                        disq.insert(ident.to_owned());
                    }
                    None => {
                        let is_unary_minus = before.ends_with('-')
                            && !before[..before.len() - 1]
                                .trim_end()
                                .chars()
                                .next_back()
                                .is_some_and(|c| {
                                    c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']')
                                });
                        let arith_wrap = before.ends_with(['~', '+'])
                            || is_unary_minus
                            || after.starts_with(['+', '-', '*', '/', '%'])
                            || after.starts_with("<<");
                        if arith_wrap
                            || enclosing_call_arg_slot(trimmed, s)
                                .is_some_and(|(callee, _)| is_c_preamble_std_func(callee))
                        {
                            disq.insert(ident.to_owned());
                        } else if after.starts_with(">>")
                            && let Some(sh_s) =
                                after[2..].trim_start().split([' ', ')', ';', ',']).next()
                            && let Some(sh) = parse_c_int(sh_s)
                        {
                            if sh >= 8 {
                                u8_ok.remove(ident);
                            }
                            if sh >= 16 {
                                u16_ok.remove(ident);
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }
            i += 1;
        }
    }
    let mut updates: BTreeMap<String, String> = BTreeMap::new();
    for v in cands {
        if disq.contains(&v) || !has_assign.contains(&v) {
            continue;
        }
        if u8_ok.contains(&v) && u8_hits.get(&v).copied().unwrap_or(0) >= 1 {
            updates.insert(v, "uint8_t".to_owned());
        } else if u16_ok.contains(&v) && u16_hits.get(&v).copied().unwrap_or(0) >= 1 {
            updates.insert(v, "uint16_t".to_owned());
        }
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &updates);
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn promote_void_ptr_and_const_locals(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    local_struct_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let mut int_cands = BTreeSet::new();
    let mut u8p_cands = BTreeSet::new();
    let mut opaque_ptr_cands = BTreeSet::new();
    for (n, t) in var_c_types.iter() {
        if !raw_names.contains(n.as_str())
            || n.starts_with("g_")
            || stack_buffer_names.contains(n.as_str())
            || local_struct_names.contains(n.as_str())
            || param_decls.iter().any(|(p, _)| p == n)
        {
            continue;
        }
        let norm_t = normalize_c_type(t);
        match norm_t.as_str() {
            "int64_t" | "uint64_t" | "uintptr_t" => {
                int_cands.insert(n.clone());
            }
            "uint8_t *" | "void *" => {
                u8p_cands.insert(n.clone());
            }
            _ if is_pointer_c_type(&norm_t)
                && !norm_t.contains("(*)")
                && !norm_t.starts_with("const ")
                && !norm_t.starts_with("struct auto_s_")
                && !norm_t.starts_with("union auto_s_") =>
            {
                opaque_ptr_cands.insert(n.clone());
            }
            _ => {}
        }
    }
    if int_cands.is_empty() && u8p_cands.is_empty() && opaque_ptr_cands.is_empty() {
        return;
    }
    let ret_is_ptr = is_pointer_c_type(ret_c_type);
    let mut int_disq = BTreeSet::new();
    let mut int_ptr_assign: BTreeMap<String, usize> = BTreeMap::new();
    let mut int_int_assign: BTreeMap<String, usize> = BTreeMap::new();
    let mut int_non_str = BTreeSet::new();
    let mut u8p_void_disq = BTreeSet::new();
    let mut u8p_void_hit = BTreeSet::new();
    let mut u8p_const_disq = BTreeSet::new();
    let mut u8p_const_hit = BTreeSet::new();
    let mut u8p_deref_any = BTreeSet::new();
    let mut u8p_int_assign = BTreeSet::new();
    let mut u8p_ptr_assign = BTreeSet::new();
    let mut u8p_addr_taken = BTreeSet::new();
    let mut u8p_std_ptr_arg = BTreeSet::new();
    let mut opq_disq = BTreeSet::new();
    let mut opq_cast_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut opq_incompat_ptr = BTreeSet::new();

    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
        {
            let rb = strip_outer_parens(ret_rhs).trim();
            if int_cands.contains(rb) && !ret_is_ptr {
                int_disq.insert(rb.to_owned());
            }
            if u8p_cands.contains(rb)
                && !ret_c_type.trim().starts_with("const ")
                && ret_c_type.trim() != "void *"
            {
                u8p_const_disq.insert(rb.to_owned());
            }
            if opaque_ptr_cands.contains(rb) && !ret_is_ptr {
                opq_disq.insert(rb.to_owned());
            }
        }
        if let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs_raw).trim();
            let rhs_t = strip_outer_parens(rhs_raw.trim().trim_end_matches(';')).trim();
            if int_cands.contains(lhs_t) {
                let is_str = rhs_t.starts_with('"')
                    || rhs_t
                        .strip_prefix("(uintptr_t)")
                        .is_some_and(|r| strip_outer_parens(r).trim().starts_with('"'));
                let mut inner_ptr = rhs_t
                    .strip_prefix("(uintptr_t)")
                    .or_else(|| rhs_t.strip_prefix("(uint64_t)"))
                    .map(|r| strip_outer_parens(r).trim())
                    .unwrap_or(rhs_t);
                if let Some((cty, inner_raw)) = split_whole_ptr_cast(inner_ptr)
                    && !cty.contains("(*)")
                {
                    inner_ptr = strip_outer_parens(inner_raw).trim();
                }
                let is_str_inner = inner_ptr.starts_with('"') || is_str;
                let is_lib_ptr_call = inner_ptr
                    .find('(')
                    .filter(|_| inner_ptr.ends_with(')'))
                    .map(|p| inner_ptr[..p].trim())
                    .filter(|fnm| {
                        !fnm.is_empty()
                            && fnm.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    })
                    .is_some_and(|fnm| {
                        default_type_library()
                            .get_function_with_builtins(fnm)
                            .is_some_and(|sig| {
                                matches!(sig.return_type.as_ref(), TypeKind::Pointer(_))
                            })
                    });
                let is_zero = is_zero_literal(inner_ptr);
                let is_ptr = is_str_inner
                    || is_lib_ptr_call
                    || (inner_ptr.starts_with('&') && !inner_ptr.starts_with("&&"))
                    || is_void_ptr_call_expr(inner_ptr, void_ptr_externs)
                    || expr_c_type_with_fields(inner_ptr, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(|t| is_pointer_c_type(t) && !t.contains("(*)"));
                if is_ptr {
                    *int_ptr_assign.entry(lhs_t.to_owned()).or_default() += 1;
                    if !is_str_inner {
                        int_non_str.insert(lhs_t.to_owned());
                    }
                } else if !is_zero {
                    *int_int_assign.entry(lhs_t.to_owned()).or_default() += 1;
                }
            }
            if u8p_cands.contains(lhs_t) {
                if let Some((cty, inner_raw)) = split_whole_ptr_cast(rhs_t)
                    && cty.trim() == "uint8_t *"
                {
                    let mut inner = strip_outer_parens(inner_raw).trim();
                    if let Some(("uintptr_t", after_u)) = split_whole_scalar_cast(inner) {
                        inner = strip_outer_parens(after_u).trim();
                    }
                    let is_inner_str = inner.starts_with('"');
                    let is_inner_addr = inner.starts_with('&') && !inner.starts_with("&&");
                    if let Some(ity) = expr_c_type_with_fields(inner, var_c_types, field_types) {
                        let norm = normalize_c_type(&ity);
                        if norm == "const uint8_t *" {
                            u8p_const_hit.insert(lhs_t.to_owned());
                            u8p_void_disq.insert(lhs_t.to_owned());
                            u8p_ptr_assign.insert(lhs_t.to_owned());
                        } else if norm.starts_with("const ") && is_pointer_c_type(&norm) {
                            u8p_void_disq.insert(lhs_t.to_owned());
                            u8p_ptr_assign.insert(lhs_t.to_owned());
                        } else if is_pointer_c_type(&norm)
                            && norm != "uint8_t *"
                            && !norm.contains("(*)")
                        {
                            u8p_void_hit.insert(lhs_t.to_owned());
                            u8p_ptr_assign.insert(lhs_t.to_owned());
                        } else if is_pointer_c_type(&norm) {
                            u8p_ptr_assign.insert(lhs_t.to_owned());
                        } else {
                            u8p_int_assign.insert(lhs_t.to_owned());
                            u8p_void_disq.insert(lhs_t.to_owned());
                        }
                    } else if is_inner_str || is_inner_addr {
                        u8p_ptr_assign.insert(lhs_t.to_owned());
                    } else if inner.contains(['+', '-', '*', '|', '&', '^']) {
                        u8p_int_assign.insert(lhs_t.to_owned());
                        u8p_void_disq.insert(lhs_t.to_owned());
                    }
                } else if !is_zero_literal(rhs_t) {
                    if let Some(rty) = expr_c_type_with_fields(rhs_t, var_c_types, field_types) {
                        if rty.trim().starts_with("const ") {
                            u8p_const_hit.insert(lhs_t.to_owned());
                            u8p_void_disq.insert(lhs_t.to_owned());
                        }
                        if is_pointer_c_type(&rty) {
                            u8p_ptr_assign.insert(lhs_t.to_owned());
                        } else {
                            u8p_int_assign.insert(lhs_t.to_owned());
                            u8p_void_disq.insert(lhs_t.to_owned());
                        }
                    } else if rhs_t.starts_with('"') {
                        u8p_const_hit.insert(lhs_t.to_owned());
                        u8p_void_disq.insert(lhs_t.to_owned());
                        u8p_ptr_assign.insert(lhs_t.to_owned());
                    }
                }
            }
            // Write through `*v = ...` / `v[...] = ...` / `*(T *)v = ...` disqualifies const.
            if let Some(lptr) = lhs_t
                .strip_prefix('*')
                .map(|s| strip_outer_parens(s).trim())
                .or_else(|| lhs_t.split_once('[').map(|(b, _)| b.trim()))
            {
                let lptr_bare = strip_outer_parens(
                    lptr.strip_prefix('(')
                        .and_then(|s| s.split_once(')').map(|(_, r)| r))
                        .unwrap_or(lptr),
                )
                .trim();
                if u8p_cands.contains(lptr_bare) {
                    u8p_const_disq.insert(lptr_bare.to_owned());
                }
            }
            if u8p_cands.contains(rhs_t)
                && expr_c_type_with_fields(lhs_t, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|t| {
                        is_pointer_c_type(t)
                            && !t.trim().starts_with("const ")
                            && t.trim() != "void *"
                    })
            {
                u8p_const_disq.insert(rhs_t.to_owned());
            }
            if opaque_ptr_cands.contains(lhs_t) && !opq_disq.contains(lhs_t) {
                if let Some((cty, inner_raw)) = split_whole_ptr_cast(rhs_t) {
                    let inner = strip_outer_parens(inner_raw).trim();
                    if expr_c_type_with_fields(inner, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(|t| {
                            is_pointer_c_type(t) && t.trim_start().starts_with("const ")
                        })
                    {
                        opq_disq.insert(lhs_t.to_owned());
                    } else if !cty.contains("(*)") {
                        *opq_cast_hits.entry(lhs_t.to_owned()).or_default() += 1;
                    }
                } else if !is_zero_literal(rhs_t) {
                    if let Some(rty) = expr_c_type_with_fields(rhs_t, var_c_types, field_types) {
                        if !is_pointer_c_type(&rty)
                            || rty.contains("(*)")
                            || rty.trim_start().starts_with("const ")
                        {
                            opq_disq.insert(lhs_t.to_owned());
                        } else if let Some(lty) = var_c_types.get(lhs_t)
                            && normalize_c_type(&rty) != normalize_c_type(lty)
                        {
                            opq_incompat_ptr.insert(lhs_t.to_owned());
                        }
                    } else if let Some(paren) = rhs_t.find('(')
                        && rhs_t.ends_with(')')
                        && !rhs_t[..paren].trim().is_empty()
                        && rhs_t[..paren]
                            .trim()
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        let fname = rhs_t[..paren].trim();
                        if let Some(sig) = default_type_library().get_function_with_builtins(fname)
                        {
                            match sig.return_type.as_ref() {
                                TypeKind::Pointer(inner) => {
                                    if matches!(inner.as_ref(), TypeKind::Function { .. }) {
                                        opq_disq.insert(lhs_t.to_owned());
                                    } else if let Some(ptr_str) =
                                        super::stack_cfg::render_type_name(&sig.return_type)
                                        && let Some(lty) = var_c_types.get(lhs_t)
                                        && normalize_c_type(&ptr_str) != normalize_c_type(lty)
                                    {
                                        opq_incompat_ptr.insert(lhs_t.to_owned());
                                    }
                                }
                                _ => {
                                    opq_disq.insert(lhs_t.to_owned());
                                }
                            }
                        } else if !is_void_ptr_call_expr(rhs_t, void_ptr_externs) {
                            // Unknown/local helper: keep candidate eligible so other cast sites
                            // can still demote an opaque typed local to `void *`.
                            *opq_cast_hits.entry(lhs_t.to_owned()).or_default() += 0;
                        }
                    } else if !rhs_t.starts_with('"')
                        && !is_void_ptr_call_expr(rhs_t, void_ptr_externs)
                    {
                        opq_disq.insert(lhs_t.to_owned());
                    }
                }
            }
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                let before = trimmed[..start].trim_end();
                let after = trimmed[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                if int_cands.contains(ident) && !int_disq.contains(ident) {
                    let addr_taken = before.ends_with('&') && !before.ends_with("&&");
                    let bad_op = after.starts_with(['+', '-', '*', '/', '%', '^', '[', '.'])
                        || (after.starts_with('&') && !after.starts_with("&&"))
                        || (after.starts_with('|') && !after.starts_with("||"))
                        || after.starts_with("<<")
                        || after.starts_with(">>")
                        || after.starts_with("<=")
                        || after.starts_with(">=")
                        || (after.starts_with('<') && !after.starts_with("<<"))
                        || (after.starts_with('>') && !after.starts_with(">>"))
                        || (before.ends_with(['+', '-', '*', '/', '%', '^', '~']))
                        || (before.ends_with('&') && !before.ends_with("&&"))
                        || (before.ends_with('|') && !before.ends_with("||"))
                        || before.ends_with("<<")
                        || before.ends_with(">>");
                    let (cw, _) = preceding_explicit_cast(before, after);
                    let narrow_cast = cw
                        .as_deref()
                        .is_some_and(|c| scalar_c_int_bits(c).is_some_and(|(bits, _)| bits <= 32));
                    let bad_std =
                        enclosing_call_arg_slot(trimmed, start).is_some_and(|(callee, slot)| {
                            is_c_preamble_std_func(callee)
                                && !matches!(
                                    (callee, slot),
                                    ("memcpy" | "memmove" | "memcmp" | "bsearch", 0 | 1)
                                        | ("memset" | "memchr" | "free" | "realloc" | "qsort", 0)
                                )
                        });
                    if addr_taken || bad_op || narrow_cast || bad_std {
                        int_disq.insert(ident.to_owned());
                    }
                }
                if u8p_cands.contains(ident) {
                    let is_deref = (before.ends_with('*')
                        && !before[..before.len() - 1]
                            .trim_end()
                            .chars()
                            .next_back()
                            .is_some_and(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']')
                            }))
                        || after.starts_with('[');
                    let is_cast_deref = before.ends_with(')')
                        && before[..before.len() - 1]
                            .rfind('(')
                            .is_some_and(|op| before[..op].trim_end().ends_with('*'));
                    let is_arith = (after.starts_with('+') && !after.starts_with("++"))
                        || (after.starts_with('-')
                            && !after.starts_with("--")
                            && !after.starts_with("->"))
                        || after.starts_with("+=")
                        || after.starts_with("-=")
                        || after.starts_with("++")
                        || after.starts_with("--")
                        || before.ends_with("++")
                        || before.ends_with("--");
                    let addr_taken = before.ends_with('&') && !before.ends_with("&&");
                    if is_deref || is_cast_deref {
                        u8p_deref_any.insert(ident.to_owned());
                    }
                    if addr_taken {
                        u8p_addr_taken.insert(ident.to_owned());
                    }
                    if is_deref || is_arith || addr_taken {
                        u8p_void_disq.insert(ident.to_owned());
                    }
                    if enclosing_call_arg_slot(trimmed, start).is_some_and(|(callee, slot)| {
                        if is_c_preamble_std_func(callee) {
                            u8p_std_ptr_arg.insert(ident.to_owned());
                        }
                        matches!(
                            (callee, slot),
                            ("memcpy" | "memset" | "memmove" | "free", 0)
                        )
                    }) {
                        u8p_const_disq.insert(ident.to_owned());
                    }
                }
                if opaque_ptr_cands.contains(ident) && !opq_disq.contains(ident) {
                    let is_deref = (before.ends_with('*')
                        && !before[..before.len() - 1]
                            .trim_end()
                            .chars()
                            .next_back()
                            .is_some_and(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']')
                            }))
                        || after.starts_with('[')
                        || after.starts_with("->")
                        || after.starts_with('.');
                    let is_arith = (after.starts_with('+') && !after.starts_with("++"))
                        || (after.starts_with('-')
                            && !after.starts_with("--")
                            && !after.starts_with("->"))
                        || after.starts_with("+=")
                        || after.starts_with("-=")
                        || after.starts_with("++")
                        || after.starts_with("--")
                        || before.ends_with("++")
                        || before.ends_with("--");
                    let (cw, _) = preceding_explicit_cast(before, after);
                    let is_rel_cmp = cw.is_none()
                        && (after.starts_with("<=")
                            || after.starts_with(">=")
                            || (after.starts_with('<') && !after.starts_with("<<"))
                            || (after.starts_with('>') && !after.starts_with(">>")));
                    let addr_taken = before.ends_with('&') && !before.ends_with("&&");
                    if is_deref || is_arith || is_rel_cmp || addr_taken {
                        opq_disq.insert(ident.to_owned());
                    }
                }
                continue;
            }
            i += 1;
        }
    }

    let mut updates = BTreeMap::new();
    for v in int_cands {
        let pcnt = int_ptr_assign.get(&v).copied().unwrap_or(0);
        let icnt = int_int_assign.get(&v).copied().unwrap_or(0);
        if !int_disq.contains(&v)
            && ((pcnt >= 1 && icnt == 0) || (pcnt >= 2 && pcnt >= icnt.saturating_mul(2)))
        {
            let new_ty = if int_non_str.contains(&v) {
                "void *"
            } else {
                "const char *"
            };
            updates.insert(v, new_ty.to_owned());
        }
    }
    for v in u8p_cands {
        let is_already_void = var_c_types
            .get(&v)
            .is_some_and(|t| normalize_c_type(t) == "void *");
        if u8p_int_assign.contains(&v)
            && !u8p_deref_any.contains(&v)
            && !u8p_ptr_assign.contains(&v)
            && !u8p_addr_taken.contains(&v)
            && !u8p_std_ptr_arg.contains(&v)
        {
            updates.insert(v, "uint64_t".to_owned());
        } else if !is_already_void && u8p_void_hit.contains(&v) && !u8p_void_disq.contains(&v) {
            updates.insert(v, "void *".to_owned());
        } else if !is_already_void && u8p_const_hit.contains(&v) && !u8p_const_disq.contains(&v) {
            updates.insert(v, "const uint8_t *".to_owned());
        }
    }
    for v in opaque_ptr_cands {
        let hits = opq_cast_hits.get(&v).copied().unwrap_or(0);
        if !opq_disq.contains(&v) && (hits >= 2 || opq_incompat_ptr.contains(&v)) {
            updates.insert(v, "void *".to_owned());
        }
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &updates);
}

pub(super) fn align_local_signedness(
    hir: &mut HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
) {
    let texts = collect_hir_stmt_texts(hir);
    align_local_signedness_with_texts(
        hir,
        &texts,
        var_c_types,
        raw_local_vars,
        param_decls,
        ret_c_type,
        field_types,
    );
}

pub(super) fn align_local_signedness_with_texts(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let candidates: BTreeMap<String, bool> = var_c_types
        .iter()
        .filter(|(name, ty)| {
            matches!(ty.trim(), "int32_t" | "uint32_t")
                && raw_names.contains(name.as_str())
                && !name.starts_with("g_")
                && !param_decls.iter().any(|(p, _)| p == *name)
        })
        .map(|(name, ty)| (name.clone(), ty.trim() == "int32_t"))
        .collect();
    if candidates.is_empty() {
        return;
    }

    let ret_is_wide_or_ptr = is_pointer_c_type(ret_c_type)
        || scalar_c_int_bits(ret_c_type).is_some_and(|(b, _)| b >= 64)
        || matches!(ret_c_type.trim(), "float" | "double");

    let mut u32_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut i32_casts: BTreeMap<String, usize> = BTreeMap::new();
    let mut unsafe_vars: BTreeSet<String> = BTreeSet::new();

    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
            && ret_is_wide_or_ptr
        {
            let r_bare = strip_outer_parens(ret_rhs).trim();
            if candidates.contains_key(r_bare) {
                unsafe_vars.insert(r_bare.to_owned());
            }
        }
        let safe_lhs_end = if let Some((lhs_raw, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = lhs_raw.trim();
            let r_bare = strip_outer_parens(rhs_raw.trim()).trim();
            if candidates.contains_key(r_bare)
                && !unsafe_vars.contains(r_bare)
                && expr_c_type_with_fields(lhs_t, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|t| {
                        is_pointer_c_type(t)
                            || scalar_c_int_bits(t).is_some_and(|(b, _)| b >= 64)
                            || matches!(t.trim(), "float" | "double")
                    })
            {
                unsafe_vars.insert(r_bare.to_owned());
            }
            if candidates.contains_key(lhs_t)
                && let Some(eq_idx) = txt.find('=')
            {
                Some(eq_idx)
            } else {
                None
            }
        } else {
            None
        };

        let bytes = txt.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &txt[start..i];
                if !candidates.contains_key(ident) || unsafe_vars.contains(ident) {
                    continue;
                }
                let before = txt[..start].trim_end();
                let after = txt[i..].trim_start();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                if before.ends_with('&') && !before.ends_with("&&") {
                    unsafe_vars.insert(ident.to_owned());
                    continue;
                }
                if let Some(eq_idx) = safe_lhs_end
                    && i <= eq_idx
                    && before.is_empty()
                {
                    continue;
                }
                let (cast_wrap, _) = preceding_explicit_cast(before, after);
                if let Some(ct) = cast_wrap {
                    match ct.as_str() {
                        "uint32_t" => *u32_casts.entry(ident.to_owned()).or_default() += 1,
                        "int32_t" => *i32_casts.entry(ident.to_owned()).or_default() += 1,
                        "uint16_t" | "int16_t" | "uint8_t" | "int8_t" => {}
                        _ => {
                            unsafe_vars.insert(ident.to_owned());
                        }
                    }
                    continue;
                }
                let is_unary_minus = before.ends_with('-')
                    && !before[..before.len() - 1]
                        .trim_end()
                        .chars()
                        .next_back()
                        .is_some_and(|c| {
                            c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']'
                        });
                let bare_cmp_before = (before.ends_with('<') && !before.ends_with("<<"))
                    || (before.ends_with('>')
                        && !before.ends_with(">>")
                        && !before.ends_with("->"))
                    || before.ends_with("<=")
                    || before.ends_with(">=");
                let bare_cmp_after = (after.starts_with('<') && !after.starts_with("<<"))
                    || (after.starts_with('>') && !after.starts_with(">>"))
                    || after.starts_with("<=")
                    || after.starts_with(">=");
                let bare_div_shift = before.ends_with(['/', '%'])
                    || after.starts_with(['/', '%'])
                    || after.starts_with(">>");
                let bare_64 = bare_adjacent_64_or_ptr(before, after, var_c_types);
                let bare_stdlib = enclosing_call_arg_slot(txt, start)
                    .is_some_and(|(callee, _)| is_c_preamble_std_func(callee));
                if is_unary_minus
                    || bare_cmp_before
                    || bare_cmp_after
                    || bare_div_shift
                    || bare_64
                    || bare_stdlib
                {
                    unsafe_vars.insert(ident.to_owned());
                }
                continue;
            }
            i += 1;
        }
    }

    let mut flipped: BTreeMap<String, String> = BTreeMap::new();
    for (v, is_currently_i32) in candidates {
        if unsafe_vars.contains(&v) {
            continue;
        }
        let u_cnt = u32_casts.get(&v).copied().unwrap_or(0);
        let i_cnt = i32_casts.get(&v).copied().unwrap_or(0);
        if is_currently_i32 && u_cnt > i_cnt && u_cnt >= 1 {
            flipped.insert(v, "uint32_t".to_owned());
        } else if !is_currently_i32 && i_cnt > u_cnt && i_cnt >= 1 {
            flipped.insert(v, "int32_t".to_owned());
        }
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &flipped);
}

pub(super) fn rewrite_void_ptr_derefs(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
) -> String {
    if !stmt.contains('*') && !stmt.contains('[') {
        return stmt.to_owned();
    }
    let bytes = stmt.as_bytes();
    let mut out = String::with_capacity(stmt.len());
    let mut i = 0usize;
    let mut in_q = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if (ch == b'"' || ch == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_q = !in_q;
            out.push(ch as char);
            i += 1;
            continue;
        }
        if !in_q && (ch.is_ascii_alphabetic() || ch == b'_') {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &stmt[start..i];
            let mut ws_after = i;
            while ws_after < bytes.len() && bytes[ws_after].is_ascii_whitespace() {
                ws_after += 1;
            }
            let prev_ch = stmt[..start].trim_end().chars().next_back();
            if bytes.get(ws_after) == Some(&b'[')
                && !matches!(prev_ch, Some('.' | '>' | '*'))
                && let Some(vty) = var_c_types.get(ident)
            {
                let raw = vty.trim();
                let nt = normalize_c_type(raw);
                let is_void_ptr =
                    matches!(raw, "void *" | "void*" | "const void *" | "const void*")
                        || nt == "void *"
                        || nt == "const void *";
                if is_void_ptr {
                    let cast = if raw.starts_with("const ") || nt.starts_with("const ") {
                        "const uint8_t *"
                    } else {
                        "uint8_t *"
                    };
                    out.push_str("((");
                    out.push_str(cast);
                    out.push(')');
                    out.push_str(ident);
                    out.push(')');
                    i = ws_after;
                    continue;
                }
                if !is_pointer_c_type(&nt) && !nt.contains('[') {
                    out.push_str("((uint8_t *)(uintptr_t)");
                    out.push_str(ident);
                    out.push(')');
                    i = ws_after;
                    continue;
                }
            }
            out.push_str(ident);
            continue;
        }
        if !in_q && ch == b'*' {
            let before = stmt[..i].trim_end();
            let prev_is_cast = before.ends_with(')') && {
                let bytes_b = before.as_bytes();
                let mut depth = 0i32;
                let mut open_idx = None;
                for idx in (0..bytes_b.len()).rev() {
                    match bytes_b[idx] {
                        b')' => depth += 1,
                        b'(' => {
                            depth -= 1;
                            if depth == 0 {
                                open_idx = Some(idx);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                open_idx.is_some_and(|o| {
                    let inner = before[o + 1..before.len() - 1].trim();
                    matches!(
                        inner,
                        "uint8_t"
                            | "int8_t"
                            | "uint16_t"
                            | "int16_t"
                            | "uint32_t"
                            | "int32_t"
                            | "uint64_t"
                            | "int64_t"
                            | "uintptr_t"
                            | "intptr_t"
                            | "char"
                            | "unsigned char"
                            | "signed char"
                            | "short"
                            | "unsigned short"
                            | "int"
                            | "unsigned int"
                            | "long"
                            | "unsigned long"
                    )
                })
            };
            let prev_is_val = !prev_is_cast
                && before
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']');
            if !prev_is_val {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                    let id_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    let ident = &stmt[id_start..j];
                    let is_void_ptr = var_c_types.get(ident).is_some_and(|t| {
                        let raw = t.trim();
                        let nt = normalize_c_type(raw);
                        matches!(raw, "void *" | "void*" | "const void *" | "const void*")
                            || nt == "void *"
                            || nt == "const void *"
                    });
                    if is_void_ptr {
                        out.push_str("*(uint64_t *)");
                        out.push_str(ident);
                        i = j;
                        continue;
                    }
                    if let Some(t) = var_c_types.get(ident) {
                        let nt = normalize_c_type(t.trim());
                        if !is_pointer_c_type(&nt) && !nt.contains('[') {
                            out.push_str("*(uint8_t *)(uintptr_t)");
                            out.push_str(ident);
                            i = j;
                            continue;
                        }
                    }
                }
            }
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

pub(super) fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_q = false;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if (b == b'"' || b == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_q = !in_q;
            continue;
        }
        if in_q {
            continue;
        }
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn parse_ptr_load_atom(
    stmt: &str,
    bytes: &[u8],
    start: usize,
    limit: usize,
) -> Option<usize> {
    if start >= limit {
        return None;
    }
    let mut pos = start;
    while pos < limit && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= limit {
        return None;
    }
    if bytes[pos] == b'(' {
        let close = find_matching_paren(stmt, pos)?;
        if close >= limit {
            return None;
        }
        pos = close + 1;
    } else {
        if bytes[pos] == b'&' {
            pos += 1;
            while pos < limit && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        if pos >= limit || !(bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
            return None;
        }
        pos += 1;
        while pos < limit && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
    }
    loop {
        if pos >= limit {
            break;
        }
        if bytes[pos] == b'.'
            && pos + 1 < limit
            && (bytes[pos + 1].is_ascii_alphabetic() || bytes[pos + 1] == b'_')
        {
            pos += 2;
            while pos < limit && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                pos += 1;
            }
        } else if pos + 2 < limit
            && &bytes[pos..pos + 2] == b"->"
            && (bytes[pos + 2].is_ascii_alphabetic() || bytes[pos + 2] == b'_')
        {
            pos += 3;
            while pos < limit && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                pos += 1;
            }
        } else if bytes[pos] == b'[' {
            let mut bdepth = 1usize;
            let mut k = pos + 1;
            let mut in_q = false;
            let mut close_br = None;
            while k < limit {
                let c = bytes[k];
                if (c == b'"' || c == b'\'') && bytes[k - 1] != b'\\' {
                    in_q = !in_q;
                } else if !in_q {
                    if c == b'[' {
                        bdepth += 1;
                    } else if c == b']' {
                        bdepth -= 1;
                        if bdepth == 0 {
                            close_br = Some(k);
                            break;
                        }
                    }
                }
                k += 1;
            }
            let cb = close_br?;
            pos = cb + 1;
        } else {
            break;
        }
    }
    Some(pos)
}

pub(crate) fn elide_identity_scalar_casts(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    if !stmt.contains('(') {
        return stmt.to_owned();
    }
    let matches_exact_scalar_type = |cast_ty: &str, expr: &str| -> bool {
        let Some(ety) = expr_c_type_with_fields(expr, var_c_types, field_types) else {
            return false;
        };
        let norm_e = normalize_c_type(&ety);
        match cast_ty {
            "uint64_t" | "uintptr_t" => {
                matches!(norm_e.as_str(), "uint64_t" | "uintptr_t" | "size_t")
            }
            _ => norm_e == cast_ty,
        }
    };
    let bytes = stmt.as_bytes();
    let mut out = String::with_capacity(stmt.len());
    let mut i = 0usize;
    let mut in_q = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if (ch == b'"' || ch == b'\'') && (i == 0 || bytes[i - 1] != b'\\') {
            in_q = !in_q;
            out.push(ch as char);
            i += 1;
            continue;
        }
        if in_q {
            out.push(ch as char);
            i += 1;
            continue;
        }
        // (d) Same-type pointer deref `*(T *)v` -> `*v`, `*(T *)(v + N)` -> `v[N/sizeof(T)]`
        if ch == b'*' {
            let before = out.trim_end();
            let prev_is_val = before
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']');
            let rest = &stmt[i + 1..];
            let ws_after_star = rest.len() - rest.trim_start().len();
            let open_pos = i + 1 + ws_after_star;
            if !prev_is_val
                && bytes.get(open_pos) == Some(&b'(')
                && let Some(close_pos) = find_matching_paren(stmt, open_pos)
            {
                let inside = stmt[open_pos + 1..close_pos].trim();
                if let Some(base) = inside.strip_suffix('*').map(str::trim)
                    && let Some(elem_sz) = match base {
                        "uint8_t" | "int8_t" | "char" => Some(1u64),
                        "uint16_t" | "int16_t" => Some(2u64),
                        "uint32_t" | "int32_t" | "float" => Some(4u64),
                        "uint64_t" | "int64_t" | "double" => Some(8u64),
                        _ => None,
                    }
                {
                    let after_cast = &stmt[close_pos + 1..];
                    let ws2 = after_cast.len() - after_cast.trim_start().len();
                    let id_start = close_pos + 1 + ws2;
                    let target_ptr = format!("{base} *");
                    let target_const = format!("const {base} *");
                    if id_start < bytes.len()
                        && (bytes[id_start].is_ascii_alphabetic() || bytes[id_start] == b'_')
                    {
                        let mut id_end = id_start + 1;
                        while id_end < bytes.len()
                            && (bytes[id_end].is_ascii_alphanumeric() || bytes[id_end] == b'_')
                        {
                            id_end += 1;
                        }
                        let ident = &stmt[id_start..id_end];
                        let after_id = stmt[id_end..].trim_start();
                        if !after_id.starts_with(['+', '-', '[', '(', '*', '/', '%', '.'])
                            && !after_id.starts_with("->")
                            && var_c_types.get(ident).is_some_and(|t| {
                                let nt = normalize_c_type(t);
                                nt == target_ptr || nt == target_const
                            })
                        {
                            out.push('*');
                            out.push_str(ident);
                            i = id_end;
                            continue;
                        }
                    } else if bytes.get(id_start) == Some(&b'(')
                        && let Some(p_end) = find_matching_paren(stmt, id_start)
                    {
                        let inner = strip_outer_parens(stmt[id_start + 1..p_end].trim()).trim();
                        if let Some((b_raw, off_raw, is_neg)) = inner
                            .split_once(" + ")
                            .map(|(b, o)| (b, o, false))
                            .or_else(|| inner.split_once(" - ").map(|(b, o)| (b, o, true)))
                            && is_simple_c_atom_ssa(b_raw.trim())
                            && let Some(off) = parse_c_int(off_raw.trim())
                            && off >= 0
                            && (off as u64).is_multiple_of(elem_sz)
                            && var_c_types.get(b_raw.trim()).is_some_and(|t| {
                                let nt = normalize_c_type(t);
                                nt == target_ptr || nt == target_const
                            })
                        {
                            let idx = (off as u64) / elem_sz;
                            if idx == 0 {
                                out.push('*');
                                out.push_str(b_raw.trim());
                            } else if is_neg {
                                out.push_str(&format!("{}[-{idx}]", b_raw.trim()));
                            } else {
                                out.push_str(&format!("{}[{idx}]", b_raw.trim()));
                            }
                            i = p_end + 1;
                            continue;
                        }
                    }
                }
            }
        }
        // (a) `(unsigned __int128)(uint64_t)` -> `(unsigned __int128)`
        const U128_U64: &str = "(unsigned __int128)(uint64_t)";
        if stmt[i..].starts_with(U128_U64) {
            let after_u64 = &stmt[i + U128_U64.len()..];
            let ws = after_u64.len() - after_u64.trim_start().len();
            let arg_pos = i + U128_U64.len() + ws;
            let op_text = if bytes.get(arg_pos) == Some(&b'(')
                && let Some(op_end) = find_matching_paren(stmt, arg_pos)
            {
                let after_op = stmt[op_end + 1..].trim_start();
                (!after_op.starts_with(['(', '['])).then(|| stmt[arg_pos + 1..op_end].trim())
            } else if bytes
                .get(arg_pos)
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
            {
                let mut e = arg_pos + 1;
                while e < bytes.len() && (bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_') {
                    e += 1;
                }
                let after_op = stmt[e..].trim_start();
                (!after_op.starts_with(['(', '[', '.']) && !after_op.starts_with("->"))
                    .then(|| &stmt[arg_pos..e])
            } else {
                None
            };
            if let Some(inner) = op_text
                && (inner.starts_with("*(uint64_t *)")
                    || expr_c_type_with_fields(inner, var_c_types, field_types)
                        .as_deref()
                        .is_some_and(|t| {
                            matches!(
                                normalize_c_type(t).as_str(),
                                "uint64_t" | "uintptr_t" | "size_t"
                            )
                        }))
            {
                out.push_str("(unsigned __int128)");
                i += U128_U64.len();
                continue;
            }
        }
        // (b) & (c) `(T)` identity or double-widening cast
        if ch == b'('
            && !out.chars().next_back().is_some_and(|c| {
                c.is_ascii_alphanumeric()
                    || c == '_'
                    || c == '.'
                    || c == '>'
                    || c == ')'
                    || c == ']'
            })
            && let Some(close_pos) = find_matching_paren(stmt, i)
        {
            let cast_ty = stmt[i + 1..close_pos].trim();
            // Strip redundant `(uint8_t *)` on already-`uint8_t *` identifier (including `x + off`).
            if cast_ty == "uint8_t *" {
                let after = &stmt[close_pos + 1..];
                let ws = after.len() - after.trim_start().len();
                let arg_pos = close_pos + 1 + ws;
                if bytes
                    .get(arg_pos)
                    .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
                {
                    let mut id_end = arg_pos + 1;
                    while id_end < bytes.len()
                        && (bytes[id_end].is_ascii_alphanumeric() || bytes[id_end] == b'_')
                    {
                        id_end += 1;
                    }
                    let id = &stmt[arg_pos..id_end];
                    let after_id = stmt[id_end..].trim_start();
                    if !after_id.starts_with(['(', '[', '.'])
                        && !after_id.starts_with("->")
                        && var_c_types
                            .get(id)
                            .is_some_and(|t| normalize_c_type(t) == "uint8_t *")
                    {
                        out.push_str(id);
                        i = id_end;
                        continue;
                    }
                }
            }
            if matches!(
                cast_ty,
                "uint64_t"
                    | "uintptr_t"
                    | "int64_t"
                    | "uint32_t"
                    | "int32_t"
                    | "uint16_t"
                    | "uint8_t"
            ) {
                let after = &stmt[close_pos + 1..];
                let ws = after.len() - after.trim_start().len();
                let arg_pos = close_pos + 1 + ws;
                if bytes.get(arg_pos) == Some(&b'(')
                    && let Some(op_end) = find_matching_paren(stmt, arg_pos)
                {
                    let inner = stmt[arg_pos + 1..op_end].trim();
                    let after_op = stmt[op_end + 1..].trim_start();
                    let no_postfix = !after_op.starts_with(['(', '[', '.'])
                        && !after_op.starts_with("->")
                        && !after_op.starts_with("++")
                        && !after_op.starts_with("--");
                    // (c) outer (uint64_t|uintptr_t|uint32_t) over ((uint8_t|uint16_t|uint32_t)...)
                    if no_postfix
                        && matches!(cast_ty, "uint64_t" | "uintptr_t" | "uint32_t")
                        && !after_op.starts_with(['<', '>', '*', '/', '%'])
                        && let Some((in_ty, _)) = split_whole_scalar_cast(inner)
                        && matches!(in_ty, "uint8_t" | "uint16_t" | "uint32_t")
                        && ((matches!(cast_ty, "uint64_t" | "uintptr_t") && in_ty != "uint64_t")
                            || (cast_ty == "uint32_t" && in_ty != "uint32_t"))
                    {
                        let elided_inner =
                            elide_identity_scalar_casts(inner, var_c_types, field_types);
                        if is_simple_c_atom_ssa(&elided_inner) {
                            out.push_str(&elided_inner);
                        } else {
                            out.push('(');
                            out.push_str(&elided_inner);
                            out.push(')');
                        }
                        i = op_end + 1;
                        continue;
                    }
                    // (c2) Strip redundant inner `(uint64_t)`/`(int64_t)` on integer vars inside `(int32_t|uint32_t)(...)`.
                    if no_postfix
                        && matches!(cast_ty, "int32_t" | "uint32_t")
                        && (inner.contains("(uint64_t)") || inner.contains("(int64_t)"))
                    {
                        let mut stripped = inner.to_owned();
                        for pfx in ["(uint64_t)", "(int64_t)"] {
                            let mut pos = 0usize;
                            while let Some(rel) = stripped[pos..].find(pfx) {
                                let at = pos + rel;
                                let after_p = &stripped[at + pfx.len()..];
                                let ws_p = after_p.len() - after_p.trim_start().len();
                                let id_s = at + pfx.len() + ws_p;
                                let sb = stripped.as_bytes();
                                if sb
                                    .get(id_s)
                                    .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
                                {
                                    let mut id_e = id_s + 1;
                                    while id_e < sb.len()
                                        && (sb[id_e].is_ascii_alphanumeric() || sb[id_e] == b'_')
                                    {
                                        id_e += 1;
                                    }
                                    let vname = &stripped[id_s..id_e];
                                    let vlen = vname.len();
                                    let rest_v = stripped[id_e..].trim_start();
                                    if !rest_v.starts_with(['(', '[', '.'])
                                        && !rest_v.starts_with("->")
                                        && var_c_types.get(vname).is_some_and(|vt| {
                                            scalar_c_int_bits(vt).is_some()
                                                && !is_pointer_c_type(vt)
                                        })
                                    {
                                        stripped.replace_range(at..id_s, "");
                                        pos = at + vlen;
                                        continue;
                                    }
                                }
                                pos = at + pfx.len();
                            }
                        }
                        if stripped != inner {
                            out.push('(');
                            out.push_str(cast_ty);
                            out.push_str(")(");
                            out.push_str(&stripped);
                            out.push(')');
                            i = op_end + 1;
                            continue;
                        }
                    }
                    // (b) identity `(T)(expr)`
                    if no_postfix
                        && !inner.is_empty()
                        && !inner.starts_with('-')
                        && matches_exact_scalar_type(cast_ty, inner)
                    {
                        if is_simple_c_atom_ssa(inner) {
                            out.push_str(inner);
                        } else {
                            out.push_str(&stmt[arg_pos..=op_end]);
                        }
                        i = op_end + 1;
                        continue;
                    }
                    // (b2) elide `(int32_t)(expr)` / `(uint32_t)(expr)` when every atom is exact matching 32-bit or safe lit.
                    if no_postfix
                        && matches!(cast_ty, "int32_t" | "uint32_t")
                        && !inner.contains(['/', '<', '>', '?', ':', ',', '='])
                        && inner.contains(['+', '-', '*', '&', '|', '^'])
                    {
                        let ib = inner.as_bytes();
                        let mut k = 0usize;
                        let mut ok = true;
                        let mut saw_var = false;
                        while k < ib.len() && ok {
                            let c = ib[k];
                            if c.is_ascii_alphabetic() || c == b'_' {
                                let s0 = k;
                                k += 1;
                                while k < ib.len()
                                    && (ib[k].is_ascii_alphanumeric() || ib[k] == b'_')
                                {
                                    k += 1;
                                }
                                let tok = &inner[s0..k];
                                let prev = inner[..s0].trim_end();
                                let next = inner[k..].trim_start();
                                if prev.ends_with('.')
                                    || prev.ends_with("->")
                                    || next.starts_with(['(', '[', '.'])
                                    || next.starts_with("->")
                                {
                                    ok = false;
                                } else if let Some(vt) = var_c_types.get(tok) {
                                    ok = normalize_c_type(vt) == cast_ty;
                                    saw_var = true;
                                } else {
                                    ok = false;
                                }
                            } else if c.is_ascii_digit() {
                                let s0 = k;
                                k += 1;
                                while k < ib.len()
                                    && (ib[k].is_ascii_hexdigit()
                                        || matches!(ib[k], b'x' | b'X' | b'u' | b'U' | b'l' | b'L'))
                                {
                                    k += 1;
                                }
                                let lim = if cast_ty == "int32_t" {
                                    0x7FFF_FFFF
                                } else {
                                    0xFFFF_FFFF
                                };
                                ok = parse_c_int(&inner[s0..k]).is_some_and(|v| v >= 0 && v <= lim);
                            } else {
                                k += 1;
                            }
                        }
                        if ok && saw_var {
                            out.push_str(&stmt[arg_pos..=op_end]);
                            i = op_end + 1;
                            continue;
                        }
                    }
                } else if bytes
                    .get(arg_pos)
                    .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
                {
                    let mut id_end = arg_pos + 1;
                    while id_end < bytes.len()
                        && (bytes[id_end].is_ascii_alphanumeric() || bytes[id_end] == b'_')
                    {
                        id_end += 1;
                    }
                    let id = &stmt[arg_pos..id_end];
                    let after_id = stmt[id_end..].trim_start();
                    let no_postfix = !after_id.starts_with(['(', '[', '.'])
                        && !after_id.starts_with("->")
                        && !after_id.starts_with("++")
                        && !after_id.starts_with("--");
                    if no_postfix && matches_exact_scalar_type(cast_ty, id) {
                        out.push_str(id);
                        i = id_end;
                        continue;
                    }
                    // Sign-neutral zero / small-constant equality comparison cast elision.
                    if no_postfix
                        && matches!(
                            cast_ty,
                            "uint8_t"
                                | "uint16_t"
                                | "uint32_t"
                                | "int32_t"
                                | "uint64_t"
                                | "int64_t"
                        )
                        && let Some(vt) = var_c_types.get(id)
                        && !is_pointer_c_type(vt)
                        && let Some((vbits, vsigned)) = scalar_c_int_bits(vt)
                        && let Some(after_cmp) = after_id
                            .strip_prefix("==")
                            .or_else(|| after_id.strip_prefix("!="))
                    {
                        let rhs_tok = after_cmp
                            .trim_start()
                            .split([' ', ')', ';', ',', '&', '|'])
                            .next()
                            .unwrap_or("");
                        if let Some(rv) = parse_c_int(rhs_tok) {
                            let zero_ok = rv == 0
                                && ((cast_ty == "uint8_t" && vbits <= 8)
                                    || (cast_ty == "uint16_t" && vbits <= 16)
                                    || (matches!(cast_ty, "uint32_t" | "int32_t") && vbits <= 32)
                                    || (matches!(cast_ty, "uint64_t" | "int64_t") && vbits <= 64));
                            let small_eq_ok = (0..=0x7FFF_FFFF).contains(&rv)
                                && matches!(cast_ty, "uint32_t" | "int32_t")
                                && (vbits == 32 || (vbits < 32 && !vsigned));
                            if zero_ok || small_eq_ok {
                                out.push_str(id);
                                i = id_end;
                                continue;
                            }
                        }
                    }
                    // Sign-neutral bitwise mask elision on 32-bit locals (`&`, `|`, `^` with non-negative 32-bit const).
                    if no_postfix
                        && matches!(cast_ty, "uint32_t" | "int32_t")
                        && let Some(vt) = var_c_types.get(id)
                        && !is_pointer_c_type(vt)
                        && scalar_c_int_bits(vt).is_some_and(|(vb, _)| vb == 32)
                        && let Some(after_bw) = after_id
                            .strip_prefix('&')
                            .filter(|s| !s.starts_with('&'))
                            .or_else(|| after_id.strip_prefix('|').filter(|s| !s.starts_with('|')))
                            .or_else(|| after_id.strip_prefix('^'))
                    {
                        let m_tok = after_bw
                            .trim_start()
                            .split([' ', ')', ';', ','])
                            .next()
                            .unwrap_or("");
                        if parse_c_int(m_tok).is_some_and(|mv| (0..=0xFFFF_FFFF).contains(&mv)) {
                            out.push_str(id);
                            i = id_end;
                            continue;
                        }
                    }
                    // Bit-exact shift-and-mask elision: `(uint32_t|uint64_t)v >> k` & `2^w - 1`.
                    if no_postfix
                        && matches!(cast_ty, "uint32_t" | "uint64_t")
                        && let Some(vt) = var_c_types.get(id)
                        && !is_pointer_c_type(vt)
                        && let Some((vbits, _)) = scalar_c_int_bits(vt)
                        && ((cast_ty == "uint32_t" && vbits >= 32)
                            || (cast_ty == "uint64_t" && vbits == 64))
                        && let Some(after_sh) = after_id.strip_prefix(">>")
                    {
                        let sh_tok = after_sh
                            .trim_start()
                            .split([' ', ')', ';', ','])
                            .next()
                            .unwrap_or("");
                        let lim_w = if cast_ty == "uint32_t" { 32u32 } else { 64u32 };
                        if let Some(sh_k) = parse_c_int(sh_tok)
                            && sh_k >= 0
                            && (sh_k as u32) < lim_w
                        {
                            let after_k = after_sh.trim_start()[sh_tok.len()..].trim_start();
                            let after_k =
                                after_k.strip_prefix(')').map_or(after_k, str::trim_start);
                            if let Some(after_amp) =
                                after_k.strip_prefix('&').filter(|s| !s.starts_with('&'))
                            {
                                let m_tok = after_amp
                                    .trim_start()
                                    .split([' ', ')', ';', ','])
                                    .next()
                                    .unwrap_or("");
                                if let Some(mv) = parse_c_int(m_tok)
                                    && mv > 0
                                {
                                    let mu = mv as u64;
                                    if (mu & (mu + 1)) == 0
                                        && (sh_k as u32).saturating_add(mu.count_ones()) <= lim_w
                                    {
                                        out.push_str(id);
                                        i = id_end;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    // Bit-exact usual-arithmetic-conversion comparison elision: `lhs op (uint32_t|uint64_t|int32_t)v`.
                    if no_postfix
                        && matches!(cast_ty, "uint32_t" | "uint64_t" | "int32_t")
                        && let Some(vt) = var_c_types.get(id)
                        && !is_pointer_c_type(vt)
                        && let Some((vbits, vsigned)) = scalar_c_int_bits(vt)
                    {
                        let bt = out.trim_end();
                        let cmp_op = ["==", "!=", "<=", ">=", "<", ">"]
                            .iter()
                            .find(|op| bt.ends_with(**op));
                        let v_ok = (cast_ty == "uint32_t" && vbits == 32)
                            || (cast_ty == "uint64_t" && vbits == 64)
                            || (cast_ty == "int32_t"
                                && cmp_op.is_some_and(|op| matches!(*op, "==" | "!="))
                                && (vbits < 32 || (vbits == 32 && vsigned)));
                        if v_ok && let Some(op) = cmp_op {
                            let lhs_side = bt[..bt.len() - op.len()].trim_end();
                            let lhs_atom = lhs_side
                                .rsplit(|c: char| {
                                    !(c.is_ascii_alphanumeric()
                                        || matches!(c, '_' | '.' | '-' | '>'))
                                })
                                .next()
                                .unwrap_or("");
                            if expr_c_type_with_fields(lhs_atom, var_c_types, field_types)
                                .is_some_and(|lt| normalize_c_type(&lt) == cast_ty)
                            {
                                out.push_str(id);
                                i = id_end;
                                continue;
                            }
                        }
                    }
                    // Elide `(uintptr_t)p` in `q == (uintptr_t)p` when both are compatible pointers.
                    if no_postfix
                        && cast_ty == "uintptr_t"
                        && var_c_types
                            .get(id)
                            .is_some_and(|t| is_pointer_c_type(t) && !t.contains("(*)"))
                    {
                        let bt = out.trim_end();
                        if let Some(lhs_cmp) = bt
                            .strip_suffix("==")
                            .or_else(|| bt.strip_suffix("!="))
                            .map(str::trim_end)
                        {
                            let lhs_tok = lhs_cmp
                                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                .next()
                                .unwrap_or("");
                            if let (Some(lt), Some(rt)) =
                                (var_c_types.get(lhs_tok), var_c_types.get(id))
                                && is_pointer_c_type(lt)
                                && !lt.contains("(*)")
                                && (lt.trim() == "void *"
                                    || rt.trim() == "void *"
                                    || normalize_c_type(lt) == normalize_c_type(rt))
                            {
                                out.push_str(id);
                                i = id_end;
                                continue;
                            }
                        }
                    }
                    if after_id.starts_with("->") {
                        let mut m_end = id_end + 2;
                        while m_end < bytes.len()
                            && (bytes[m_end].is_ascii_alphanumeric() || bytes[m_end] == b'_')
                        {
                            m_end += 1;
                        }
                        let member = &stmt[arg_pos..m_end];
                        let after_m = stmt[m_end..].trim_start();
                        let no_m_postfix = !after_m.starts_with(['(', '[', '.'])
                            && !after_m.starts_with("->")
                            && !after_m.starts_with("++")
                            && !after_m.starts_with("--");
                        if no_m_postfix && matches_exact_scalar_type(cast_ty, member) {
                            out.push_str(member);
                            i = m_end;
                            continue;
                        }
                    }
                } else if bytes.get(arg_pos).is_some_and(|&b| b.is_ascii_digit())
                    && matches!(cast_ty, "uint64_t" | "uint32_t" | "int32_t" | "int64_t")
                {
                    let mut n_end = arg_pos + 1;
                    while n_end < bytes.len()
                        && (bytes[n_end].is_ascii_hexdigit()
                            || matches!(bytes[n_end], b'x' | b'X' | b'u' | b'U' | b'l' | b'L'))
                    {
                        n_end += 1;
                    }
                    let lit = &stmt[arg_pos..n_end];
                    let after_lit = stmt[n_end..].trim_start();
                    if let Some(val) = parse_c_int(lit).filter(|v| (0..=0xFF).contains(v))
                        && (after_lit.starts_with('&')
                            || after_lit.starts_with('|')
                            || after_lit.starts_with("==")
                            || after_lit.starts_with("!="))
                        && !after_lit.starts_with("&&")
                        && !after_lit.starts_with("||")
                    {
                        let _ = val;
                        out.push_str(lit);
                        i = n_end;
                        continue;
                    }
                }
            } else if cast_ty.ends_with('*')
                && !cast_ty.contains(['(', ')', '[', ']', ','])
                && !cast_ty.starts_with('*')
            {
                // (e) Pointer-load cast fusion:
                // `(T *)(*(uint64_t *)atom)` / `(T *)*(uint64_t *)atom` -> `*(T **)atom`.
                let after = &stmt[close_pos + 1..];
                let ws = after.len() - after.trim_start().len();
                let arg_pos = close_pos + 1 + ws;
                let deref_prefix_len = |s: &str| -> Option<usize> {
                    if s.starts_with("*(uint64_t *)") {
                        Some("*(uint64_t *)".len())
                    } else if s.starts_with("*(uintptr_t *)") {
                        Some("*(uintptr_t *)".len())
                    } else {
                        None
                    }
                };
                if bytes.get(arg_pos) == Some(&b'(')
                    && let Some(op_end) = find_matching_paren(stmt, arg_pos)
                {
                    let after_op = stmt[op_end + 1..].trim_start();
                    let no_postfix = !after_op.starts_with(['(', '[', '.'])
                        && !after_op.starts_with("->")
                        && !after_op.starts_with("++")
                        && !after_op.starts_with("--");
                    let inner_slice = &stmt[arg_pos + 1..op_end];
                    let in_ws = inner_slice.len() - inner_slice.trim_start().len();
                    let pfx_start = arg_pos + 1 + in_ws;
                    // Fold `(T *)((uint8_t *)s + 0xOFF)` -> `&s->field_OFF` when struct field matches.
                    if no_postfix
                        && let Some(inner_clean) = inner_slice.trim().strip_prefix("(uint8_t *)")
                        && let Some((base_raw, off_raw)) = inner_clean.split_once(" + ")
                        && let Some(off_val) = parse_c_int(off_raw.trim())
                        && off_val >= 0
                        && is_simple_c_atom_ssa(base_raw.trim())
                        && let Some(bty) = var_c_types.get(base_raw.trim())
                        && let Some(sname) = bty
                            .trim()
                            .strip_prefix("struct ")
                            .and_then(|s| s.strip_suffix('*'))
                            .map(str::trim)
                    {
                        let fname = format!("field_{:x}", off_val as u64);
                        if let Some(fty) = field_types.get(&(sname.to_owned(), fname.clone())) {
                            let expected_ptr = normalize_c_type(&format!("{fty} *"));
                            if normalize_c_type(cast_ty) == expected_ptr || cast_ty == "void *" {
                                out.push('&');
                                out.push_str(base_raw.trim());
                                out.push_str("->");
                                out.push_str(&fname);
                                i = op_end + 1;
                                continue;
                            }
                        }
                    }
                    if no_postfix
                        && let Some(plen) = deref_prefix_len(&stmt[pfx_start..op_end])
                        && let Some(atom_end) =
                            parse_ptr_load_atom(stmt, bytes, pfx_start + plen, op_end)
                        && stmt[atom_end..op_end].trim().is_empty()
                    {
                        let atom_txt = stmt[pfx_start + plen..atom_end].trim();
                        let elided_atom =
                            elide_identity_scalar_casts(atom_txt, var_c_types, field_types);
                        out.push_str("*(");
                        out.push_str(cast_ty);
                        out.push_str("*)");
                        out.push_str(&elided_atom);
                        i = op_end + 1;
                        continue;
                    }
                } else if let Some(plen) = deref_prefix_len(&stmt[arg_pos..])
                    && let Some(atom_end) =
                        parse_ptr_load_atom(stmt, bytes, arg_pos + plen, bytes.len())
                {
                    let after_atom = stmt[atom_end..].trim_start();
                    let no_postfix = !after_atom.starts_with(['(', '[', '.'])
                        && !after_atom.starts_with("->")
                        && !after_atom.starts_with("++")
                        && !after_atom.starts_with("--");
                    if no_postfix {
                        let atom_txt = stmt[arg_pos + plen..atom_end].trim();
                        let elided_atom =
                            elide_identity_scalar_casts(atom_txt, var_c_types, field_types);
                        out.push_str("*(");
                        out.push_str(cast_ty);
                        out.push_str("*)");
                        out.push_str(&elided_atom);
                        i = atom_end;
                        continue;
                    }
                }
            }
        }
        out.push(ch as char);
        i += 1;
    }
    // Assignment-level implicit conversion elision (`lhs = (T *)(rhs);` / `lhs = (C)(rhs);`).
    if let Some((lhs, rhs_semi)) = split_top_level_assign(out.trim()) {
        let lhs_t = lhs.trim();
        let has_semi = out.trim_end().ends_with(';');
        let rhs_raw = rhs_semi.trim().trim_end_matches(';').trim();
        let rhs_unw = strip_outer_parens(rhs_raw).trim();
        let lhs_ty = expr_c_type_with_fields(lhs_t, var_c_types, field_types).or_else(|| {
            lhs_t
                .strip_prefix("*(")
                .and_then(|s| s.split_once(" *)").map(|(t, _)| t.trim().to_owned()))
        });
        if let Some(lty) = lhs_ty {
            let nlty = normalize_c_type(&lty);
            let semi = if has_semi { ";" } else { "" };
            if is_pointer_c_type(&nlty) && !nlty.starts_with("const ") && !nlty.contains("(*)") {
                if let Some(inner_clean) = rhs_unw.strip_prefix("(uint8_t *)")
                    && let Some((base_raw, off_raw)) = inner_clean.split_once(" + ")
                    && let Some(off_val) = parse_c_int(off_raw.trim())
                    && off_val >= 0
                    && is_simple_c_atom_ssa(base_raw.trim())
                    && let Some(bty) = var_c_types.get(base_raw.trim())
                    && let Some(sname) = bty
                        .trim()
                        .strip_prefix("struct ")
                        .and_then(|s| s.strip_suffix('*'))
                        .map(str::trim)
                {
                    let fname = format!("field_{:x}", off_val as u64);
                    if let Some(fty) = field_types.get(&(sname.to_owned(), fname.clone())) {
                        let expected_ptr = normalize_c_type(&format!("{fty} *"));
                        if nlty == expected_ptr || nlty == "void *" {
                            return format!("{lhs_t} = &{}->{fname}{semi}", base_raw.trim());
                        }
                    }
                }
                if let Some((cty, inner_raw)) = split_whole_scalar_cast(rhs_unw)
                    && is_pointer_c_type(cty)
                    && !cty.starts_with("const ")
                    && !cty.contains("(*)")
                {
                    let inner = strip_outer_parens(inner_raw).trim();
                    let ity = expr_c_type_with_fields(inner, var_c_types, field_types);
                    let compat = is_zero_literal(inner)
                        || ity.as_deref().is_some_and(|t| {
                            let nt = normalize_c_type(t);
                            nt == "void *"
                                || (nt == nlty && normalize_c_type(cty) == nlty)
                                || (nlty == "void *"
                                    && is_pointer_c_type(&nt)
                                    && !nt.starts_with("const ")
                                    && !nt.contains("(*)"))
                        });
                    if compat {
                        return format!("{lhs_t} = {inner}{semi}");
                    }
                }
            } else if scalar_c_int_bits(&nlty).is_some() {
                let simp = simplify_redundant_assign_rhs(rhs_raw, &nlty, var_c_types, field_types);
                if simp != rhs_raw {
                    return format!("{lhs_t} = {simp}{semi}");
                }
            }
        }
    }
    // Collapse bit-exact InsertBits `(X & ~0xFFULL) | (X & 1)` -> `(X & ~0xFEULL)`.
    for (pat_l, pat_m) in [
        ("((uint64_t)", " & ~0xFFULL) | (uintptr_t)("),
        ("(", " & ~0xFFULL) | "),
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(pat_l) {
            let pos = search_from + rel;
            search_from = pos + pat_l.len();
            let Some(mid_rel) = out[pos + pat_l.len()..].find(pat_m) else {
                break;
            };
            let v1 = out[pos + pat_l.len()..pos + pat_l.len() + mid_rel].trim();
            let rhs_start = pos + pat_l.len() + mid_rel + pat_m.len();
            let tail = &out[rhs_start..];
            let had_open = tail.starts_with('(');
            let tail_clean = if had_open { &tail[1..] } else { tail };
            if is_simple_c_atom_ssa(v1)
                && let Some(after_v2_raw) = tail_clean.strip_prefix(v1)
            {
                let after_v2_ws = after_v2_raw.trim_start();
                let (after_v2, closed_around_v2) = if had_open && after_v2_ws.starts_with(')') {
                    (after_v2_ws[1..].trim_start(), true)
                } else {
                    (after_v2_ws, false)
                };
                if let Some(after_and_raw) = after_v2.strip_prefix("& 1") {
                    if after_and_raw
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    {
                        continue;
                    }
                    let need_close = usize::from(pat_m.ends_with('('))
                        + usize::from(had_open && !closed_around_v2);
                    let mut after_and = after_and_raw;
                    let mut ok = true;
                    for _ in 0..need_close {
                        if let Some(rest) = after_and.trim_start().strip_prefix(')') {
                            after_and = rest;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    let is_ptr_p = pat_l.contains("uint64_t");
                    let repl = if is_ptr_p {
                        format!("((uint64_t){v1} & ~0xFEULL)")
                    } else {
                        format!("({v1} & ~0xFEULL)")
                    };
                    let consumed_end = out.len() - after_and.len();
                    let new_out = format!("{}{repl}{}", &out[..pos], &out[consumed_end..]);
                    out = new_out;
                    search_from = pos + repl.len();
                }
            }
        }
    }
    out
}

pub(super) fn cast_ptr_to_uintptr_with_fields(
    expr: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = strip_outer_parens(expr).trim();
    let is_addr_of = trimmed.starts_with('&') && !trimmed.starts_with("&&");
    if is_addr_of
        || expr_c_type_with_fields(trimmed, var_c_types, field_types)
            .as_deref()
            .is_some_and(is_pointer_c_type)
    {
        if trimmed.starts_with("(uintptr_t)") || trimmed.starts_with("(uint64_t)") {
            return trimmed.to_owned();
        }
        format!("(uintptr_t)({})", wrap_cast_atom_ssa(trimmed))
    } else {
        expr.trim().to_owned()
    }
}

pub(crate) fn fuse_pointer_store_cast(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let t = stmt.trim();
    let Some((lhs, rhs_raw)) = split_top_level_assign(t) else {
        return stmt.to_owned();
    };
    let rhs = rhs_raw.trim();
    let lhs_t = lhs.trim();
    let Some(lhs_addr) = lhs_t
        .strip_prefix("*(uint64_t *)")
        .or_else(|| lhs_t.strip_prefix("*(uintptr_t *)"))
        .map(str::trim)
    else {
        return stmt.to_owned();
    };
    if lhs_addr.is_empty() {
        return stmt.to_owned();
    }
    let Some((cast_ty, rhs_rest)) = split_whole_scalar_cast(rhs) else {
        return stmt.to_owned();
    };
    if cast_ty != "uintptr_t" {
        return stmt.to_owned();
    }
    let inner = strip_outer_parens(rhs_rest.trim()).trim();
    if inner.is_empty() {
        return stmt.to_owned();
    }
    // Reject top-level comma expressions inside `(uintptr_t)(a, b)`.
    let mut depth = 0usize;
    let mut in_q = false;
    let ibytes = inner.as_bytes();
    for (idx, &b) in ibytes.iter().enumerate() {
        if (b == b'"' || b == b'\'') && (idx == 0 || ibytes[idx - 1] != b'\\') {
            in_q = !in_q;
        } else if !in_q {
            match b {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return stmt.to_owned(),
                _ => {}
            }
        }
    }
    let Some(ty) = expr_c_type_with_fields(inner, var_c_types, field_types) else {
        return stmt.to_owned();
    };
    if is_pointer_c_type(&ty) && !ty.contains(['(', '[', ',']) && !ty.contains("__addr__") {
        let norm = normalize_c_type(&ty);
        if norm.ends_with('*') {
            return format!("*({norm}*){lhs_addr} = {inner};");
        }
    }
    stmt.to_owned()
}

fn is_void_ptr_call_expr(expr: &str, void_ptr_externs: &BTreeSet<String>) -> bool {
    let inner = strip_outer_parens(expr).trim();
    let Some(open) = inner.find('(') else {
        return false;
    };
    let callee = inner[..open].trim();
    if callee.is_empty()
        || !callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    if !inner.ends_with(')') {
        return false;
    }
    let mut depth = 0usize;
    let mut in_q: Option<u8> = None;
    let bytes = inner.as_bytes();
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 && i + 1 != bytes.len() {
                return false;
            }
        }
        i += 1;
    }
    const BASE_VOID_PTR_FNS: &[&str] = &[
        "malloc",
        "calloc",
        "realloc",
        "aligned_alloc",
        "memcpy",
        "memmove",
        "memset",
        "memchr",
        "bsearch",
        "HeapAlloc",
        "HeapReAlloc",
        "VirtualAlloc",
        "LocalAlloc",
    ];
    BASE_VOID_PTR_FNS.contains(&callee)
        || void_ptr_externs.contains(callee)
        || default_type_library()
            .get_function_with_builtins(callee)
            .is_some_and(|sig| matches!(sig.return_type.as_ref(), TypeKind::Pointer(_)))
}

fn harmonize_ternary_arms(
    cond: &str,
    t_arm: &str,
    f_arm: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> Option<String> {
    let t_ty = expr_c_type_with_fields(t_arm, var_c_types, field_types);
    let f_ty = expr_c_type_with_fields(f_arm, var_c_types, field_types);
    let t_ptr = t_ty.as_deref().is_some_and(is_pointer_c_type);
    let f_ptr = f_ty.as_deref().is_some_and(is_pointer_c_type);
    if t_ptr != f_ptr && !(t_ptr && is_zero_literal(f_arm)) && !(f_ptr && is_zero_literal(t_arm)) {
        let t_co = if t_ptr {
            cast_ptr_to_uintptr_with_fields(t_arm, var_c_types, field_types)
        } else {
            t_arm.to_owned()
        };
        let f_co = if f_ptr {
            cast_ptr_to_uintptr_with_fields(f_arm, var_c_types, field_types)
        } else {
            f_arm.to_owned()
        };
        if t_co != t_arm || f_co != f_arm {
            return Some(format!("{cond} ? {t_co} : {f_co}"));
        }
        return None;
    }
    if t_ptr
        && f_ptr
        && t_ty.as_deref().map(normalize_c_type) != f_ty.as_deref().map(normalize_c_type)
        && !is_zero_literal(t_arm)
        && !is_zero_literal(f_arm)
    {
        let strip_byte_str = |s: &str| -> Option<String> {
            let (cty, inner) = split_whole_ptr_cast(s.trim())?;
            let inn = strip_outer_parens(inner).trim();
            (matches!(
                cty.trim(),
                "int8_t *" | "uint8_t *" | "const int8_t *" | "const uint8_t *"
            ) && inn.starts_with('"')
                && inn.ends_with('"'))
            .then(|| inn.to_owned())
        };
        let t_char = t_ty
            .as_deref()
            .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
        let f_char = f_ty
            .as_deref()
            .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
        let (t_co, f_co) = if t_char && let Some(s) = strip_byte_str(f_arm) {
            (t_arm.to_owned(), s)
        } else if f_char && let Some(s) = strip_byte_str(t_arm) {
            (s, f_arm.to_owned())
        } else {
            (
                coerce_for_target_with_fields(t_arm, "void *", var_c_types, field_types),
                coerce_for_target_with_fields(f_arm, "void *", var_c_types, field_types),
            )
        };
        if t_co != t_arm || f_co != f_arm {
            return Some(format!("{cond} ? {t_co} : {f_co}"));
        }
    }
    None
}

fn reconcile_nested_ternaries_inner(
    s: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    if !s.contains('?') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push_str(&s[i..]);
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&s[start..i]);
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&s[start..i]);
            continue;
        }
        if b == b'(' {
            let mut depth = 1usize;
            let mut in_q: Option<u8> = None;
            let mut k = i + 1;
            let mut close = None;
            while k < bytes.len() {
                let c = bytes[k];
                if let Some(q) = in_q {
                    if c == b'\\' && k + 1 < bytes.len() {
                        k += 2;
                        continue;
                    }
                    if c == q {
                        in_q = None;
                    }
                    k += 1;
                    continue;
                }
                if c == b'"' || c == b'\'' {
                    in_q = Some(c);
                } else if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                k += 1;
            }
            if let Some(ci) = close {
                let inner = &s[i + 1..ci];
                if inner.contains('?') {
                    let rec_inner =
                        reconcile_nested_ternaries_inner(inner, var_c_types, field_types);
                    let final_inner = if let Some((cond, t_arm, f_arm)) =
                        split_top_level_ternary_exact(&rec_inner)
                        && let Some(fixed) =
                            harmonize_ternary_arms(cond, t_arm, f_arm, var_c_types, field_types)
                    {
                        fixed
                    } else {
                        rec_inner
                    };
                    out.push('(');
                    out.push_str(&final_inner);
                    out.push(')');
                    i = ci + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn split_top_level_ternary_exact(expr: &str) -> Option<(&str, &str, &str)> {
    let bytes = expr.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut q_pos = None;
    let mut nested = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'?' if depth == 0 && q_pos.is_none() => q_pos = Some(i),
            b'?' if depth == 0 => nested += 1,
            b':' if depth == 0 && q_pos.is_some() => {
                if nested == 0 {
                    let q = q_pos?;
                    return Some((
                        expr[..q].trim(),
                        expr[q + 1..i].trim(),
                        expr[i + 1..].trim(),
                    ));
                }
                nested -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn reconcile_nested_ternaries_in_stmt(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed = stmt.trim_start();
    if !stmt.contains('?') || trimmed.starts_with('#') || trimmed.starts_with("extern ") {
        return stmt.to_owned();
    }
    let rec = reconcile_nested_ternaries_inner(stmt, var_c_types, field_types);
    if let Some((lhs, rhs_semi)) = split_top_level_assign(rec.trim()) {
        let rhs_trimmed = rhs_semi.trim();
        let (rhs_expr, has_semi) = match rhs_trimmed.strip_suffix(';') {
            Some(r) => (r.trim(), true),
            None => (rhs_trimmed, false),
        };
        if let Some((cond, t_arm, f_arm)) = split_top_level_ternary_exact(rhs_expr)
            && let Some(fixed) =
                harmonize_ternary_arms(cond, t_arm, f_arm, var_c_types, field_types)
        {
            let ws = &rec[..rec.len() - rec.trim_start().len()];
            let semi = if has_semi { ";" } else { "" };
            return format!("{ws}{lhs} = {fixed}{semi}");
        }
    } else if let Some(rest) = rec.trim().strip_prefix("return ") {
        let (rhs_expr, has_semi) = match rest.trim().strip_suffix(';') {
            Some(r) => (r.trim(), true),
            None => (rest.trim(), false),
        };
        if let Some((cond, t_arm, f_arm)) = split_top_level_ternary_exact(rhs_expr)
            && let Some(fixed) =
                harmonize_ternary_arms(cond, t_arm, f_arm, var_c_types, field_types)
        {
            let ws = &rec[..rec.len() - rec.trim_start().len()];
            let semi = if has_semi { ";" } else { "" };
            return format!("{ws}return {fixed}{semi}");
        }
    }
    rec
}

pub(super) fn coerce_self_recursive_call_args(
    stmt: &str,
    self_fn: &str,
    param_decls: &[(String, String)],
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let trimmed_start = stmt.trim_start();
    if self_fn.is_empty()
        || param_decls.is_empty()
        || !stmt.contains(self_fn)
        || trimmed_start.starts_with('#')
        || trimmed_start.starts_with("extern ")
    {
        return stmt.to_owned();
    }
    let fn_bytes = self_fn.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = stmt.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let bytes = out.as_bytes();
        let mut i = search_from;
        let mut in_q: Option<u8> = None;
        let mut call_open = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if i + fn_bytes.len() <= bytes.len() && &bytes[i..i + fn_bytes.len()] == fn_bytes {
                let prev_ok = i == 0 || !is_ident(bytes[i - 1]);
                let after = i + fn_bytes.len();
                let next_ok = after == bytes.len() || !is_ident(bytes[after]);
                if prev_ok && next_ok {
                    let mut p = i;
                    while p > 0 && bytes[p - 1].is_ascii_whitespace() {
                        p -= 1;
                    }
                    let is_field = p > 0
                        && (bytes[p - 1] == b'.'
                            || (p >= 2 && bytes[p - 2] == b'-' && bytes[p - 1] == b'>'));
                    let rest = &out[after..];
                    let ws_len = rest.len() - rest.trim_start().len();
                    if !is_field && rest[ws_len..].starts_with('(') {
                        call_open = Some(after + ws_len);
                        break;
                    }
                }
            }
            i += 1;
        }
        let Some(oi) = call_open else {
            break;
        };
        let b = out.as_bytes();
        let mut depth = 0usize;
        let mut in_q2: Option<u8> = None;
        let mut close_idx = None;
        let mut commas = Vec::new();
        let mut k = oi;
        while k < b.len() {
            let c = b[k];
            if let Some(q) = in_q2 {
                if c == b'\\' && k + 1 < b.len() {
                    k += 2;
                    continue;
                }
                if c == q {
                    in_q2 = None;
                }
                k += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                in_q2 = Some(c);
            } else if c == b'(' || c == b'[' {
                depth += 1;
            } else if c == b')' || c == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 && c == b')' {
                    close_idx = Some(k);
                    break;
                }
            } else if c == b',' && depth == 1 {
                commas.push(k);
            }
            k += 1;
        }
        let Some(ci) = close_idx else {
            search_from = oi + 1;
            continue;
        };
        let mut spans = Vec::new();
        let mut a_start = oi + 1;
        for cpos in commas {
            spans.push((a_start, cpos));
            a_start = cpos + 1;
        }
        spans.push((a_start, ci));
        let mut new_args: Vec<String> = spans.iter().map(|&(s, e)| out[s..e].to_owned()).collect();
        let mut changed_here = false;
        for (idx, arg_s) in new_args.iter_mut().enumerate() {
            let Some((_, param_ty)) = param_decls.get(idx) else {
                break;
            };
            let trimmed = arg_s.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm_param = normalize_c_type(param_ty);
            let arg_ty = expr_c_type_with_fields(trimmed, var_c_types, field_types)
                .map(|t| normalize_c_type(&t));
            let replacement = if is_pointer_c_type(&norm_param) {
                if is_zero_literal(trimmed) {
                    None
                } else if norm_param == "void *" {
                    if arg_ty.as_deref().is_some_and(is_pointer_c_type) {
                        None
                    } else {
                        Some(coerce_for_target_with_fields(
                            trimmed,
                            "void *",
                            var_c_types,
                            field_types,
                        ))
                    }
                } else if arg_ty.as_deref() == Some(norm_param.as_str())
                    || arg_ty.as_deref() == Some("void *")
                {
                    None
                } else {
                    let coerced = coerce_for_target_with_fields(
                        trimmed,
                        &norm_param,
                        var_c_types,
                        field_types,
                    );
                    if coerced == trimmed {
                        Some(format!("({norm_param}){}", wrap_cast_atom_ssa(trimmed)))
                    } else {
                        Some(coerced)
                    }
                }
            } else if arg_ty.as_deref().is_some_and(is_pointer_or_array_c_type) {
                Some(coerce_for_target_with_fields(
                    trimmed,
                    &norm_param,
                    var_c_types,
                    field_types,
                ))
            } else {
                None
            };
            if let Some(new_arg) = replacement
                && new_arg != trimmed
            {
                *arg_s = new_arg;
                changed_here = true;
            }
        }
        if changed_here {
            let joined = new_args
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let t = s.trim();
                    if idx == 0 {
                        t.to_owned()
                    } else {
                        format!(" {t}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            let mut rebuilt = String::with_capacity(out.len() + 32);
            rebuilt.push_str(&out[..oi + 1]);
            rebuilt.push_str(&joined);
            rebuilt.push_str(&out[ci..]);
            out = rebuilt;
        }
        search_from = oi + 1;
    }
    out
}

fn reconcile_call_arg_ternaries(
    stmt: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    if !stmt.contains('?') {
        return stmt.to_owned();
    }
    let mut out = stmt.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let bytes = out.as_bytes();
        let mut open_idx = None;
        let mut in_q: Option<u8> = None;
        let mut i = search_from;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &out[start..i];
                let rest = out[i..].trim_start();
                if rest.starts_with('(')
                    && !matches!(
                        word,
                        "if" | "while" | "for" | "switch" | "return" | "sizeof"
                    )
                {
                    open_idx = Some(i + (out[i..].len() - rest.len()));
                    break;
                }
                continue;
            }
            i += 1;
        }
        let Some(oi) = open_idx else {
            break;
        };
        let b = out.as_bytes();
        let mut depth = 0usize;
        let mut in_q2: Option<u8> = None;
        let mut close_idx = None;
        let mut commas = Vec::new();
        let mut k = oi;
        while k < b.len() {
            if let Some(q) = in_q2 {
                if b[k] == b'\\' && k + 1 < b.len() {
                    k += 2;
                    continue;
                }
                if b[k] == q {
                    in_q2 = None;
                }
                k += 1;
                continue;
            }
            if b[k] == b'"' || b[k] == b'\'' {
                in_q2 = Some(b[k]);
            } else if b[k] == b'(' || b[k] == b'[' {
                depth += 1;
            } else if b[k] == b')' || b[k] == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 && b[k] == b')' {
                    close_idx = Some(k);
                    break;
                }
            } else if b[k] == b',' && depth == 1 {
                commas.push(k);
            }
            k += 1;
        }
        let Some(ci) = close_idx else {
            search_from = oi + 1;
            continue;
        };
        let mut spans = Vec::new();
        let mut a_start = oi + 1;
        for cpos in commas {
            spans.push((a_start, cpos));
            a_start = cpos + 1;
        }
        spans.push((a_start, ci));
        let mut new_args: Vec<String> = spans.iter().map(|&(s, e)| out[s..e].to_owned()).collect();
        let mut changed_here = false;
        for arg_s in &mut new_args {
            let trimmed = arg_s.trim();
            if let Some((cond, t_arm, f_arm)) = split_top_level_ternary(trimmed) {
                let t_ty = expr_c_type_with_fields(t_arm, var_c_types, field_types);
                let f_ty = expr_c_type_with_fields(f_arm, var_c_types, field_types);
                let t_ptr = t_ty.as_deref().is_some_and(is_pointer_c_type);
                let f_ptr = f_ty.as_deref().is_some_and(is_pointer_c_type);
                if t_ptr != f_ptr
                    && !(t_ptr && is_zero_literal(f_arm))
                    && !(f_ptr && is_zero_literal(t_arm))
                {
                    let t_co =
                        coerce_for_target_with_fields(t_arm, "uintptr_t", var_c_types, field_types);
                    let f_co =
                        coerce_for_target_with_fields(f_arm, "uintptr_t", var_c_types, field_types);
                    *arg_s = format!("{cond} ? {t_co} : {f_co}");
                    changed_here = true;
                } else if t_ptr
                    && f_ptr
                    && t_ty != f_ty
                    && !is_zero_literal(t_arm)
                    && !is_zero_literal(f_arm)
                {
                    let t_co =
                        coerce_for_target_with_fields(t_arm, "void *", var_c_types, field_types);
                    let f_co =
                        coerce_for_target_with_fields(f_arm, "void *", var_c_types, field_types);
                    *arg_s = format!("{cond} ? {t_co} : {f_co}");
                    changed_here = true;
                }
            }
        }
        if changed_here {
            let joined = new_args
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let t = s.trim();
                    if idx == 0 {
                        t.to_owned()
                    } else {
                        format!(" {t}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            let mut rebuilt = String::with_capacity(out.len());
            rebuilt.push_str(&out[..oi + 1]);
            rebuilt.push_str(&joined);
            rebuilt.push_str(&out[ci..]);
            out = rebuilt;
        }
        search_from = oi + 1;
    }
    out
}

pub(super) fn reconcile_stmt_override(
    raw_orig: &str,
    op: Op,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
    void_ptr_externs: &BTreeSet<String>,
) -> Option<String> {
    let raw_void = rewrite_void_ptr_derefs(raw_orig, var_c_types);
    let raw_bw = wrap_ptr_float_bitwise_and_neg(&raw_void, var_c_types, field_types);
    let raw = rewrite_ptr_bit_complement(&raw_bw, var_c_types);
    let (trimmed, trailing_comment) = if let Some(cpos) = raw.find(" //") {
        (raw[..cpos].trim().to_owned(), &raw[cpos..])
    } else {
        (raw.trim().to_owned(), "")
    };
    let mut cur = raw.clone();
    let coerce_target_or_void_ptr = |expr: &str, target_ty: &str| -> String {
        let et = expr.trim();
        let c = coerce_for_target_with_fields(et, target_ty, var_c_types, field_types);
        if c == et
            && !is_pointer_c_type(target_ty)
            && target_ty != "void"
            && !matches!(normalize_c_type(target_ty).as_str(), "float" | "double")
            && is_void_ptr_call_expr(et, void_ptr_externs)
        {
            format!("(uintptr_t)({})", strip_outer_parens(et).trim())
        } else {
            c
        }
    };
    if op == Op::Return && ret_c_type != "void" {
        let zero_ret = match normalize_c_type(ret_c_type).as_str() {
            "float" => "0.0f",
            "double" => "0.0",
            _ => "0",
        };
        if trimmed == "return;" {
            cur = format!("return {zero_ret};{trailing_comment}");
        } else if let Some(prefix) = trimmed.strip_suffix("; return;") {
            cur = format!("{prefix}; return {zero_ret};{trailing_comment}");
        } else if let Some(rest) = trimmed.strip_prefix("return ")
            && let Some(val_s) = rest.strip_suffix(';')
        {
            let coerced = if split_top_level_ternary(strip_outer_parens(val_s.trim())).is_some() {
                reconcile_ternary_rhs(val_s.trim(), ret_c_type, var_c_types, field_types)
                    .unwrap_or_else(|| coerce_target_or_void_ptr(val_s, ret_c_type))
            } else {
                coerce_target_or_void_ptr(val_s, ret_c_type)
            };
            if coerced != val_s.trim() {
                cur = format!("return {coerced};{trailing_comment}");
            }
        }
    } else if op == Op::Return
        && ret_c_type != "void"
        && let Some(rest) = trimmed.strip_prefix("return ")
        && let Some(val_s) = rest.strip_suffix(';')
    {
        let coerced = if split_top_level_ternary(strip_outer_parens(val_s.trim())).is_some() {
            reconcile_ternary_rhs(val_s.trim(), ret_c_type, var_c_types, field_types)
                .unwrap_or_else(|| coerce_target_or_void_ptr(val_s, ret_c_type))
        } else {
            coerce_target_or_void_ptr(val_s, ret_c_type)
        };
        if coerced != val_s.trim() {
            cur = format!("return {coerced};{trailing_comment}");
        }
    } else if let Some((lhs, rhs_semi)) = split_top_level_assign(&trimmed) {
        let rhs = rhs_semi.trim();
        if let Some(star_tgt) = lhs.strip_prefix('*').map(str::trim)
            && is_simple_c_atom_ssa(star_tgt)
            && var_c_types
                .get(star_tgt)
                .is_some_and(|t| !is_pointer_c_type(t) && !t.contains('['))
        {
            cur = format!("*(uint64_t *)({star_tgt}) = {rhs};");
        } else if let Some(lhs_ty) = expr_c_type_with_fields(lhs, var_c_types, field_types) {
            if lhs_ty.contains('[') {
                let cast_rhs =
                    coerce_for_target_with_fields(rhs, "uintptr_t", var_c_types, field_types);
                cur = format!("*(uintptr_t *)({lhs}) = {cast_rhs};");
            } else if lhs_ty.trim().starts_with("struct ")
                && !lhs_ty.contains('*')
                && !expr_c_type_with_fields(rhs, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|rt| rt.trim().starts_with("struct ") && !rt.contains('*'))
            {
                let cast_rhs =
                    coerce_for_target_with_fields(rhs, "uint64_t", var_c_types, field_types);
                cur = format!("*(uint64_t *)&({lhs}) = {cast_rhs};");
            } else {
                let eff_rhs = if let Some((_, inner_tern)) =
                    split_whole_ptr_cast(strip_outer_parens(rhs).trim())
                    && split_top_level_ternary(strip_outer_parens(inner_tern)).is_some()
                {
                    strip_outer_parens(inner_tern).trim()
                } else {
                    rhs
                };
                let coerced = if split_top_level_ternary(strip_outer_parens(eff_rhs)).is_some() {
                    reconcile_ternary_rhs(eff_rhs, &lhs_ty, var_c_types, field_types)
                        .or_else(|| Some(coerce_target_or_void_ptr(eff_rhs, &lhs_ty)))
                } else if (matches!(
                    op,
                    Op::Copy
                        | Op::ZExt
                        | Op::SExt
                        | Op::Trunc
                        | Op::InsertBits
                        | Op::Load
                        | Op::Vector(_)
                        | Op::And
                        | Op::Or
                        | Op::Xor
                        | Op::Shl
                        | Op::LShr
                        | Op::AShr
                ) || (op != Op::IntToFloat
                    && (eff_rhs.contains("double_to_bits(") || eff_rhs.contains("float_to_bits("))))
                    && matches!(normalize_c_type(&lhs_ty).as_str(), "float" | "double")
                {
                    let c = coerce_fp_bits_if_needed(eff_rhs, &lhs_ty, var_c_types, field_types);
                    (c != rhs).then_some(c)
                } else {
                    let c = coerce_target_or_void_ptr(eff_rhs, &lhs_ty);
                    let s = simplify_redundant_assign_rhs(&c, &lhs_ty, var_c_types, field_types);
                    (s != rhs).then_some(s)
                };
                if let Some(new_rhs) = coerced
                    && new_rhs != rhs
                {
                    cur = format!("{lhs} = {new_rhs};");
                }
            }
        }
    } else if let Some((lhs, cop, rhs)) = split_top_level_compound_assign(&trimmed)
        && let Some(lhs_ty) = expr_c_type_with_fields(lhs, var_c_types, field_types)
    {
        let rty = expr_c_type_with_fields(rhs, var_c_types, field_types);
        if is_pointer_c_type(&lhs_ty)
            && matches!(cop, "&=" | "|=" | "^=" | "<<=" | ">>=" | "*=" | "/=" | "%=")
        {
            let bin_op = &cop[..cop.len() - 1];
            let norm = normalize_c_type(&lhs_ty);
            let r_int = cast_ptr_to_uintptr_with_fields(rhs, var_c_types, field_types);
            cur = format!("{lhs} = ({norm})((uintptr_t)({lhs}) {bin_op} {r_int});");
        } else if is_pointer_c_type(&lhs_ty)
            && matches!(cop, "+=" | "-=")
            && pointer_elem_size(&lhs_ty).is_none()
            && !matches!(
                normalize_c_type(&lhs_ty).as_str(),
                "void *" | "const void *"
            )
        {
            let bin_op = &cop[..1];
            let norm = normalize_c_type(&lhs_ty);
            let r_int = cast_ptr_to_uintptr_with_fields(rhs, var_c_types, field_types);
            cur = format!("{lhs} = ({norm})((uint8_t *)({lhs}) {bin_op} ({r_int}));");
        } else if matches!(cop, "&=" | "|=" | "^=" | "-=" | "+=")
            && rty.as_deref().is_some_and(is_pointer_c_type)
        {
            cur = format!(
                "{lhs} {cop} (uintptr_t)({});",
                strip_outer_parens(rhs).trim()
            );
        }
    }
    let cur = reconcile_call_arg_ternaries(&cur, var_c_types, field_types);
    let cur = if cur.contains('?') {
        reconcile_nested_ternaries_in_stmt(&cur, var_c_types, field_types)
    } else {
        cur
    };
    let mut elided = elide_identity_scalar_casts(&cur, var_c_types, field_types);
    if let Some((lhs, rhs_semi)) = split_top_level_assign(elided.trim())
        && let Some(lhs_ty) = expr_c_type_with_fields(lhs, var_c_types, field_types)
        && is_pointer_c_type(&lhs_ty)
        && !lhs_ty.trim().starts_with("const ")
        && !lhs_ty.contains("(*)")
    {
        let rhs_raw = rhs_semi.trim().trim_end_matches(';').trim();
        let rhs_unw = strip_outer_parens(rhs_raw).trim();
        if let Some((cty, inner_raw)) = split_whole_scalar_cast(rhs_unw)
            && is_pointer_c_type(cty)
            && !cty.starts_with("const ")
            && !cty.contains("(*)")
        {
            let inner = strip_outer_parens(inner_raw).trim();
            if is_void_ptr_call_expr(inner, void_ptr_externs) {
                elided = format!("{lhs} = {inner};");
            }
        }
    }
    let final_s = fuse_pointer_store_cast(&elided, var_c_types, field_types);
    (final_s != raw_orig).then_some(final_s)
}

pub(super) fn reconcile_hir_c11_types(
    hir: &mut HirFunction,
    var_c_types: &BTreeMap<String, String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) {
    let mut used_in_mul_or_shl = vec![false; hir.expressions.len()];
    for e in &hir.expressions {
        if let ExpressionKind::Operation { op, operands, .. } = &e.kind
            && matches!(
                op,
                Op::Mul | Op::Shl | Op::SDiv | Op::SRem | Op::AShr | Op::UDiv | Op::URem
            )
        {
            for &id in operands {
                if let Some(slot) = used_in_mul_or_shl.get_mut(id) {
                    *slot = true;
                }
            }
        }
    }
    for (idx, &is_arith_child) in used_in_mul_or_shl.iter().enumerate() {
        if hir.expressions[idx].format_override.is_some() || is_arith_child {
            continue;
        }
        match &hir.expressions[idx].kind {
            ExpressionKind::Operation {
                op: Op::ZExt,
                operands,
                ..
            } if operands.len() == 1 => {
                let in_id = operands[0];
                let replacement = if let Some(in_e) = hir.expressions.get(in_id) {
                    let int_bits = match in_e.ty {
                        TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => Some(b),
                        TypeFact::Concrete(TypeKind::Bool) => Some(8),
                        TypeFact::Concrete(TypeKind::Int { bits, .. }) => Some(bits),
                        _ => None,
                    };
                    let in_bits = int_bits.unwrap_or(32);
                    if in_e.format_override.is_none()
                        && let ExpressionKind::Variable { name, .. } = &in_e.kind
                        && let Some(decl_bits) =
                            var_c_types.get(name).and_then(|t| unsigned_decl_bits(t))
                        && decl_bits <= in_bits
                    {
                        Some((in_e.kind.clone(), None))
                    } else if in_e.format_override.is_none()
                        && matches!(in_e.kind, ExpressionKind::Operation { op: Op::Load, .. })
                        && int_bits.is_some_and(|b| matches!(b, 8 | 16 | 32))
                    {
                        Some((in_e.kind.clone(), None))
                    } else if let Some(ref ov) = in_e.format_override
                        && expr_c_type_with_fields(ov, var_c_types, field_types)
                            .and_then(|t| scalar_c_int_bits(&t))
                            .is_some_and(|(b, signed)| !signed && b <= in_bits)
                    {
                        Some((in_e.kind.clone(), Some(ov.clone())))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((new_kind, new_ov)) = replacement {
                    hir.expressions[idx].kind = new_kind;
                    if new_ov.is_some() {
                        hir.expressions[idx].format_override = new_ov;
                    }
                }
            }
            ExpressionKind::Operation {
                op: Op::Trunc,
                operands,
                ..
            } if operands.len() == 1 => {
                let out_bits = match hir.expressions[idx].ty {
                    TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => b,
                    TypeFact::Concrete(TypeKind::Bool) => 8,
                    TypeFact::Concrete(TypeKind::Int { bits, .. }) => bits,
                    _ => 64,
                };
                let in_id = operands[0];
                if let Some(in_e) = hir.expressions.get(in_id)
                    && in_e.format_override.is_none()
                    && let ExpressionKind::Variable { name, .. } = &in_e.kind
                    && var_c_types
                        .get(name)
                        .and_then(|t| scalar_c_int_bits(t))
                        .is_some_and(|(decl_bits, _)| decl_bits <= out_bits)
                {
                    hir.expressions[idx].kind = in_e.kind.clone();
                }
            }
            ExpressionKind::Operation {
                op: Op::SExt,
                operands,
                ..
            } if operands.len() == 1 => {
                let in_id = operands[0];
                if let Some(in_e) = hir.expressions.get(in_id)
                    && in_e.format_override.is_none()
                    && let ExpressionKind::Variable { name, .. } = &in_e.kind
                    && let Some((decl_bits, true)) =
                        var_c_types.get(name).and_then(|t| scalar_c_int_bits(t))
                {
                    let in_bits = match in_e.ty {
                        TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => b,
                        TypeFact::Concrete(TypeKind::Int { bits, .. }) => bits,
                        _ => 32,
                    };
                    if decl_bits <= in_bits {
                        hir.expressions[idx].kind = in_e.kind.clone();
                    }
                }
            }
            _ => {}
        }
    }

    let mut wrap_casts: Vec<(ExprId, String)> = Vec::new();
    for idx in 0..hir.expressions.len() {
        if let Some(ov) = &hir.expressions[idx].format_override
            && let Some((cond, t_arm, f_arm)) = split_top_level_ternary(strip_outer_parens(ov))
        {
            let t1 = expr_c_type_with_fields(t_arm, var_c_types, field_types);
            let t2 = expr_c_type_with_fields(f_arm, var_c_types, field_types);
            let p1 = t1.as_deref().is_some_and(is_pointer_c_type);
            let p2 = t2.as_deref().is_some_and(is_pointer_c_type);
            let incompat_int_ptr =
                p1 != p2 && !(p1 && is_zero_literal(f_arm)) && !(p2 && is_zero_literal(t_arm));
            let incompat_ptr_ptr = p1
                && p2
                && t1.as_deref().map(normalize_c_type) != t2.as_deref().map(normalize_c_type)
                && !is_zero_literal(t_arm)
                && !is_zero_literal(f_arm);
            if incompat_int_ptr
                && let Some(rw) = reconcile_ternary_rhs(ov, "uintptr_t", var_c_types, field_types)
            {
                hir.expressions[idx].format_override = Some(rw);
                continue;
            }
            if incompat_ptr_ptr {
                let mut t_new = t_arm.trim().to_owned();
                let mut f_new = f_arm.trim().to_owned();
                let strip_byte_str = |s: &str| -> Option<String> {
                    let (cty, inner) = split_whole_ptr_cast(s.trim())?;
                    let inn = strip_outer_parens(inner).trim();
                    (matches!(
                        cty.trim(),
                        "int8_t *" | "uint8_t *" | "const int8_t *" | "const uint8_t *"
                    ) && inn.starts_with('"')
                        && inn.ends_with('"'))
                    .then(|| inn.to_owned())
                };
                let t1_char = t1
                    .as_deref()
                    .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
                let t2_char = t2
                    .as_deref()
                    .is_some_and(|t| matches!(t.trim(), "char *" | "const char *"));
                if t1_char && let Some(s) = strip_byte_str(&f_new) {
                    f_new = s;
                } else if t2_char && let Some(s) = strip_byte_str(&t_new) {
                    t_new = s;
                } else {
                    t_new = format!("(void *)({t_new})");
                    f_new = format!("(void *)({f_new})");
                }
                hir.expressions[idx].format_override =
                    Some(format!("({cond}) ? {t_new} : {f_new}"));
                continue;
            }
        }
        if hir.expressions[idx].format_override.is_some() {
            continue;
        }
        match &hir.expressions[idx].kind {
            ExpressionKind::Operation {
                op: Op::Not,
                operands,
                ..
            } if !operands.is_empty() => {
                let op0 = operands[0];
                if let Some(child) = hir.expressions.get(op0)
                    && child.format_override.is_none()
                    && !matches!(child.kind, ExpressionKind::Cast { .. })
                {
                    let rendered = render_expr(&hir.expressions, op0);
                    if let Some(ty) = expr_c_type_with_fields(&rendered, var_c_types, field_types) {
                        if is_pointer_c_type(&ty) {
                            wrap_casts.push((op0, "uintptr_t".into()));
                        } else if matches!(ty.trim(), "float" | "double") {
                            wrap_casts.push((op0, "uint64_t".into()));
                        }
                    }
                }
            }
            ExpressionKind::Operation {
                op: Op::Select,
                operands,
                ..
            } if operands.len() >= 3 => {
                let r1 = render_expr(&hir.expressions, operands[1]);
                let r2 = render_expr(&hir.expressions, operands[2]);
                let t1 = expr_c_type_with_fields(&r1, var_c_types, field_types);
                let t2 = expr_c_type_with_fields(&r2, var_c_types, field_types);
                let p1 = t1.as_deref().is_some_and(is_pointer_c_type);
                let p2 = t2.as_deref().is_some_and(is_pointer_c_type);
                if p1 != p2 && !(p1 && is_zero_literal(&r2)) && !(p2 && is_zero_literal(&r1)) {
                    if p1 {
                        wrap_casts.push((operands[1], "uintptr_t".into()));
                    } else {
                        wrap_casts.push((operands[2], "uintptr_t".into()));
                    }
                } else if p1 && p2 && t1 != t2 && !is_zero_literal(&r1) && !is_zero_literal(&r2) {
                    wrap_casts.push((operands[1], "void *".into()));
                    wrap_casts.push((operands[2], "void *".into()));
                }
            }
            ExpressionKind::Ternary {
                then_val, else_val, ..
            } => {
                let r1 = render_expr(&hir.expressions, *then_val);
                let r2 = render_expr(&hir.expressions, *else_val);
                let t1 = expr_c_type_with_fields(&r1, var_c_types, field_types);
                let t2 = expr_c_type_with_fields(&r2, var_c_types, field_types);
                let p1 = t1.as_deref().is_some_and(is_pointer_c_type);
                let p2 = t2.as_deref().is_some_and(is_pointer_c_type);
                if p1 != p2 && !(p1 && is_zero_literal(&r2)) && !(p2 && is_zero_literal(&r1)) {
                    if p1 {
                        wrap_casts.push((*then_val, "uintptr_t".into()));
                    } else {
                        wrap_casts.push((*else_val, "uintptr_t".into()));
                    }
                } else if p1 && p2 && t1 != t2 && !is_zero_literal(&r1) && !is_zero_literal(&r2) {
                    wrap_casts.push((*then_val, "void *".into()));
                    wrap_casts.push((*else_val, "void *".into()));
                }
            }
            ExpressionKind::Operation { op, operands, .. }
                if matches!(
                    op,
                    Op::Add
                        | Op::Sub
                        | Op::Mul
                        | Op::UDiv
                        | Op::SDiv
                        | Op::URem
                        | Op::SRem
                        | Op::And
                        | Op::Or
                        | Op::Xor
                        | Op::Shl
                        | Op::LShr
                        | Op::AShr
                ) =>
            {
                if *op == Op::Add && operands.len() == 2 {
                    let t0 = expr_c_type_with_fields(
                        &render_expr(&hir.expressions, operands[0]),
                        var_c_types,
                        field_types,
                    );
                    let t1 = expr_c_type_with_fields(
                        &render_expr(&hir.expressions, operands[1]),
                        var_c_types,
                        field_types,
                    );
                    let ptr_int = (t0.as_deref().is_some_and(is_byte_pointer_c_type)
                        && !t1.as_deref().is_some_and(is_pointer_c_type))
                        || (t1.as_deref().is_some_and(is_byte_pointer_c_type)
                            && !t0.as_deref().is_some_and(is_pointer_c_type));
                    if ptr_int {
                        continue;
                    }
                }
                if *op == Op::Sub && operands.len() == 2 {
                    let t0 = expr_c_type_with_fields(
                        &render_expr(&hir.expressions, operands[0]),
                        var_c_types,
                        field_types,
                    );
                    let t1 = expr_c_type_with_fields(
                        &render_expr(&hir.expressions, operands[1]),
                        var_c_types,
                        field_types,
                    );
                    if t0.as_deref().is_some_and(is_byte_pointer_c_type)
                        && (!t1.as_deref().is_some_and(is_pointer_c_type)
                            || t1.as_deref().is_some_and(is_byte_pointer_c_type))
                    {
                        continue;
                    }
                }
                let bitwise_op = matches!(
                    op,
                    Op::And | Op::Or | Op::Xor | Op::Shl | Op::LShr | Op::AShr
                );
                for &op_id in operands {
                    if let Some(child) = hir.expressions.get(op_id)
                        && !matches!(child.kind, ExpressionKind::Cast { .. })
                    {
                        let rendered = render_expr(&hir.expressions, op_id);
                        if let Some(ty) =
                            expr_c_type_with_fields(&rendered, var_c_types, field_types)
                        {
                            if is_pointer_c_type(&ty) {
                                wrap_casts.push((op_id, "uintptr_t".into()));
                            } else if bitwise_op && matches!(ty.trim(), "float" | "double") {
                                wrap_casts.push((op_id, "uint64_t".into()));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for (expr_id, target_type) in wrap_casts.drain(..) {
        if let Some(slot) = hir.expressions.get_mut(expr_id)
            && !matches!(slot.kind, ExpressionKind::Cast { .. })
        {
            let addr = slot.address;
            let ty = slot.ty.clone();
            let cloned = slot.clone();
            let inner_id = hir.expressions.len();
            hir.expressions.push(cloned);
            hir.expressions[expr_id] = HirExpression {
                address: addr,
                ty,
                kind: ExpressionKind::Cast {
                    target_type,
                    operand: inner_id,
                },
                format_override: None,
            };
        }
    }
    for stmt in &mut hir.statements {
        match &mut stmt.kind {
            StatementKind::Instruction { instruction } if instruction.format_override.is_none() => {
                match instruction.op {
                    Op::Copy | Op::Select | Op::Trunc | Op::ZExt | Op::SExt => {
                        if let Some(dst_id) = instruction.result {
                            let dst = render_expr(&hir.expressions, dst_id);
                            let full = crate::hir::printer::render_instruction(
                                &hir.expressions,
                                instruction,
                            );
                            let rhs = split_top_level_assign(&full)
                                .map(|(_, r)| r.to_owned())
                                .or_else(|| {
                                    instruction
                                        .operands
                                        .first()
                                        .map(|&src_id| render_expr(&hir.expressions, src_id))
                                })
                                .unwrap_or_default();
                            if !rhs.is_empty()
                                && let Some(dst_ty) =
                                    expr_c_type_with_fields(&dst, var_c_types, field_types)
                            {
                                let eff_rhs = if let Some((_, inner_tern)) =
                                    split_whole_ptr_cast(strip_outer_parens(&rhs).trim())
                                    && split_top_level_ternary(strip_outer_parens(inner_tern))
                                        .is_some()
                                {
                                    strip_outer_parens(inner_tern).trim()
                                } else {
                                    rhs.as_str()
                                };
                                let coerced =
                                    if split_top_level_ternary(strip_outer_parens(eff_rhs))
                                        .is_some()
                                    {
                                        reconcile_ternary_rhs(
                                            eff_rhs,
                                            &dst_ty,
                                            var_c_types,
                                            field_types,
                                        )
                                        .unwrap_or_else(
                                            || {
                                                coerce_for_target_with_fields(
                                                    eff_rhs,
                                                    &dst_ty,
                                                    var_c_types,
                                                    field_types,
                                                )
                                            },
                                        )
                                    } else {
                                        let c = coerce_for_target_with_fields(
                                            &rhs,
                                            &dst_ty,
                                            var_c_types,
                                            field_types,
                                        );
                                        if c == rhs.trim()
                                            && !is_pointer_c_type(&dst_ty)
                                            && !matches!(
                                                normalize_c_type(&dst_ty).as_str(),
                                                "float" | "double"
                                            )
                                            && is_void_ptr_call_expr(&rhs, void_ptr_externs)
                                        {
                                            format!(
                                                "(uintptr_t)({})",
                                                strip_outer_parens(&rhs).trim()
                                            )
                                        } else {
                                            c
                                        }
                                    };
                                let simplified = simplify_redundant_assign_rhs(
                                    &coerced,
                                    &dst_ty,
                                    var_c_types,
                                    field_types,
                                );
                                if simplified != rhs.trim() {
                                    instruction.format_override =
                                        Some(format!("{dst} = {simplified};"));
                                }
                            }
                        }
                    }
                    Op::Not => {
                        if let (Some(dst_id), Some(&src_id)) =
                            (instruction.result, instruction.operands.first())
                        {
                            let dst = render_expr(&hir.expressions, dst_id);
                            let rhs = render_expr(&hir.expressions, src_id);
                            if let Some(rty) =
                                expr_c_type_with_fields(&rhs, var_c_types, field_types)
                            {
                                if is_pointer_c_type(&rty) {
                                    instruction.format_override = Some(format!(
                                        "{dst} = ~((uintptr_t){});",
                                        wrap_cast_atom_ssa(&rhs)
                                    ));
                                } else if matches!(rty.trim(), "float" | "double") {
                                    instruction.format_override = Some(format!(
                                        "{dst} = ~((uint64_t){});",
                                        wrap_cast_atom_ssa(&rhs)
                                    ));
                                }
                            }
                        }
                    }
                    Op::Return => {
                        if ret_c_type != "void"
                            && let Some(&val_id) = instruction.operands.first()
                        {
                            let val = render_expr(&hir.expressions, val_id);
                            let coerced = coerce_for_target_with_fields(
                                &val,
                                ret_c_type,
                                var_c_types,
                                field_types,
                            );
                            if coerced != val.trim() {
                                instruction.format_override = Some(format!("return {coerced};"));
                            }
                        }
                    }
                    Op::Add
                    | Op::Sub
                    | Op::Mul
                    | Op::UDiv
                    | Op::SDiv
                    | Op::URem
                    | Op::SRem
                    | Op::And
                    | Op::Or
                    | Op::Xor
                    | Op::Shl
                    | Op::LShr
                    | Op::AShr => {
                        if let (Some(dst_id), Some(&l_id), Some(&r_id)) = (
                            instruction.result,
                            instruction.operands.first(),
                            instruction.operands.get(1),
                        ) {
                            let dst = render_expr(&hir.expressions, dst_id);
                            let lhs = render_expr(&hir.expressions, l_id);
                            let rhs = render_expr(&hir.expressions, r_id);
                            let dst_ty = var_c_types.get(dst.trim());
                            let dst_is_ptr = dst_ty.is_some_and(|t| is_pointer_c_type(t));
                            let l_ty = expr_c_type_with_fields(&lhs, var_c_types, field_types);
                            let r_ty = expr_c_type_with_fields(&rhs, var_c_types, field_types);
                            let l_is_byte_ptr = l_ty.as_deref().is_some_and(is_byte_pointer_c_type);
                            let l_is_ptr = l_ty.as_deref().is_some_and(is_pointer_c_type);
                            let r_is_ptr = r_ty.as_deref().is_some_and(is_pointer_c_type);
                            let is_byte_ptr_arith = matches!(instruction.op, Op::Add | Op::Sub)
                                && ((l_is_byte_ptr && !r_is_ptr)
                                    || (instruction.op == Op::Add
                                        && r_ty.as_deref().is_some_and(is_byte_pointer_c_type)
                                        && !l_is_ptr));
                            let sym = binop_sym(instruction.op);
                            if is_byte_ptr_arith {
                                let expr_s = format!("{lhs} {sym} {rhs}");
                                if let Some(dt) = dst_ty.filter(|t| is_pointer_c_type(t)) {
                                    let norm_dt = normalize_c_type(dt);
                                    if is_byte_pointer_c_type(&norm_dt) {
                                        instruction.format_override =
                                            Some(format!("{dst} = {expr_s};"));
                                    } else {
                                        instruction.format_override =
                                            Some(format!("{dst} = ({norm_dt})({expr_s});"));
                                    }
                                } else {
                                    instruction.format_override =
                                        Some(format!("{dst} = (uintptr_t)({expr_s});"));
                                }
                                continue;
                            }
                            if dst_ty.is_some_and(|t| is_byte_pointer_c_type(t))
                                && matches!(instruction.op, Op::Add | Op::Sub)
                                && l_is_ptr
                                && !r_is_ptr
                                && (l_is_byte_ptr || is_simple_c_atom_ssa(lhs.trim()))
                            {
                                let norm_dt = normalize_c_type(dst_ty.unwrap());
                                instruction.format_override = Some(format!(
                                    "{dst} = ({norm_dt}){} {sym} {rhs};",
                                    wrap_cast_atom_ssa(&lhs)
                                ));
                                continue;
                            }
                            let l_cast =
                                cast_ptr_to_uintptr_with_fields(&lhs, var_c_types, field_types);
                            let r_cast =
                                cast_ptr_to_uintptr_with_fields(&rhs, var_c_types, field_types);
                            let expr_s = format!("{l_cast} {sym} {r_cast}");
                            let final_rhs = if dst_is_ptr {
                                let dt = dst_ty.unwrap();
                                let already_int = l_cast != lhs.trim() || r_cast != rhs.trim();
                                if already_int || !is_narrow_int_expr(&expr_s, var_c_types) {
                                    format!("({dt})({expr_s})")
                                } else {
                                    format!("({dt})(uintptr_t)({expr_s})")
                                }
                            } else {
                                expr_s
                            };
                            if l_cast != lhs.trim() || r_cast != rhs.trim() || dst_is_ptr {
                                instruction.format_override = Some(format!("{dst} = {final_rhs};"));
                            }
                        }
                    }
                    Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
                        if let (Some(dst_id), Some(&l_id), Some(&r_id)) = (
                            instruction.result,
                            instruction.operands.first(),
                            instruction.operands.get(1),
                        ) {
                            let dst = render_expr(&hir.expressions, dst_id);
                            let lhs = render_expr(&hir.expressions, l_id);
                            let rhs = render_expr(&hir.expressions, r_id);
                            let signed =
                                matches!(instruction.op, Op::Eq | Op::Ne | Op::SLt | Op::SLe);
                            let is_signed_order = matches!(instruction.op, Op::SLt | Op::SLe);
                            let w = hir.expressions.get(l_id).map_or(8, |e| match &e.ty {
                                TypeFact::Bits(b) | TypeFact::IntAmbiguous { bits: b } => {
                                    (b / 8).max(1)
                                }
                                TypeFact::Concrete(TypeKind::Int { bits, .. }) => (bits / 8).max(1),
                                _ => 8,
                            });
                            let (l_co, r_co) = maybe_coerce_cmp_with_signed(
                                &lhs,
                                &rhs,
                                is_signed_order,
                                w,
                                var_c_types,
                            );
                            if l_co != lhs.trim() || r_co != rhs.trim() {
                                let sym = binop_sym(instruction.op);
                                let cmp_bits = w.saturating_mul(8);
                                let is_un_expr = |s: &str| {
                                    expr_c_type_with_fields(s, var_c_types, field_types)
                                        .and_then(|t| scalar_c_int_bits(&t))
                                        .is_some_and(|(b, sgn)| !sgn && b >= 32 && b == cmp_bits)
                                };
                                let l_un = !signed && is_un_expr(&l_co);
                                let r_un = !signed && is_un_expr(&r_co);
                                let cmp =
                                    normalize_cmp_typed(&l_co, sym, &r_co, signed, w, l_un, r_un);
                                instruction.format_override = Some(format!("{dst} = {cmp};"));
                            }
                        }
                    }
                    Op::Store => {
                        let rendered =
                            crate::hir::printer::render_instruction(&hir.expressions, instruction);
                        if let Some(new_stmt) = reconcile_stmt_override(
                            &rendered,
                            instruction.op,
                            var_c_types,
                            field_types,
                            ret_c_type,
                            void_ptr_externs,
                        ) && new_stmt != rendered.trim()
                        {
                            instruction.format_override = Some(new_stmt);
                        }
                    }
                    Op::Call | Op::CallInd | Op::CallOther => {
                        let rendered =
                            crate::hir::printer::render_instruction(&hir.expressions, instruction);
                        let rw = if rendered.contains("__builtin_bswap") {
                            wrap_bswap_ptr_args(&rendered, var_c_types, field_types)
                        } else {
                            rendered.clone()
                        };
                        let rw = reconcile_call_arg_ternaries(&rw, var_c_types, field_types);
                        if rw != rendered {
                            instruction.format_override = Some(rw);
                        }
                    }
                    _ => {}
                }
            }
            StatementKind::Instruction { instruction } if instruction.format_override.is_some() => {
                if let Some(raw_orig) = instruction.format_override.clone()
                    && let Some(new_stmt) = reconcile_stmt_override(
                        &raw_orig,
                        instruction.op,
                        var_c_types,
                        field_types,
                        ret_c_type,
                        void_ptr_externs,
                    )
                    && new_stmt != raw_orig
                {
                    instruction.format_override = Some(new_stmt);
                }
            }
            StatementKind::Region {
                header, post_test, ..
            } => {
                let mut work: Vec<&mut Predicate> = Vec::new();
                match header {
                    Region::If { test } | Region::While { test } => work.push(test),
                    Region::For { test, .. } => work.push(test),
                    Region::Switch { selector, .. } => {
                        if let Some(sel_expr) = hir.expressions.get(*selector)
                            && sel_expr.format_override.is_none()
                            && !matches!(sel_expr.kind, ExpressionKind::Cast { .. })
                        {
                            let s = render_expr(&hir.expressions, *selector);
                            if let Some(ty) = expr_c_type_with_fields(&s, var_c_types, field_types)
                                && (is_pointer_c_type(&ty)
                                    || matches!(ty.trim(), "float" | "double"))
                            {
                                wrap_casts.push((*selector, "uintptr_t".into()));
                            }
                        }
                    }
                    _ => {}
                }
                if let Some(pt) = post_test.as_mut() {
                    work.push(pt);
                }
                collect_pred_casts(&hir.expressions, work, var_c_types, &mut wrap_casts);
            }
            StatementKind::ConditionalJump { test, .. } => {
                collect_pred_casts(&hir.expressions, vec![test], var_c_types, &mut wrap_casts);
            }
            _ => {}
        }
    }
    let mut pred_expr_ids: Vec<ExprId> = Vec::new();
    {
        let mut pred_stack: Vec<&Predicate> = Vec::new();
        for stmt in &hir.statements {
            match &stmt.kind {
                StatementKind::Region {
                    header, post_test, ..
                } => {
                    match header {
                        Region::If { test } | Region::While { test } => pred_stack.push(test),
                        Region::For { test, .. } => pred_stack.push(test),
                        _ => {}
                    }
                    if let Some(pt) = post_test {
                        pred_stack.push(pt);
                    }
                }
                StatementKind::ConditionalJump { test, .. } => pred_stack.push(test),
                _ => {}
            }
        }
        while let Some(p) = pred_stack.pop() {
            if let Some(cmp) = &p.comparison {
                pred_expr_ids.push(cmp.left);
                pred_expr_ids.push(cmp.right);
            } else if p.tree.is_none() {
                pred_expr_ids.push(p.expression);
            }
            if let Some(tree) = &p.tree {
                match tree {
                    PredicateTree::And(items) | PredicateTree::Or(items) => {
                        pred_stack.extend(items.iter());
                    }
                }
            }
        }
    }
    pred_expr_ids.sort_unstable();
    pred_expr_ids.dedup();
    for id in pred_expr_ids {
        if id < hir.expressions.len() {
            let rendered = render_expr(&hir.expressions, id);
            let rw_void = rewrite_void_ptr_derefs(&rendered, var_c_types);
            let rw_bw = rewrite_bw_or_sub_expr(&rw_void, var_c_types, field_types, 0);
            let rw_struct = if expr_c_type_with_fields(&rw_bw, var_c_types, field_types)
                .as_deref()
                .is_some_and(|t| {
                    let tr = t.trim();
                    tr.starts_with("struct ") && !tr.contains('*') && !tr.contains('[')
                }) {
                format!("*(uint64_t *)&({})", strip_outer_parens(&rw_bw).trim())
            } else {
                rw_bw
            };
            let rw = elide_identity_scalar_casts(&rw_struct, var_c_types, field_types);
            if rw != rendered.trim() {
                hir.expressions[id].format_override = Some(rw);
            }
        }
    }
    for stmt in &mut hir.statements {
        if let StatementKind::Instruction { instruction } = &mut stmt.kind {
            if let Some(raw_orig) = instruction.format_override.clone() {
                if let Some(new_stmt) = reconcile_stmt_override(
                    &raw_orig,
                    instruction.op,
                    var_c_types,
                    field_types,
                    ret_c_type,
                    void_ptr_externs,
                ) && new_stmt != raw_orig
                {
                    instruction.format_override = Some(new_stmt);
                }
            } else if !matches!(instruction.op, Op::Nop | Op::Phi) {
                let rendered =
                    crate::hir::printer::render_instruction(&hir.expressions, instruction);
                let rw_void = rewrite_void_ptr_derefs(&rendered, var_c_types);
                let rw_bw = wrap_ptr_float_bitwise_and_neg(&rw_void, var_c_types, field_types);
                let mut rw = elide_identity_scalar_casts(
                    &rewrite_ptr_bit_complement(&rw_bw, var_c_types),
                    var_c_types,
                    field_types,
                );
                if let Some((lhs, rhs_semi)) = split_top_level_assign(rw.trim())
                    && let Some(lhs_ty) = expr_c_type_with_fields(lhs, var_c_types, field_types)
                    && matches!(normalize_c_type(&lhs_ty).as_str(), "float" | "double")
                    && instruction.op != Op::IntToFloat
                    && (matches!(
                        instruction.op,
                        Op::Copy
                            | Op::ZExt
                            | Op::SExt
                            | Op::Trunc
                            | Op::InsertBits
                            | Op::Load
                            | Op::Vector(_)
                            | Op::And
                            | Op::Or
                            | Op::Xor
                            | Op::Shl
                            | Op::LShr
                            | Op::AShr
                    ) || rhs_semi.contains("double_to_bits(")
                        || rhs_semi.contains("float_to_bits("))
                {
                    let c = coerce_fp_bits_if_needed(
                        rhs_semi.trim(),
                        &lhs_ty,
                        var_c_types,
                        field_types,
                    );
                    if c != rhs_semi.trim() {
                        rw = format!("{lhs} = {c};");
                    }
                } else if let Some((lhs, cop, rhs)) = split_top_level_compound_assign(&rw)
                    && let Some(lhs_ty) = expr_c_type_with_fields(lhs, var_c_types, field_types)
                    && is_pointer_c_type(&lhs_ty)
                    && matches!(cop, "&=" | "|=" | "^=" | "<<=" | ">>=" | "*=" | "/=" | "%=")
                {
                    let bin_op = &cop[..cop.len() - 1];
                    let norm = normalize_c_type(&lhs_ty);
                    let r_int = cast_ptr_to_uintptr_with_fields(rhs, var_c_types, field_types);
                    rw = format!("{lhs} = ({norm})((uintptr_t)({lhs}) {bin_op} {r_int});");
                }
                if rw != rendered {
                    instruction.format_override = Some(rw);
                }
            }
        }
    }
    for (expr_id, target_type) in wrap_casts {
        if let Some(slot) = hir.expressions.get_mut(expr_id) {
            if target_type == "__struct_u64__" {
                let rendered = render_expr(&hir.expressions, expr_id);
                let trimmed = strip_outer_parens(&rendered).trim();
                hir.expressions[expr_id].format_override =
                    Some(format!("*(uint64_t *)&({trimmed})"));
                continue;
            }
            if matches!(slot.kind, ExpressionKind::Cast { .. }) {
                continue;
            }
            let addr = slot.address;
            let ty = slot.ty.clone();
            let cloned = slot.clone();
            let inner_id = hir.expressions.len();
            hir.expressions.push(cloned);
            hir.expressions[expr_id] = HirExpression {
                address: addr,
                ty,
                kind: ExpressionKind::Cast {
                    target_type,
                    operand: inner_id,
                },
                format_override: None,
            };
        }
    }
}

pub(crate) fn split_top_level_assign(stmt: &str) -> Option<(&str, &str)> {
    let body = stmt.trim().strip_suffix(';')?;
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    let mut i = 1usize;
    while i + 2 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 && bytes.get(i..i + 3) == Some(b" = ") => {
                return Some((body[..i].trim(), body[i + 3..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn format_integer_conversion_typed_with_fields(
    insn: &ZirInsn,
    value: &str,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
) -> String {
    let input = insn.inputs.first().map_or(64, |value| value.size * 8);
    let output = insn.output.as_ref().map_or(64, |value| value.size * 8);
    let signed = insn.op == Op::SExt;
    let out_ty = c_int_type(signed, output);
    let trimmed = strip_outer_parens(value).trim();
    if insn.op == Op::ZExt && is_safe_c_arith_literal(trimmed, false, u32::from(output)) {
        return value.to_owned();
    }
    let atom = wrap_cast_atom_ssa(value);
    if output <= 32
        && expr_c_type_with_fields(trimmed, var_c_types, field_types)
            .as_deref()
            .is_some_and(is_pointer_c_type)
    {
        return format!("({out_ty})(uintptr_t){atom}");
    }
    if input < output && insn.op != Op::Trunc {
        let in_ty = c_int_type(signed, input);
        let in_u_ty = c_int_type(false, input);
        let deref_u_tag = format!("*({in_u_ty} *)");
        if insn.op == Op::SExt && trimmed.starts_with(&deref_u_tag) {
            let signed_deref = trimmed.replacen(&deref_u_tag, &format!("*({in_ty} *)"), 1);
            return signed_deref;
        }
        let deref_tag = format!("*({in_ty} *)");
        let cast_tag = format!("({in_ty})");
        let inferred_ty = expr_c_type_with_fields(trimmed, var_c_types, field_types);
        if let Some(st) = var_c_types.get(trimmed).or(inferred_ty.as_ref())
            && st.trim().starts_with("struct ")
            && !st.contains('*')
        {
            let deref_ty = c_int_type(signed, if insn.op == Op::Trunc { output } else { input });
            return format!("*({deref_ty} *)&{atom}");
        }
        let is_unsigned_src = insn.op == Op::ZExt
            && (trimmed.starts_with(&deref_tag)
                || trimmed.starts_with(&cast_tag)
                || var_c_types
                    .get(trimmed)
                    .or(inferred_ty.as_ref())
                    .is_some_and(|t| {
                        let tt = t.trim();
                        tt == in_ty
                            || tt == "bool"
                            || tt == "_Bool"
                            || (input >= 8 && matches!(tt, "uint8_t" | "unsigned char"))
                            || (input >= 16 && matches!(tt, "uint16_t" | "unsigned short"))
                            || (input >= 32 && matches!(tt, "uint32_t" | "unsigned int"))
                    }));
        if is_unsigned_src {
            value.to_owned()
        } else {
            format!("({in_ty}){atom}")
        }
    } else if let Some(fp_ty) = var_c_types
        .get(trimmed)
        .cloned()
        .or_else(|| expr_c_type_with_fields(trimmed, var_c_types, field_types))
        .filter(|t| matches!(t.trim(), "float" | "double"))
    {
        let bits_expr = if fp_ty.trim() == "double" {
            format!("double_to_bits({atom})")
        } else {
            format!("float_to_bits({atom})")
        };
        let fp_bits = if fp_ty.trim() == "double" { 64 } else { 32 };
        if output == fp_bits && !signed {
            bits_expr
        } else {
            format!("({out_ty}){bits_expr}")
        }
    } else if var_c_types
        .get(trimmed)
        .cloned()
        .or_else(|| expr_c_type_with_fields(trimmed, var_c_types, field_types))
        .is_some_and(|t| {
            let tt = t.trim();
            tt == out_ty
                || (!tt.starts_with("struct ")
                    && !is_pointer_c_type(tt)
                    && !matches!(tt, "float" | "double")
                    && scalar_c_int_bits(tt).is_some_and(|(b, _)| b <= output))
        })
        || trimmed.starts_with(&format!("({out_ty})"))
    {
        value.to_owned()
    } else if let Some(st) = var_c_types
        .get(trimmed)
        .filter(|t| t.trim().starts_with("struct ") && !t.contains('*'))
    {
        let _ = st;
        format!("*({out_ty} *)&{atom}")
    } else {
        format!("({out_ty}){atom}")
    }
}

pub(super) fn format_float_bits(value: &VarNode) -> Option<String> {
    match value.size {
        4 => {
            let bits = value.offset as u32;
            let number = f32::from_bits(bits);
            Some(if number.is_finite() {
                format!("{number:?}f")
            } else {
                format!("float_from_bits(0x{bits:08X})")
            })
        }
        8 => {
            let bits = value.offset;
            let number = f64::from_bits(bits);
            Some(if number.is_finite() {
                format!("{number:?}")
            } else {
                format!("double_from_bits(0x{bits:016X})")
            })
        }
        _ => None,
    }
}

pub(super) fn format_float_comparison(insn: &ZirInsn, a: &str, b: &str) -> String {
    match insn.note.as_deref().unwrap_or("==") {
        "unordered" => format!("isunordered({a}, {b})"),
        "ordered" => format!("!isunordered({a}, {b})"),
        comparison => format!("{a} {comparison} {b}"),
    }
}

pub(super) fn format_x86_string(
    op: zeus_ir::X86StringOp,
    repeat: zeus_ir::X86Repeat,
    elem_bytes: u8,
) -> String {
    match (op, repeat) {
        (zeus_ir::X86StringOp::Movs, zeus_ir::X86Repeat::Rep) => {
            format!("memcpy((void *)rdi, (const void *)rsi, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Stos, zeus_ir::X86Repeat::Rep) => {
            format!("memset((void *)rdi, (int)al, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Cmps, zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne) => {
            format!("memcmp((const void *)rdi, (const void *)rsi, rcx * {elem_bytes});")
        }
        (zeus_ir::X86StringOp::Scas, zeus_ir::X86Repeat::Repe | zeus_ir::X86Repeat::Repne) => {
            format!("memchr_scan((const void *)rdi, (int)al, rcx * {elem_bytes});")
        }
        _ => {
            let prefix = match repeat {
                zeus_ir::X86Repeat::None => "",
                zeus_ir::X86Repeat::Rep => "rep_",
                zeus_ir::X86Repeat::Repe => "repe_",
                zeus_ir::X86Repeat::Repne => "repne_",
            };
            let stem = match op {
                zeus_ir::X86StringOp::Movs => "movs",
                zeus_ir::X86StringOp::Stos => "stos",
                zeus_ir::X86StringOp::Lods => "lods",
                zeus_ir::X86StringOp::Scas => "scas",
                zeus_ir::X86StringOp::Cmps => "cmps",
            };
            let suffix = match elem_bytes {
                1 => "b",
                2 => "w",
                4 => "d",
                8 => "q",
                _ => "",
            };
            format!("{prefix}{stem}{suffix}();")
        }
    }
}

pub(super) fn detect_vtable_call_expr<'a>(
    target: &str,
    first_arg: Option<&'a str>,
    ptr_bytes: u64,
) -> Option<(&'a str, u64)> {
    let recv = first_arg?.trim();
    if recv.is_empty() {
        return None;
    }
    let clean = strip_outer_parens(target.trim());
    // Pattern: `*((uint64_t *)(*(uint64_t *)recv + off))` or `*(...*(recv)...)`
    if !clean.contains(recv) || !clean.starts_with('*') {
        return None;
    }
    // Count pointer dereferences: at least 2 (`vptr = *this`, `fn = *(vptr + off)`)
    if clean.matches('*').count() < 2 {
        return None;
    }
    let inner_off = clean
        .rsplit_once(" + ")
        .and_then(|(_, tail)| {
            let num = tail.trim_end_matches([')', ' ']);
            if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                num.parse::<u64>().ok()
            }
        })
        .unwrap_or(0);
    let slot = inner_off / ptr_bytes.max(4);
    Some((recv, slot))
}

pub(super) fn parse_base_plus_offset(expr: &str) -> Option<(String, i64)> {
    let trimmed = expr.trim();
    if let Some((base, off_str)) = trimmed.rsplit_once(" + ") {
        let off = parse_c_int(off_str)?;
        return Some((base.trim().to_owned(), off));
    }
    if let Some((base, off_str)) = trimmed.rsplit_once(" - ") {
        let off = parse_c_int(off_str)?;
        return Some((base.trim().to_owned(), -off));
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !trimmed.is_empty()
    {
        return Some((trimmed.to_owned(), 0));
    }
    None
}

pub(super) fn parse_c_int(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

pub(super) fn format_base_plus_offset(base: &str, offset: i64) -> String {
    if offset == 0 {
        base.to_owned()
    } else if offset > 0 {
        format!("(char *){base} + {offset}")
    } else {
        format!("(char *){base} - {}", offset.unsigned_abs())
    }
}

pub(super) fn format_ir_intrinsic(
    arch: zeus_core::arch::Architecture,
    insn: &ZirInsn,
    inputs: impl Iterator<Item = String>,
) -> String {
    use zeus_ir::simd::VectorOp;
    let args: Vec<String> = inputs.collect();
    if let Some(bytes) = native_abi::scalar_vfp_width(insn) {
        let mut fp_args = args;
        let name = match insn.op {
            Op::Vector(VectorOp::FSqrt(_)) => "sqrt",
            Op::Vector(VectorOp::FMSub(_)) if fp_args.len() == 3 => {
                fp_args[2] = format!("-({})", fp_args[2]);
                "fma"
            }
            Op::Vector(VectorOp::FNMAdd(_)) if fp_args.len() == 3 => {
                fp_args[0] = format!("-({})", fp_args[0]);
                "fma"
            }
            _ => "fma",
        };
        let suffix = if bytes == 4 { "f" } else { "" };
        return format!("{name}{suffix}({})", fp_args.join(", "));
    }
    if insn.op == Op::InsertBits {
        if args.len() >= 3 {
            let val_bytes = usize::from(insn.inputs[1].size).clamp(1, 8);
            let mask = if val_bytes >= 8 {
                u64::MAX
            } else {
                (1u64 << (val_bytes * 8)) - 1
            };
            let pos_clean = strip_outer_parens(&args[2]).trim();
            let dst_clean = strip_outer_parens(&args[0]).trim();
            let val_clean = strip_outer_parens(&args[1]).trim();
            let val_fits_mask = {
                let lit = val_clean.trim_end_matches(['u', 'U', 'l', 'L']);
                let parsed =
                    if let Some(h) = lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X")) {
                        u64::from_str_radix(h, 16).ok()
                    } else {
                        lit.parse::<u64>().ok()
                    };
                parsed.is_some_and(|v| v <= mask)
            };
            let val_part = if val_fits_mask
                || val_clean.starts_with("(uint8_t)") && mask >= 0xFF
                || val_clean.starts_with("(uint16_t)") && mask >= 0xFFFF
                || val_clean.starts_with("(uint32_t)") && mask >= 0xFFFF_FFFF
                || (mask >= 0xFF
                    && (val_clean.ends_with("& 1")
                        || val_clean.ends_with("& 0xFF")
                        || val_clean.ends_with("& 0xFFULL")
                        || [" == ", " != ", " < ", " > ", " <= ", " >= "]
                            .iter()
                            .any(|op| val_clean.contains(op))
                            && !val_clean.contains(" ? ")))
            {
                val_clean.to_owned()
            } else {
                format!(
                    "((uint64_t){} & 0x{mask:X}ULL)",
                    wrap_cast_atom_ssa(&args[1])
                )
            };
            let val_part_wrapped =
                if val_part.contains(' ') && strip_outer_parens(&val_part) == val_part {
                    format!("({val_part})")
                } else {
                    val_part.clone()
                };
            if is_zero_literal(dst_clean) && is_zero_literal(pos_clean) {
                return val_part_wrapped;
            }
            if is_zero_literal(pos_clean) {
                return format!(
                    "(((uint64_t){} & ~0x{mask:X}ULL) | {val_part_wrapped})",
                    wrap_cast_atom_ssa(&args[0]),
                );
            }
            return format!(
                "(((uint64_t){} & ~(0x{mask:X}ULL << ({pos_clean}))) | ({val_part} << ({pos_clean})))",
                wrap_cast_atom_ssa(&args[0]),
            );
        }
        return format!(
            "insert_{}_bits({})",
            usize::from(insn.inputs[1].size) * 8,
            args.join(", ")
        );
    }
    if insn.op == Op::UAddCarry && args.len() >= 2 {
        let bits = insn.inputs[0].size * 8;
        let ty = c_int_type(false, bits);
        let a = wrap_cast_atom_ssa(&args[0]);
        let b = wrap_cast_atom_ssa(&args[1]);
        return format!("((({ty})({a} + {b})) < ({ty}){a})");
    }
    if let Op::Vector(vop) = insn.op {
        let is_x86_16 = matches!(
            arch,
            zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
        ) && match vop {
            VectorOp::MoveMask(1) => insn.inputs.first().is_some_and(|v| v.size == 16),
            _ => insn.output.as_ref().is_some_and(|v| v.size == 16),
        };
        if is_x86_16 {
            let imm_shift = insn
                .note
                .as_deref()
                .and_then(|n| n.strip_prefix("imm_shift:"))
                .and_then(|s| s.parse::<u8>().ok());
            if let Some(imm) = imm_shift
                && !args.is_empty()
            {
                let imm_name = match vop {
                    VectorOp::Shl(2) => Some("_mm_slli_epi16"),
                    VectorOp::Shl(4) => Some("_mm_slli_epi32"),
                    VectorOp::Shl(8) => Some("_mm_slli_epi64"),
                    VectorOp::LShr(2) => Some("_mm_srli_epi16"),
                    VectorOp::LShr(4) => Some("_mm_srli_epi32"),
                    VectorOp::LShr(8) => Some("_mm_srli_epi64"),
                    VectorOp::AShr(2) => Some("_mm_srai_epi16"),
                    VectorOp::AShr(4) => Some("_mm_srai_epi32"),
                    _ => None,
                };
                if let Some(name) = imm_name {
                    return format!("{name}({}, {imm})", args[0]);
                }
            }
            if insn.note.as_deref() == Some("ps") && args.len() >= 2 {
                match vop {
                    VectorOp::UnpackLow(4) => {
                        return format!("_mm_unpacklo_ps({}, {})", args[0], args[1]);
                    }
                    VectorOp::UnpackHigh(4) => {
                        return format!("_mm_unpackhi_ps({}, {})", args[0], args[1]);
                    }
                    _ => {}
                }
            }
            if insn.note.as_deref() == Some("movlhps")
                && matches!(vop, VectorOp::UnpackLow(8))
                && args.len() >= 2
            {
                return format!("_mm_movelh_ps({}, {})", args[0], args[1]);
            }
            if insn.note.as_deref() == Some("movhlps")
                && matches!(vop, VectorOp::UnpackHigh(8))
                && args.len() >= 2
            {
                return format!("_mm_movehl_ps({}, {})", args[1], args[0]);
            }
            if insn.note.as_deref() == Some("loadh_ps")
                && matches!(vop, VectorOp::Insert { lane: 1, bytes: 8 })
                && args.len() >= 2
            {
                let mut ptr_arg = None;
                for pfx in ["*(const uint64_t *)", "*(uint64_t *)"] {
                    if let Some(rest) = args[1].trim().strip_prefix(pfx) {
                        ptr_arg = Some(wrap_cast_atom_ssa(rest));
                        break;
                    }
                }
                let p = ptr_arg.unwrap_or_else(|| format!("&({})", args[1].trim()));
                return format!("_mm_loadh_ps({}, {p})", args[0]);
            }
            let mm_name = match vop {
                VectorOp::Add(1) => Some("_mm_add_epi8"),
                VectorOp::Add(2) => Some("_mm_add_epi16"),
                VectorOp::Add(4) => Some("_mm_add_epi32"),
                VectorOp::Add(8) => Some("_mm_add_epi64"),
                VectorOp::Subtract(1) => Some("_mm_sub_epi8"),
                VectorOp::Subtract(2) => Some("_mm_sub_epi16"),
                VectorOp::Subtract(4) => Some("_mm_sub_epi32"),
                VectorOp::Subtract(8) => Some("_mm_sub_epi64"),
                VectorOp::Multiply(2) => Some("_mm_mullo_epi16"),
                VectorOp::Multiply(4) => Some("_mm_mullo_epi32"),
                VectorOp::MulU32To64 => Some("_mm_mul_epu32"),
                VectorOp::Equal(1) => Some("_mm_cmpeq_epi8"),
                VectorOp::Equal(2) => Some("_mm_cmpeq_epi16"),
                VectorOp::Equal(4) => Some("_mm_cmpeq_epi32"),
                VectorOp::Equal(8) => Some("_mm_cmpeq_epi64"),
                VectorOp::SignedGreater(1) => Some("_mm_cmpgt_epi8"),
                VectorOp::SignedGreater(2) => Some("_mm_cmpgt_epi16"),
                VectorOp::SignedGreater(4) => Some("_mm_cmpgt_epi32"),
                VectorOp::SignedGreater(8) => Some("_mm_cmpgt_epi64"),
                VectorOp::UnpackLow(1) => Some("_mm_unpacklo_epi8"),
                VectorOp::UnpackLow(2) => Some("_mm_unpacklo_epi16"),
                VectorOp::UnpackLow(4) => Some("_mm_unpacklo_epi32"),
                VectorOp::UnpackLow(8) => Some("_mm_unpacklo_epi64"),
                VectorOp::UnpackHigh(1) => Some("_mm_unpackhi_epi8"),
                VectorOp::UnpackHigh(2) => Some("_mm_unpackhi_epi16"),
                VectorOp::UnpackHigh(4) => Some("_mm_unpackhi_epi32"),
                VectorOp::UnpackHigh(8) => Some("_mm_unpackhi_epi64"),
                VectorOp::PackUnsignedSaturate(1) => Some("_mm_packus_epi16"),
                VectorOp::PackUnsignedSaturate(2) => Some("_mm_packus_epi32"),
                VectorOp::PackSignedSaturate(1) => Some("_mm_packs_epi16"),
                VectorOp::PackSignedSaturate(2) => Some("_mm_packs_epi32"),
                VectorOp::And => Some("_mm_and_si128"),
                VectorOp::AndNot => Some("_mm_andnot_si128"),
                VectorOp::Or => Some("_mm_or_si128"),
                VectorOp::Xor => Some("_mm_xor_si128"),
                VectorOp::MoveMask(1) => Some("_mm_movemask_epi8"),
                VectorOp::ShuffleBytes => Some("_mm_shuffle_epi8"),
                VectorOp::Shl(2) => Some("_mm_sll_epi16"),
                VectorOp::Shl(4) => Some("_mm_sll_epi32"),
                VectorOp::Shl(8) => Some("_mm_sll_epi64"),
                VectorOp::LShr(2) => Some("_mm_srl_epi16"),
                VectorOp::LShr(4) => Some("_mm_srl_epi32"),
                VectorOp::LShr(8) => Some("_mm_srl_epi64"),
                VectorOp::AShr(2) => Some("_mm_sra_epi16"),
                VectorOp::AShr(4) => Some("_mm_sra_epi32"),
                VectorOp::SMin(1) => Some("_mm_min_epi8"),
                VectorOp::SMin(2) => Some("_mm_min_epi16"),
                VectorOp::SMin(4) => Some("_mm_min_epi32"),
                VectorOp::SMax(1) => Some("_mm_max_epi8"),
                VectorOp::SMax(2) => Some("_mm_max_epi16"),
                VectorOp::SMax(4) => Some("_mm_max_epi32"),
                VectorOp::UMin(1) => Some("_mm_min_epu8"),
                VectorOp::UMin(2) => Some("_mm_min_epu16"),
                VectorOp::UMin(4) => Some("_mm_min_epu32"),
                VectorOp::UMax(1) => Some("_mm_max_epu8"),
                VectorOp::UMax(2) => Some("_mm_max_epu16"),
                VectorOp::UMax(4) => Some("_mm_max_epu32"),
                VectorOp::FAdd(4) => Some("_mm_add_ps"),
                VectorOp::FAdd(8) => Some("_mm_add_pd"),
                VectorOp::FSub(4) => Some("_mm_sub_ps"),
                VectorOp::FSub(8) => Some("_mm_sub_pd"),
                VectorOp::FMul(4) => Some("_mm_mul_ps"),
                VectorOp::FMul(8) => Some("_mm_mul_pd"),
                VectorOp::FDiv(4) => Some("_mm_div_ps"),
                VectorOp::FDiv(8) => Some("_mm_div_pd"),
                VectorOp::FMin(4) => Some("_mm_min_ps"),
                VectorOp::FMin(8) => Some("_mm_min_pd"),
                VectorOp::FMax(4) => Some("_mm_max_ps"),
                VectorOp::FMax(8) => Some("_mm_max_pd"),
                VectorOp::CvtI32ToF32 => Some("_mm_cvtepi32_ps"),
                VectorOp::CvtF32ToI32Trunc => Some("_mm_cvttps_epi32"),
                _ => None,
            };
            if let Some(name) = mm_name {
                return format!("{name}({})", args.join(", "));
            }
            match vop {
                VectorOp::Shuffle32(imm) if !args.is_empty() => {
                    return format!("_mm_shuffle_epi32({}, 0x{imm:02X})", args[0]);
                }
                VectorOp::ShuffleLow16(imm) if !args.is_empty() => {
                    return format!("_mm_shufflelo_epi16({}, 0x{imm:02X})", args[0]);
                }
                VectorOp::ShuffleHigh16(imm) if !args.is_empty() => {
                    return format!("_mm_shufflehi_epi16({}, 0x{imm:02X})", args[0]);
                }
                VectorOp::ShuffleFloat32(imm) if args.len() >= 2 => {
                    return format!("_mm_shuffle_ps({}, {}, 0x{imm:02X})", args[0], args[1]);
                }
                VectorOp::ShiftBytesLeft(n) if !args.is_empty() => {
                    return format!("_mm_slli_si128({}, {n})", args[0]);
                }
                VectorOp::ShiftBytesRight(n) if !args.is_empty() => {
                    return format!("_mm_srli_si128({}, {n})", args[0]);
                }
                _ => {}
            }
        }
        match vop {
            VectorOp::Extract { lane: 0, bytes: 8 } if !args.is_empty() => {
                return format!("((uint64_t){})", wrap_cast_atom_ssa(&args[0]));
            }
            VectorOp::Extract { lane: 1, bytes: 8 } if !args.is_empty() => {
                return format!(
                    "((uint64_t)((unsigned __int128){} >> 64))",
                    wrap_cast_atom_ssa(&args[0])
                );
            }
            VectorOp::Insert { lane: 1, bytes: 8 } if args.len() >= 2 => {
                return format!(
                    "(((unsigned __int128)(uint64_t){}) | ((unsigned __int128)(uint64_t){} << 64))",
                    wrap_cast_atom_ssa(&args[0]),
                    wrap_cast_atom_ssa(&args[1])
                );
            }
            VectorOp::UnpackLow(8) if args.len() >= 2 => {
                return format!(
                    "(((unsigned __int128)(uint64_t){}) | ((unsigned __int128)(uint64_t){} << 64))",
                    wrap_cast_atom_ssa(&args[0]),
                    wrap_cast_atom_ssa(&args[1])
                );
            }
            VectorOp::UnpackHigh(8) if args.len() >= 2 => {
                return format!(
                    "(((unsigned __int128)(uint64_t)((unsigned __int128){} >> 64)) | ((unsigned __int128)(uint64_t)((unsigned __int128){} >> 64) << 64))",
                    wrap_cast_atom_ssa(&args[0]),
                    wrap_cast_atom_ssa(&args[1])
                );
            }
            _ => {}
        }
    }
    if insn.op == Op::UMulH && args.len() >= 2 {
        let bytes = insn.inputs[0].size;
        let a = wrap_cast_atom_ssa(&args[0]);
        let b = wrap_cast_atom_ssa(&args[1]);
        if bytes <= 4 {
            return format!(
                "((uint32_t)(((uint64_t)(uint32_t){a} * (uint64_t)(uint32_t){b}) >> 32))"
            );
        }
        return format!(
            "((uint64_t)(((__uint128_t)(uint64_t){a} * (__uint128_t)(uint64_t){b}) >> 64))"
        );
    }
    if insn.op == Op::SMulH && args.len() >= 2 {
        let bytes = insn.inputs[0].size;
        let a = wrap_cast_atom_ssa(&args[0]);
        let b = wrap_cast_atom_ssa(&args[1]);
        if bytes <= 4 {
            return format!("((int32_t)(((int64_t)(int32_t){a} * (int64_t)(int32_t){b}) >> 32))");
        }
        return format!("((int64_t)(((__int128_t)(int64_t){a} * (__int128_t)(int64_t){b}) >> 64))");
    }
    let name = match insn.op {
        Op::Arm64Flags(kind) => {
            if matches!(
                arch,
                zeus_core::arch::Architecture::Arm | zeus_core::arch::Architecture::Thumb
            ) {
                kind.name().replace("arm64_", "arm_")
            } else {
                kind.name().to_owned()
            }
        }
        Op::Arm64Condition(kind) => {
            let prefix = if matches!(
                arch,
                zeus_core::arch::Architecture::Arm | zeus_core::arch::Architecture::Thumb
            ) {
                "arm"
            } else {
                "arm64"
            };
            format!("{prefix}_{}", kind.suffix())
        }
        Op::X86Flags(kind) => kind.name().to_owned(),
        Op::X86Condition(kind) => format!("x86_{}", kind.suffix()),
        Op::X86Divide { signed } => format!(
            "x86_{}div{}",
            if signed { "i" } else { "" },
            insn.inputs[0].size * 8,
        ),
        Op::UAddCarry => format!("carry_out_u{}", insn.inputs[0].size * 8),
        Op::UMulH => format!("umulh_u{}", insn.inputs[0].size * 8),
        Op::SMulH => format!("smulh_i{}", insn.inputs[0].size * 8),
        Op::Vector(operation) => operation.name(),
        _ => unreachable!("expected a ZIR intrinsic"),
    };
    let operands = args.join(", ");
    format!("{name}({operands})")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_safe_void_ptr_externs(
    hir: &HirFunction,
    texts: &[String],
    called_externs: &BTreeMap<String, String>,
    var_c_types: &BTreeMap<String, String>,
    field_types: &BTreeMap<(String, String), String>,
    ret_c_type: &str,
    self_fn_ident: &str,
    param_decls: &[(String, String)],
    library: &TypeLibrary,
) -> BTreeSet<String> {
    let mut cands: BTreeSet<String> = BTreeSet::new();
    for (cname, cty) in called_externs {
        if (cty == "uintptr_t" || is_pointer_c_type(cty))
            && cname != self_fn_ident
            && !is_c_preamble_std_func(cname)
            && !cname.starts_with("__builtin_")
            && !cname.starts_with("__atomic_")
            && !cname.starts_with("vector_")
            && !cname.starts_with("_mm_")
            && !cname.starts_with("arm64_")
            && !cname.starts_with("arm_")
            && !cname.starts_with("x86_")
            && !cname.starts_with("intrinsic_")
            && !param_decls.iter().any(|(p, _)| p == cname)
            && !matches!(
                cname.as_str(),
                "opaque"
                    | "block_invoke"
                    | "bit_cast"
                    | "rol64"
                    | "ror64"
                    | "rol32"
                    | "ror32"
                    | "bswap32"
                    | "bswap64"
                    | "popcount"
                    | "ctz"
                    | "clz"
            )
            && !library
                .get_function_with_builtins(cname)
                .is_some_and(|sig| !matches!(sig.return_type.as_ref(), TypeKind::Pointer(_)))
        {
            cands.insert(cname.clone());
        }
    }
    for expr in &hir.expressions {
        if let ExpressionKind::Call { target, .. } = &expr.kind {
            let clean = crate::identifier(target.trim_matches('"'));
            if !clean.is_empty()
                && !called_externs
                    .get(&clean)
                    .is_some_and(|t| t != "uintptr_t" && !is_pointer_c_type(t))
                && clean != self_fn_ident
                && !is_c_preamble_std_func(&clean)
                && !clean.starts_with("__builtin_")
                && !clean.starts_with("__atomic_")
                && !clean.starts_with("vector_")
                && !clean.starts_with("arm64_")
                && !clean.starts_with("arm_")
                && !clean.starts_with("x86_")
                && !clean.starts_with("intrinsic_")
                && !param_decls.iter().any(|(p, _)| p == &clean)
                && !library
                    .get_function_with_builtins(&clean)
                    .is_some_and(|sig| !matches!(sig.return_type.as_ref(), TypeKind::Pointer(_)))
            {
                cands.insert(clean);
            }
        }
    }
    if cands.is_empty() {
        return BTreeSet::new();
    }

    let mut pos_ptr: BTreeSet<String> = BTreeSet::new();
    let mut disq: BTreeSet<String> = BTreeSet::new();
    let ret_is_ptr = is_pointer_c_type(ret_c_type) && !ret_c_type.contains("(*)");

    for txt in texts {
        let trimmed = txt.trim();
        let assign_lhs = split_top_level_assign(trimmed).map(|(lhs, rhs)| (lhs.trim(), rhs.trim()));
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_q {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_q = Some(b);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                if !cands.contains(ident) || disq.contains(ident) {
                    continue;
                }
                let before = trimmed[..start].trim_end();
                if before.ends_with('.') || before.ends_with("->") {
                    continue;
                }
                let rest = trimmed[i..].trim_start();
                let ws = trimmed[i..].len() - rest.len();
                if !rest.starts_with('(') {
                    continue;
                }
                let open_pos = i + ws;
                let mut depth = 0usize;
                let mut q2: Option<u8> = None;
                let mut close_pos = None;
                let mut k = open_pos;
                while k < bytes.len() {
                    if let Some(q) = q2 {
                        if bytes[k] == b'\\' && k + 1 < bytes.len() {
                            k += 2;
                            continue;
                        }
                        if bytes[k] == q {
                            q2 = None;
                        }
                        k += 1;
                        continue;
                    }
                    if bytes[k] == b'"' || bytes[k] == b'\'' {
                        q2 = Some(bytes[k]);
                    } else if bytes[k] == b'(' || bytes[k] == b'[' {
                        depth += 1;
                    } else if bytes[k] == b')' || bytes[k] == b']' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && bytes[k] == b')' {
                            close_pos = Some(k);
                            break;
                        }
                    }
                    k += 1;
                }
                let Some(cpos) = close_pos else {
                    disq.insert(ident.to_owned());
                    continue;
                };
                let after = trimmed[cpos + 1..].trim_start();
                let mut eff_before = before;
                let mut eff_after = after;
                while eff_before.ends_with('(') && eff_after.starts_with(')') {
                    eff_before = eff_before[..eff_before.len() - 1].trim_end();
                    eff_after = eff_after[1..].trim_start();
                }
                let discard_stmt = eff_before.is_empty() && eff_after == ";";
                let (cast_wrap, _) = preceding_explicit_cast(eff_before, eff_after);
                let explicit_ptr_cast = cast_wrap
                    .as_deref()
                    .is_some_and(|ct| is_pointer_c_type(ct) && !ct.contains("(*)"));
                let null_cmp = ((eff_after.starts_with("== 0")
                    || eff_after.starts_with("!= 0")
                    || eff_after.starts_with("== NULL")
                    || eff_after.starts_with("!= NULL"))
                    && (eff_before.is_empty()
                        || eff_before.ends_with(['(', ',', ';', '=', '?', ':'])
                        || eff_before.ends_with("&&")
                        || eff_before.ends_with("||")))
                    || ((eff_before.ends_with("0 ==") || eff_before.ends_with("0 !="))
                        && (eff_after.is_empty()
                            || eff_after.starts_with([')', ',', ';', '?', ':'])
                            || eff_after.starts_with("&&")
                            || eff_after.starts_with("||")));
                let ptr_assign = assign_lhs.is_some_and(|(lhs, rhs)| {
                    let rt = strip_outer_parens(rhs.trim_end_matches(';').trim()).trim();
                    let call_slice = trimmed[start..=cpos].trim();
                    rt == call_slice
                        && expr_c_type_with_fields(lhs, var_c_types, field_types)
                            .as_deref()
                            .is_some_and(|lt| is_pointer_c_type(lt) && !lt.contains("(*)"))
                });
                let ptr_return = ret_is_ptr && eff_before == "return" && eff_after == ";";

                if explicit_ptr_cast || ptr_assign || ptr_return {
                    pos_ptr.insert(ident.to_owned());
                } else if !discard_stmt && !null_cmp {
                    disq.insert(ident.to_owned());
                }
                // Continue scanning inside call arguments normally (i already past `ident`)!
                continue;
            }
            i += 1;
        }
    }

    pos_ptr.difference(&disq).cloned().collect()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn promote_semantic_local_types(
    hir: &HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    local_struct_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
    pointer_bytes: u16,
) {
    let texts = collect_hir_stmt_texts(hir);
    promote_semantic_local_types_with_texts(
        hir,
        &texts,
        var_c_types,
        raw_local_vars,
        param_decls,
        stack_buffer_names,
        local_struct_names,
        ret_c_type,
        field_types,
        void_ptr_externs,
        pointer_bytes,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn promote_semantic_local_types_with_texts(
    _hir: &HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    local_struct_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
    pointer_bytes: u16,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let is_param = |name: &str| param_decls.iter().any(|(p, _)| p == name);
    let eligible_base = |name: &str| {
        raw_names.contains(name)
            && !name.starts_with("g_")
            && !stack_buffer_names.contains(name)
            && !local_struct_names.contains(name)
            && !is_param(name)
    };

    let str_cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| eligible_base(n) && matches!(t.trim(), "uint8_t *" | "int8_t *"))
        .map(|(n, _)| n.clone())
        .collect();
    let ptr_cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            eligible_base(n)
                && matches!(
                    t.trim(),
                    "uint8_t *"
                        | "int8_t *"
                        | "uint64_t *"
                        | "int64_t *"
                        | "uint32_t *"
                        | "int32_t *"
                )
        })
        .map(|(n, _)| n.clone())
        .collect();
    let bool_cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            eligible_base(n)
                && matches!(
                    t.trim(),
                    "uint8_t" | "int8_t" | "uint32_t" | "int32_t" | "uint64_t" | "int64_t"
                )
        })
        .map(|(n, _)| n.clone())
        .collect();
    let u64_cands: BTreeSet<String> = if pointer_bytes == 8 {
        var_c_types
            .iter()
            .filter(|(n, t)| eligible_base(n) && t.trim() == "uint64_t")
            .map(|(n, _)| n.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    let int_to_void_ptr_cands: BTreeSet<String> = if pointer_bytes == 8 {
        var_c_types
            .iter()
            .filter(|(n, t)| {
                eligible_base(n) && matches!(t.trim(), "uint64_t" | "int64_t" | "uintptr_t")
            })
            .map(|(n, _)| n.clone())
            .collect()
    } else {
        BTreeSet::new()
    };

    let has_existing_void_local = raw_local_vars
        .iter()
        .any(|i| matches!(i.c_type.trim(), "void *" | "const void *"));
    if str_cands.is_empty()
        && ptr_cands.is_empty()
        && bool_cands.is_empty()
        && u64_cands.is_empty()
        && int_to_void_ptr_cands.is_empty()
        && !has_existing_void_local
    {
        return;
    }

    fn unwrap_cast_prefix(mut s: &str) -> &str {
        loop {
            let t = strip_outer_parens(s).trim();
            if let Some(rest) = t.strip_prefix('(')
                && let Some(close) = rest.find(')')
            {
                let cty = rest[..close].trim();
                let is_scalar_or_ptr_cast = cty.ends_with('*')
                    || matches!(
                        cty,
                        "bool"
                            | "uint8_t"
                            | "int8_t"
                            | "uint16_t"
                            | "int16_t"
                            | "uint32_t"
                            | "int32_t"
                            | "uint64_t"
                            | "int64_t"
                            | "uintptr_t"
                            | "size_t"
                    );
                if is_scalar_or_ptr_cast {
                    s = rest[close + 1..].trim();
                    continue;
                }
            }
            return t;
        }
    }
    let is_c_str_rhs = |rhs: &str| -> bool {
        let inner = unwrap_cast_prefix(rhs);
        if (inner.starts_with('"') && inner.ends_with('"')) || matches!(inner, "0" | "NULL") {
            return true;
        }
        const STR_FNS: &[&str] = &[
            "strdup",
            "strndup",
            "getenv",
            "strerror",
            "strchr",
            "strrchr",
            "strstr",
            "strpbrk",
            "dcgettext",
            "dgettext",
            "gettext",
            "dlerror",
            "setlocale",
        ];
        STR_FNS.iter().any(|f| {
            inner
                .strip_prefix(f)
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        })
    };
    let is_bool_rhs = |rhs: &str| -> bool {
        let t = strip_outer_parens(rhs).trim();
        let inner = unwrap_cast_prefix(t);
        if matches!(inner, "0" | "1" | "true" | "false") {
            return true;
        }
        if inner.starts_with('!') && !inner.starts_with("!=") {
            return true;
        }
        let mut depth = 0usize;
        let bytes = inner.as_bytes();
        let mut has_cmp = false;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b'<' if depth == 0 && bytes[i..].starts_with(b"<<") => return false,
                b'>' if depth == 0 && bytes[i..].starts_with(b">>") => return false,
                b'-' if depth == 0 && bytes[i..].starts_with(b"->") => {
                    i += 2;
                    continue;
                }
                b'=' | b'!' | b'<' | b'>' if depth == 0 => {
                    if bytes[i..].starts_with(b"==")
                        || bytes[i..].starts_with(b"!=")
                        || bytes[i..].starts_with(b"<=")
                        || bytes[i..].starts_with(b">=")
                        || (bytes[i] == b'<' && !bytes[i..].starts_with(b"<<"))
                        || (bytes[i] == b'>'
                            && !bytes[i..].starts_with(b">>")
                            && !(i > 0 && bytes[i - 1] == b'-'))
                    {
                        has_cmp = true;
                        break;
                    }
                }
                b'&' if depth == 0 => {
                    if bytes[i..].starts_with(b"&&") {
                        has_cmp = true;
                        break;
                    }
                    return false;
                }
                b'|' if depth == 0 => {
                    if bytes[i..].starts_with(b"||") {
                        has_cmp = true;
                        break;
                    }
                    return false;
                }
                b'^' | b'~' if depth == 0 => return false,
                b'+' | b'-' | b'*' | b'/' | b'%' | b'?' | b':' if depth == 0 => return false,
                _ => {}
            }
            i += 1;
        }
        has_cmp
    };
    let is_size_expr = |rhs: &str| -> bool {
        let inner = unwrap_cast_prefix(rhs);
        const SIZE_FNS: &[&str] = &[
            "strlen", "strnlen", "strcspn", "strspn", "fread", "fwrite", "wcslen",
        ];
        SIZE_FNS.iter().any(|f| {
            inner
                .strip_prefix(f)
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        }) || inner.starts_with("sizeof(")
    };

    let is_void_ptr_fn_call = |expr: &str| -> bool {
        let inner = strip_outer_parens(expr).trim();
        const BASE_VOID_PTR_FNS: &[&str] = &[
            "malloc",
            "calloc",
            "realloc",
            "aligned_alloc",
            "memcpy",
            "memmove",
            "memset",
            "memchr",
            "bsearch",
            "HeapAlloc",
            "HeapReAlloc",
            "VirtualAlloc",
            "LocalAlloc",
        ];
        BASE_VOID_PTR_FNS.iter().any(|f| {
            inner
                .strip_prefix(f)
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        }) || void_ptr_externs.iter().any(|f| {
            inner
                .strip_prefix(f.as_str())
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        })
    };
    let is_ptr_init_rhs = |rhs: &str| -> (bool, bool) {
        let mut cur = strip_outer_parens(rhs).trim();
        if is_zero_literal(cur) {
            return (true, false);
        }
        loop {
            if let Some(rest) = cur.strip_prefix('(')
                && let Some(close) = rest.find(')')
            {
                let cty = rest[..close].trim();
                let unwrap_ok = (cty.ends_with('*') && !cty.contains("(*)"))
                    || matches!(cty, "uintptr_t" | "intptr_t" | "uint64_t" | "int64_t");
                let after = rest[close + 1..].trim();
                if unwrap_ok && !after.is_empty() {
                    let mut d = 0usize;
                    let mut in_q = false;
                    let mut has_binop = false;
                    let ab = after.as_bytes();
                    let mut j = 0usize;
                    while j < ab.len() {
                        if (ab[j] == b'"' || ab[j] == b'\'') && (j == 0 || ab[j - 1] != b'\\') {
                            in_q = !in_q;
                        } else if !in_q {
                            match ab[j] {
                                b'(' | b'[' => d += 1,
                                b')' | b']' => d = d.saturating_sub(1),
                                b'-' if d == 0 && ab.get(j + 1) == Some(&b'>') => j += 1,
                                b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'|' | b'?' | b':'
                                | b'<' | b'>'
                                    if d == 0 =>
                                {
                                    has_binop = true;
                                    break;
                                }
                                b'&' if d == 0 && j > 0 => {
                                    has_binop = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                        j += 1;
                    }
                    if !has_binop {
                        cur = strip_outer_parens(after).trim();
                        continue;
                    }
                }
            }
            break;
        }
        if is_zero_literal(cur) {
            return (true, false);
        }
        if cur.starts_with('&') && !cur.starts_with("&&") {
            return (true, true);
        }
        if is_void_ptr_fn_call(cur) {
            return (true, true);
        }
        if let Some(ty) = expr_c_type_with_fields(cur, var_c_types, field_types)
            && is_pointer_c_type(&ty)
            && !ty.contains("(*)")
        {
            return (true, true);
        }
        (false, false)
    };
    let ret_is_nonfn_ptr = is_pointer_c_type(ret_c_type) && !ret_c_type.contains("(*)");

    let mut str_assign_ok: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    let mut bool_assign_ok: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    let mut int_ptr_assign_ok: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut ptr_disq: BTreeSet<String> = BTreeSet::new();
    let mut str_disq: BTreeSet<String> = BTreeSet::new();
    let mut bool_disq: BTreeSet<String> = BTreeSet::new();
    let mut u64_disq: BTreeSet<String> = BTreeSet::new();
    let mut int_ptr_disq: BTreeSet<String> = BTreeSet::new();
    let mut size_evidence: BTreeSet<String> = BTreeSet::new();
    let mut uptr_evidence: BTreeSet<String> = BTreeSet::new();
    let mut explicit_uptr_assign: BTreeSet<String> = BTreeSet::new();
    let mut used_vars: BTreeSet<String> = BTreeSet::new();
    let mut read_vars: BTreeSet<String> = BTreeSet::new();

    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
        {
            let r_bare = strip_outer_parens(ret_rhs).trim();
            if int_to_void_ptr_cands.contains(r_bare) && !ret_is_nonfn_ptr {
                int_ptr_disq.insert(r_bare.to_owned());
            }
        }
        if let Some((lhs, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs).trim();
            let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
            if str_cands.contains(lhs_t) {
                let entry = str_assign_ok.entry(lhs_t.to_owned()).or_insert((0, true));
                entry.0 += 1;
                if !is_c_str_rhs(rhs_t) {
                    entry.1 = false;
                }
            }
            if bool_cands.contains(lhs_t) {
                let entry = bool_assign_ok.entry(lhs_t.to_owned()).or_insert((0, true));
                entry.0 += 1;
                if !is_bool_rhs(rhs_t) {
                    entry.1 = false;
                }
            }
            if int_to_void_ptr_cands.contains(lhs_t) {
                let rhs_clean = strip_outer_parens(rhs_t).trim();
                if rhs_clean.starts_with("(uintptr_t)") || rhs_clean.starts_with("(intptr_t)") {
                    explicit_uptr_assign.insert(lhs_t.to_owned());
                }
                let (ok, pos) = is_ptr_init_rhs(rhs_t);
                let entry = int_ptr_assign_ok
                    .entry(lhs_t.to_owned())
                    .or_insert((false, true));
                entry.0 |= pos;
                if !ok {
                    entry.1 = false;
                }
            }
            let r_bare = strip_outer_parens(rhs_t).trim();
            if int_to_void_ptr_cands.contains(r_bare)
                && !int_ptr_disq.contains(r_bare)
                && !expr_c_type_with_fields(lhs_t, var_c_types, field_types)
                    .as_deref()
                    .is_some_and(|t| is_pointer_c_type(t) && !t.contains("(*)"))
            {
                int_ptr_disq.insert(r_bare.to_owned());
            }
            if u64_cands.contains(lhs_t) {
                if is_size_expr(rhs_t) {
                    size_evidence.insert(lhs_t.to_owned());
                } else if rhs_t.contains("(uintptr_t)") {
                    uptr_evidence.insert(lhs_t.to_owned());
                }
            }
        }
        // Scan identifier occurrences for derefs, address-of, arithmetic, signed/bitops, casts.
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                let before = trimmed[..start].trim_end();
                let after = trimmed[i..].trim_start();
                let is_field = before.ends_with('.') || before.ends_with("->");
                if is_field || after.starts_with('(') {
                    continue;
                }
                used_vars.insert(ident.to_owned());

                let paren_wrapped = before.ends_with('(') && after.starts_with(')');
                let (b_chk, a_chk) = if paren_wrapped {
                    (
                        before[..before.len() - 1].trim_end(),
                        after[1..].trim_start(),
                    )
                } else {
                    (before, after)
                };
                let is_bare_lhs_write = {
                    let b_trimmed =
                        before.trim_matches(|c: char| c == '(' || c.is_ascii_whitespace());
                    let a_trimmed =
                        after.trim_start_matches(|c: char| c == ')' || c.is_ascii_whitespace());
                    b_trimmed.is_empty()
                        && a_trimmed.starts_with('=')
                        && !a_trimmed.starts_with("==")
                };
                if !is_bare_lhs_write {
                    read_vars.insert(ident.to_owned());
                }
                let addr_taken = before.ends_with('&') && !before.ends_with("&&");
                let ptr_arith = (b_chk.ends_with('+') && !b_chk.ends_with("++"))
                    || (b_chk.ends_with('-') && !b_chk.ends_with("--") && !b_chk.ends_with("->"))
                    || (a_chk.starts_with('+') && !a_chk.starts_with("++"))
                    || (a_chk.starts_with('-')
                        && !a_chk.starts_with("--")
                        && !a_chk.starts_with("->"));
                let derefed_cast_prefix = {
                    let b_no_paren = before.trim_end_matches('(').trim_end();
                    if b_no_paren.ends_with("*)")
                        && let Some(open_p) = b_no_paren.rfind('(')
                    {
                        b_no_paren[..open_p].trim_end().ends_with('*')
                    } else {
                        false
                    }
                };
                let derefed = {
                    let b_no_paren = before.trim_end_matches('(').trim_end();
                    a_chk.starts_with('[')
                        || a_chk.starts_with("->")
                        || b_no_paren.ends_with('*')
                        || derefed_cast_prefix
                };
                if addr_taken {
                    str_disq.insert(ident.to_owned());
                    ptr_disq.insert(ident.to_owned());
                    bool_disq.insert(ident.to_owned());
                    u64_disq.insert(ident.to_owned());
                }
                let ord_cmp = (b_chk.ends_with('<') && !b_chk.ends_with("<<"))
                    || (b_chk.ends_with('>') && !b_chk.ends_with(">>") && !b_chk.ends_with("->"))
                    || b_chk.ends_with("<=")
                    || b_chk.ends_with(">=")
                    || (a_chk.starts_with('<') && !a_chk.starts_with("<<"))
                    || (a_chk.starts_with('>') && !a_chk.starts_with(">>"))
                    || a_chk.starts_with("<=")
                    || a_chk.starts_with(">=");
                if ptr_cands.contains(ident) && (derefed || ptr_arith || ord_cmp) {
                    ptr_disq.insert(ident.to_owned());
                }
                if str_cands.contains(ident) {
                    let b_no_paren = before.trim_end_matches('(').trim_end();
                    if b_no_paren.ends_with("*)")
                        && !b_no_paren.ends_with("(uint8_t *)")
                        && !b_no_paren.ends_with("(int8_t *)")
                        && !b_no_paren.ends_with("(char *)")
                    {
                        str_disq.insert(ident.to_owned());
                    }
                    if before.ends_with("->") || after.starts_with("->") {
                        str_disq.insert(ident.to_owned());
                    }
                }
                if bool_cands.contains(ident) {
                    let op_before = before.ends_with(['+', '-', '*', '/', '%', '&', '|', '^', '~'])
                        && !before.ends_with("&&")
                        && !before.ends_with("||")
                        && !before.ends_with("!=")
                        && !before.ends_with("->");
                    let op_after = after.starts_with(['+', '-', '*', '/', '%', '&', '|', '^'])
                        && !after.starts_with("&&")
                        && !after.starts_with("||");
                    let cmp_ord = before.ends_with(['<', '>']) && !before.ends_with("->")
                        || after.starts_with(['<', '>'])
                        || before.ends_with("<=")
                        || before.ends_with(">=")
                        || after.starts_with("<=")
                        || after.starts_with(">=");
                    let shift = before.ends_with("<<")
                        || before.ends_with(">>")
                        || after.starts_with("<<")
                        || after.starts_with(">>");
                    let compound = after.starts_with("+=")
                        || after.starts_with("-=")
                        || after.starts_with("*=")
                        || after.starts_with("/=")
                        || after.starts_with("|=")
                        || after.starts_with("&=")
                        || after.starts_with("^=")
                        || after.starts_with("++")
                        || after.starts_with("--")
                        || before.ends_with("++")
                        || before.ends_with("--");
                    if op_before || op_after || cmp_ord || shift || compound || derefed {
                        bool_disq.insert(ident.to_owned());
                    }
                }
                if u64_cands.contains(ident) {
                    // Check if cast to a pointer `(T *)ident` -> uintptr_t evidence.
                    let b_no_paren = before.trim_end_matches('(').trim_end();
                    if b_no_paren.ends_with("*)") {
                        uptr_evidence.insert(ident.to_owned());
                    }
                    // Signed ordering/division disqualifies size_t.
                    if after.starts_with("/ ") || after.starts_with(">>") {
                        u64_disq.insert(ident.to_owned());
                    }
                }
                if int_to_void_ptr_cands.contains(ident) && !int_ptr_disq.contains(ident) {
                    if derefed {
                        int_ptr_disq.insert(ident.to_owned());
                        continue;
                    }
                    let (cast_wrap, _) = preceding_explicit_cast(before, after);
                    if let Some(ct) = cast_wrap {
                        let safe_cast = (ct.ends_with('*') && !ct.contains("(*)"))
                            || matches!(
                                ct.as_str(),
                                "uintptr_t" | "intptr_t" | "uint64_t" | "int64_t"
                            );
                        if !safe_cast {
                            int_ptr_disq.insert(ident.to_owned());
                        }
                    } else {
                        let any_arith_bit = (b_chk
                            .ends_with(['+', '-', '*', '/', '%', '&', '|', '^', '~'])
                            && !b_chk.ends_with("&&")
                            && !b_chk.ends_with("||")
                            && !b_chk.ends_with("!=")
                            && !b_chk.ends_with("->"))
                            || (a_chk.starts_with(['+', '-', '*', '/', '%', '&', '|', '^'])
                                && !a_chk.starts_with("&&")
                                && !a_chk.starts_with("||"))
                            || b_chk.ends_with("<<")
                            || b_chk.ends_with(">>")
                            || a_chk.starts_with("<<")
                            || a_chk.starts_with(">>")
                            || a_chk.starts_with("+=")
                            || a_chk.starts_with("-=")
                            || a_chk.starts_with("*=")
                            || a_chk.starts_with("/=")
                            || a_chk.starts_with("|=")
                            || a_chk.starts_with("&=")
                            || a_chk.starts_with("^=")
                            || a_chk.starts_with("++")
                            || a_chk.starts_with("--")
                            || b_chk.ends_with("++")
                            || b_chk.ends_with("--");
                        let tern_adj = before.ends_with(['?', ':']) || after.starts_with(':');
                        let bad_eq_partner = {
                            let is_eq_rhs_ok = |rest: &str| {
                                let r = rest.trim_start();
                                let tok = r
                                    .split([' ', '\t', ')', ';', ',', '&', '|', '?', ':'])
                                    .next()
                                    .unwrap_or("");
                                is_zero_literal(tok)
                                    || expr_c_type_with_fields(tok, var_c_types, field_types)
                                        .is_some_and(|t| {
                                            is_pointer_c_type(&t) && !t.contains("(*)")
                                        })
                            };
                            let is_eq_lhs_ok = |lhs_part: &str| {
                                let l = lhs_part.trim_end();
                                let tok = l
                                    .rsplit([' ', '\t', '(', ';', ',', '&', '|', '?', ':'])
                                    .next()
                                    .unwrap_or("");
                                is_zero_literal(tok)
                                    || expr_c_type_with_fields(tok, var_c_types, field_types)
                                        .is_some_and(|t| {
                                            is_pointer_c_type(&t) && !t.contains("(*)")
                                        })
                            };
                            if let Some(r) = a_chk
                                .strip_prefix("==")
                                .or_else(|| a_chk.strip_prefix("!="))
                            {
                                !is_eq_rhs_ok(r)
                            } else if let Some(l) = b_chk
                                .strip_suffix("==")
                                .or_else(|| b_chk.strip_suffix("!="))
                            {
                                !is_eq_lhs_ok(l)
                            } else {
                                false
                            }
                        };
                        let bad_stdlib_arg = enclosing_call_arg_slot(trimmed, start).is_some_and(
                            |(callee, slot)| {
                                if !is_c_preamble_std_func(callee) {
                                    return matches!(
                                        callee,
                                        "__sprintf_chk" | "__snprintf_chk" | "__memcpy_chk"
                                    );
                                }
                                !matches!(
                                    (callee, slot),
                                    ("memcpy" | "memmove" | "memcmp" | "bsearch", 0 | 1)
                                        | ("memset" | "memchr" | "free" | "realloc" | "qsort", 0)
                                        | (
                                            "strcmp"
                                                | "strncmp"
                                                | "strstr"
                                                | "strpbrk"
                                                | "strtok"
                                                | "strspn"
                                                | "strcspn"
                                                | "strcpy"
                                                | "strncpy"
                                                | "strcat"
                                                | "strncat"
                                                | "fopen"
                                                | "setenv"
                                                | "rename",
                                            0 | 1
                                        )
                                        | (
                                            "strlen"
                                                | "strchr"
                                                | "strrchr"
                                                | "strdup"
                                                | "fputs"
                                                | "puts"
                                                | "atoi"
                                                | "atol"
                                                | "strtol"
                                                | "strtoul"
                                                | "getenv"
                                                | "unlink"
                                                | "remove"
                                                | "access"
                                                | "stat"
                                                | "open"
                                                | "creat"
                                                | "chdir"
                                                | "mkdir"
                                                | "rmdir"
                                                | "opendir",
                                            0
                                        )
                                )
                            },
                        );
                        if addr_taken
                            || derefed
                            || ord_cmp
                            || any_arith_bit
                            || tern_adj
                            || bad_eq_partner
                            || bad_stdlib_arg
                        {
                            int_ptr_disq.insert(ident.to_owned());
                        }
                    }
                }
                continue;
            }
            i += 1;
        }
    }

    let mut apply_type = |name: &str, new_ty: &str| {
        var_c_types.insert(name.to_owned(), new_ty.to_owned());
        for info in raw_local_vars.iter_mut() {
            if info.display_name == name {
                info.c_type = new_ty.to_owned();
            }
        }
    };

    for name in &str_cands {
        if !str_disq.contains(name)
            && str_assign_ok
                .get(name)
                .is_some_and(|&(cnt, ok)| cnt >= 1 && ok)
        {
            apply_type(name, "char *");
            continue;
        }
        if ptr_cands.contains(name) && used_vars.contains(name) && !ptr_disq.contains(name) {
            apply_type(name, "void *");
        }
    }
    for name in &ptr_cands {
        if str_cands.contains(name) {
            continue;
        }
        if used_vars.contains(name) && !ptr_disq.contains(name) {
            apply_type(name, "void *");
        }
    }
    let mut promoted_bools: BTreeSet<String> = BTreeSet::new();
    for name in &bool_cands {
        if !bool_disq.contains(name)
            && bool_assign_ok
                .get(name)
                .is_some_and(|&(cnt, ok)| cnt >= 1 && ok)
        {
            promoted_bools.insert(name.clone());
            apply_type(name, "bool");
        }
    }
    let mut promoted_int_ptrs: BTreeSet<String> = BTreeSet::new();
    for name in &int_to_void_ptr_cands {
        if !promoted_bools.contains(name)
            && used_vars.contains(name)
            && !int_ptr_disq.contains(name)
            && (!explicit_uptr_assign.contains(name) || read_vars.contains(name))
            && int_ptr_assign_ok.get(name) == Some(&(true, true))
        {
            promoted_int_ptrs.insert(name.clone());
            apply_type(name, "void *");
        }
    }
    for name in &u64_cands {
        if promoted_bools.contains(name)
            || promoted_int_ptrs.contains(name)
            || u64_disq.contains(name)
        {
            continue;
        }
        if size_evidence.contains(name) {
            apply_type(name, "size_t");
        } else if uptr_evidence.contains(name) {
            apply_type(name, "uintptr_t");
        }
    }

    // Final safety invariant: no local variable may remain `void *` / `const void *` if any
    // bare expression dereferences it (`*v`, `v[i]`, `v->f`) or performs bare pointer arithmetic
    // or ordered comparison (`<`, `>`, `<=`, `>=`) on it, which is invalid in C11.
    let void_ptr_locals: BTreeSet<String> = raw_local_vars
        .iter()
        .filter(|info| {
            let n = info.display_name.as_str();
            !n.starts_with("g_")
                && !stack_buffer_names.contains(n)
                && !local_struct_names.contains(n)
                && !param_decls.iter().any(|(p, _)| p == n)
                && (matches!(info.c_type.trim(), "void *" | "const void *")
                    || var_c_types
                        .get(n)
                        .is_some_and(|t| matches!(t.trim(), "void *" | "const void *")))
        })
        .map(|info| info.display_name.clone())
        .collect();
    if !void_ptr_locals.is_empty() {
        let mut unsafe_void_locals: BTreeSet<String> = BTreeSet::new();
        for txt in texts {
            let trimmed = txt.trim();
            let bytes = trimmed.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let ident = &trimmed[start..i];
                    if !void_ptr_locals.contains(ident) || unsafe_void_locals.contains(ident) {
                        continue;
                    }
                    let before = trimmed[..start].trim_end();
                    let after = trimmed[i..].trim_start();
                    if before.ends_with('.') || before.ends_with("->") || after.starts_with('(') {
                        continue;
                    }
                    let paren_wrapped = before.ends_with('(') && after.starts_with(')');
                    let (b_chk, a_chk) = if paren_wrapped {
                        (
                            before[..before.len() - 1].trim_end(),
                            after[1..].trim_start(),
                        )
                    } else {
                        (before, after)
                    };
                    let b_no_paren = before.trim_end_matches('(').trim_end();
                    let bare_deref = a_chk.starts_with('[')
                        || a_chk.starts_with("->")
                        || after.starts_with('[')
                        || after.starts_with("->")
                        || b_no_paren.ends_with('*');
                    let (cast_wrap, _) = preceding_explicit_cast(before, after);
                    let bare_arith_or_ord = cast_wrap.is_none()
                        && ((b_chk.ends_with('+') && !b_chk.ends_with("++"))
                            || (b_chk.ends_with('-')
                                && !b_chk.ends_with("--")
                                && !b_chk.ends_with("->"))
                            || (a_chk.starts_with('+') && !a_chk.starts_with("++"))
                            || (a_chk.starts_with('-')
                                && !a_chk.starts_with("--")
                                && !a_chk.starts_with("->"))
                            || (b_chk.ends_with('<') && !b_chk.ends_with("<<"))
                            || (b_chk.ends_with('>')
                                && !b_chk.ends_with(">>")
                                && !b_chk.ends_with("->"))
                            || b_chk.ends_with("<=")
                            || b_chk.ends_with(">=")
                            || (a_chk.starts_with('<') && !a_chk.starts_with("<<"))
                            || (a_chk.starts_with('>') && !a_chk.starts_with(">>"))
                            || a_chk.starts_with("<=")
                            || a_chk.starts_with(">="));
                    if bare_deref || bare_arith_or_ord {
                        unsafe_void_locals.insert(ident.to_owned());
                    }
                    continue;
                }
                i += 1;
            }
        }
        for name in unsafe_void_locals {
            var_c_types.insert(name.clone(), "uint8_t *".to_owned());
            for info in raw_local_vars.iter_mut() {
                if info.display_name == name {
                    info.c_type = "uint8_t *".to_owned();
                }
            }
        }
    }
}

/// Promote pointer or integer locals whose offset-0 uses are predominantly uniform `*(T *)v`
/// dereferences into typed pointers `T *` whenever doing so strictly reduces total casts.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn promote_deref_typed_pointers(
    hir: &mut HirFunction,
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    local_struct_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) {
    let texts = collect_hir_stmt_texts(hir);
    promote_deref_typed_pointers_with_texts(
        hir,
        &texts,
        var_c_types,
        raw_local_vars,
        param_decls,
        stack_buffer_names,
        local_struct_names,
        ret_c_type,
        field_types,
        void_ptr_externs,
    );
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn promote_deref_typed_pointers_with_texts(
    hir: &mut HirFunction,
    texts: &[String],
    var_c_types: &mut BTreeMap<String, String>,
    raw_local_vars: &mut [crate::LocalVarInfo],
    param_decls: &[(String, String)],
    stack_buffer_names: &BTreeSet<String>,
    local_struct_names: &BTreeSet<String>,
    ret_c_type: &str,
    field_types: &BTreeMap<(String, String), String>,
    void_ptr_externs: &BTreeSet<String>,
) {
    let raw_names: BTreeSet<&str> = raw_local_vars
        .iter()
        .map(|i| i.display_name.as_str())
        .collect();
    let is_param = |name: &str| param_decls.iter().any(|(p, _)| p == name);
    let cands: BTreeSet<String> = var_c_types
        .iter()
        .filter(|(n, t)| {
            raw_names.contains(n.as_str())
                && !n.starts_with("g_")
                && !stack_buffer_names.contains(n.as_str())
                && !local_struct_names.contains(n.as_str())
                && !is_param(n)
                && matches!(
                    t.trim(),
                    "uint8_t *" | "int8_t *" | "void *" | "uint64_t" | "int64_t" | "uintptr_t"
                )
        })
        .map(|(n, _)| n.clone())
        .collect();
    if cands.is_empty() {
        return;
    }

    let is_zero_lit = |s: &str| {
        matches!(
            strip_outer_parens(s).trim(),
            "0" | "0x0" | "0U" | "0ULL" | "NULL"
        )
    };
    let is_void_ptr_call = |expr: &str| -> bool {
        let inner = strip_outer_parens(expr).trim();
        const BASE_VOID_PTR_FNS: &[&str] = &[
            "malloc",
            "calloc",
            "realloc",
            "aligned_alloc",
            "memcpy",
            "memmove",
            "memset",
            "HeapAlloc",
            "HeapReAlloc",
            "VirtualAlloc",
            "LocalAlloc",
        ];
        BASE_VOID_PTR_FNS.iter().any(|f| {
            inner
                .strip_prefix(f)
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        }) || void_ptr_externs.iter().any(|f| {
            inner
                .strip_prefix(f.as_str())
                .is_some_and(|rest| rest.trim_start().starts_with('('))
        })
    };
    let norm_elem_ty = |raw: &str| -> Option<String> {
        let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed == "void *" {
            return Some("void *".to_owned());
        }
        let norm = normalize_c_type(&collapsed);
        if matches!(
            norm.as_str(),
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "uint64_t"
                | "int64_t"
                | "float"
                | "double"
                | "uint8_t *"
                | "int8_t *"
                | "char *"
                | "uint16_t *"
                | "int16_t *"
                | "uint32_t *"
                | "int32_t *"
                | "uint64_t *"
                | "int64_t *"
                | "void *"
        ) {
            Some(norm)
        } else {
            None
        }
    };
    let mut disq: BTreeSet<String> = BTreeSet::new();
    let mut deref_type_counts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut has_bare_deref: BTreeSet<String> = BTreeSet::new();
    let mut bare_assign_rhs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cast_assign_count: BTreeMap<String, usize> = BTreeMap::new();
    let mut bare_lhs_targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_return: BTreeSet<String> = BTreeSet::new();
    let ret_norm = normalize_c_type(ret_c_type.trim());

    for txt in texts {
        let trimmed = txt.trim();
        if let Some(ret_rhs) = trimmed
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
        {
            let r_bare = strip_outer_parens(ret_rhs).trim();
            if cands.contains(r_bare) {
                has_return.insert(r_bare.to_owned());
            }
        }
        if let Some((lhs, rhs_raw)) = split_top_level_assign(trimmed) {
            let lhs_t = strip_outer_parens(lhs).trim();
            let rhs_t = rhs_raw.trim().trim_end_matches(';').trim();
            if cands.contains(lhs_t) {
                let mut cur = strip_outer_parens(rhs_t).trim();
                let mut had_cast = false;
                let mut nonptr_cast_arith = false;
                if let Some(rest) = cur.strip_prefix('(')
                    && let Some(close) = rest.find(')')
                {
                    let cty = rest[..close].trim();
                    let after = rest[close + 1..].trim();
                    let is_cast_tok = (cty.ends_with('*') && !cty.contains("(*)"))
                        || matches!(cty, "uintptr_t" | "intptr_t" | "uint64_t" | "int64_t");
                    if is_cast_tok && !after.is_empty() {
                        // Reject unparenthesized binop after cast like `(uintptr_t)p + 8`.
                        let mut d = 0usize;
                        let mut in_q = false;
                        let mut has_binop = false;
                        let ab = after.as_bytes();
                        let mut j = 0usize;
                        while j < ab.len() {
                            if (ab[j] == b'"' || ab[j] == b'\'') && (j == 0 || ab[j - 1] != b'\\') {
                                in_q = !in_q;
                            } else if !in_q {
                                match ab[j] {
                                    b'(' | b'[' => d += 1,
                                    b')' | b']' => d = d.saturating_sub(1),
                                    b'-' if d == 0 && ab.get(j + 1) == Some(&b'>') => j += 1,
                                    b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'|' | b'?'
                                    | b':' | b'<' | b'>'
                                        if d == 0 =>
                                    {
                                        has_binop = true;
                                        break;
                                    }
                                    b'&' if d == 0 && j > 0 => {
                                        has_binop = true;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            j += 1;
                        }
                        if has_binop {
                            nonptr_cast_arith = true;
                        } else {
                            had_cast = true;
                            cur = strip_outer_parens(after).trim();
                        }
                    }
                }
                let is_int_cand = !is_pointer_c_type(&var_c_types[lhs_t]);
                let ptr_compat = if nonptr_cast_arith {
                    false
                } else if is_zero_lit(cur)
                    || (cur.starts_with('&') && !cur.starts_with("&&"))
                    || is_void_ptr_call(cur)
                {
                    true
                } else if let Some(ty) = expr_c_type_with_fields(cur, var_c_types, field_types) {
                    is_pointer_c_type(&ty) && !ty.contains("(*)")
                } else {
                    !is_int_cand && had_cast
                };
                if is_int_cand && !ptr_compat {
                    bare_assign_rhs
                        .entry(lhs_t.to_owned())
                        .or_default()
                        .push(rhs_t.to_owned());
                } else if had_cast {
                    *cast_assign_count.entry(lhs_t.to_owned()).or_insert(0) += 1;
                } else {
                    bare_assign_rhs
                        .entry(lhs_t.to_owned())
                        .or_default()
                        .push(rhs_t.to_owned());
                }
            }
            let r_bare = strip_outer_parens(rhs_t).trim();
            if cands.contains(r_bare) && lhs_t != r_bare {
                bare_lhs_targets
                    .entry(r_bare.to_owned())
                    .or_default()
                    .push(lhs_t.to_owned());
            }
        }

        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &trimmed[start..i];
                if !cands.contains(ident) {
                    continue;
                }
                let before = trimmed[..start].trim_end();
                let after = trimmed[i..].trim_start();
                if before.ends_with('.')
                    || before.ends_with("->")
                    || after.starts_with('(')
                    || disq.contains(ident)
                {
                    continue;
                }
                // Unwrap single matching `(` `)` immediately around `ident` to inspect `*(T *)(v)`.
                let (mut b_unw, mut a_unw) = (before, after);
                if b_unw.ends_with('(') && a_unw.starts_with(')') {
                    b_unw = b_unw[..b_unw.len() - 1].trim_end();
                    a_unw = a_unw[1..].trim_start();
                }
                let postfix_after = a_unw.starts_with(['[', '.', '('])
                    || a_unw.starts_with("->")
                    || a_unw.starts_with("++")
                    || a_unw.starts_with("--");
                // Check `*(T *)(v + 0xN)` or `*(T *)(v - 0xN)` where `v` is the first token inside.
                if let Some(p_open_prefix) = b_unw.strip_suffix('(')
                    && let Some(prefix_before_cast) = p_open_prefix.trim_end().strip_suffix(')')
                    && let Some(open_p) = prefix_before_cast.rfind('(')
                    && let Some(rest_off) =
                        a_unw.strip_prefix('+').or_else(|| a_unw.strip_prefix('-'))
                    && let Some(off_str) = rest_off.trim_start().split([')', ' ']).next()
                    && let Some(off_val) = parse_c_int(off_str)
                    && off_val > 0
                {
                    let cty = prefix_before_cast[open_p + 1..].trim();
                    let pre_cast = prefix_before_cast[..open_p].trim_end();
                    let pre_is_deref = pre_cast.ends_with('*')
                        && !pre_cast[..pre_cast.len() - 1]
                            .trim_end()
                            .chars()
                            .next_back()
                            .is_some_and(|c| {
                                c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']'
                            });
                    let after_off = rest_off.trim_start()[off_str.len()..].trim_start();
                    if pre_is_deref
                        && after_off.starts_with(')')
                        && let Some(pointee_raw) = cty.strip_suffix('*')
                        && !cty.contains("(*)")
                        && let Some(nt) = norm_elem_ty(pointee_raw)
                        && let Some(esz) = pointer_elem_size(&format!("{nt} *"))
                        && (off_val as u64).is_multiple_of(esz)
                    {
                        *deref_type_counts
                            .entry(ident.to_owned())
                            .or_default()
                            .entry(nt)
                            .or_insert(0) += 1;
                        continue;
                    }
                }
                // Check offset-0 dereference (`*(T *)v` or `*v`) BEFORE binary/comparison checks
                // because unary `*` and casts bind tighter than binary/comparison/assignment ops.
                if let Some(prefix_before_cast) = b_unw.strip_suffix(')')
                    && let Some(open_p) = prefix_before_cast.rfind('(')
                {
                    let cty = prefix_before_cast[open_p + 1..].trim();
                    let pre_cast = prefix_before_cast[..open_p].trim_end();
                    let pre_is_deref = pre_cast.ends_with('*')
                        && !pre_cast[..pre_cast.len() - 1]
                            .trim_end()
                            .chars()
                            .next_back()
                            .is_some_and(|c| {
                                c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']'
                            });
                    if pre_is_deref && !postfix_after {
                        if let Some(pointee_raw) = cty.strip_suffix('*')
                            && !cty.contains("(*)")
                            && let Some(nt) = norm_elem_ty(pointee_raw)
                        {
                            *deref_type_counts
                                .entry(ident.to_owned())
                                .or_default()
                                .entry(nt)
                                .or_insert(0) += 1;
                        } else {
                            disq.insert(ident.to_owned());
                        }
                        continue;
                    }
                } else if let Some(b_pre) = b_unw.strip_suffix('*') {
                    let pre = b_pre.trim_end();
                    let is_unary_star = !pre
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']'));
                    if is_unary_star {
                        if !postfix_after
                            && let Some(pointee) = var_c_types[ident].trim().strip_suffix('*')
                            && let Some(nt) = norm_elem_ty(pointee)
                        {
                            has_bare_deref.insert(ident.to_owned());
                            deref_type_counts
                                .entry(ident.to_owned())
                                .or_default()
                                .entry(nt)
                                .or_insert(0);
                        } else {
                            disq.insert(ident.to_owned());
                        }
                        continue;
                    } else {
                        // Binary multiplication `x * v`.
                        disq.insert(ident.to_owned());
                        continue;
                    }
                }
                let has_explicit_cast = b_unw.ends_with(')')
                    && b_unw[..b_unw.len() - 1].rfind('(').is_some_and(|op| {
                        b_unw[op + 1..b_unw.len() - 1].contains('*')
                            || matches!(
                                b_unw[op + 1..b_unw.len() - 1].trim(),
                                "uintptr_t" | "uint64_t" | "int64_t" | "intptr_t"
                            )
                    });
                let bad_after = (a_unw.starts_with('+') && !a_unw.starts_with("++"))
                    || (a_unw.starts_with('-')
                        && !a_unw.starts_with("--")
                        && !a_unw.starts_with("->"))
                    || a_unw.starts_with(['*', '/', '%', '^', '[', '.'])
                    || (a_unw.starts_with('&') && !a_unw.starts_with("&&"))
                    || (a_unw.starts_with('|') && !a_unw.starts_with("||"))
                    || a_unw.starts_with("<<")
                    || a_unw.starts_with(">>")
                    || a_unw.starts_with("->")
                    || a_unw.starts_with("++")
                    || a_unw.starts_with("--")
                    || a_unw.starts_with("+=")
                    || a_unw.starts_with("-=")
                    || a_unw.starts_with("<=")
                    || a_unw.starts_with(">=")
                    || (a_unw.starts_with('<') && !a_unw.starts_with("<<"))
                    || (a_unw.starts_with('>') && !a_unw.starts_with(">>"));
                let bad_before = (b_unw.ends_with('+') && !b_unw.ends_with("++"))
                    || (b_unw.ends_with('-') && !b_unw.ends_with("--") && !b_unw.ends_with("->"))
                    || b_unw.ends_with(['/', '%', '^', '~'])
                    || (b_unw.ends_with('&') && !b_unw.ends_with("&&"))
                    || (b_unw.ends_with('|') && !b_unw.ends_with("||"))
                    || b_unw.ends_with("<<")
                    || b_unw.ends_with(">>")
                    || b_unw.ends_with("++")
                    || b_unw.ends_with("--")
                    || b_unw.ends_with("<=")
                    || b_unw.ends_with(">=")
                    || (b_unw.ends_with('<') && !b_unw.ends_with("<<"))
                    || (b_unw.ends_with('>') && !b_unw.ends_with(">>") && !b_unw.ends_with("->"));
                let is_int_ident = !is_pointer_c_type(&var_c_types[ident]);
                let bad_cmp = {
                    let is_bad_tok = |tok: &str| {
                        if tok.is_empty() || is_zero_lit(tok) {
                            return false;
                        }
                        if tok
                            .chars()
                            .all(|c| c.is_ascii_hexdigit() || matches!(c, 'x' | 'X' | 'U' | 'L'))
                        {
                            return true;
                        }
                        if is_int_ident {
                            if let Some(tty) = var_c_types.get(tok) {
                                return !is_pointer_c_type(tty);
                            }
                            return true;
                        }
                        false
                    };
                    if let Some(r) = a_unw
                        .strip_prefix("==")
                        .or_else(|| a_unw.strip_prefix("!="))
                    {
                        let tok = r
                            .trim_start()
                            .split([' ', '\t', ')', ';', ',', '&', '|', '?', ':'])
                            .next()
                            .unwrap_or("");
                        is_bad_tok(tok)
                    } else if let Some(l) = b_unw
                        .strip_suffix("==")
                        .or_else(|| b_unw.strip_suffix("!="))
                    {
                        let tok = l
                            .trim_end()
                            .rsplit([' ', '\t', '(', ';', ',', '&', '|', '?', ':'])
                            .next()
                            .unwrap_or("");
                        is_bad_tok(tok)
                    } else {
                        false
                    }
                };
                if (!has_explicit_cast || a_unw.starts_with("<<") || a_unw.starts_with(">>"))
                    && (bad_after || bad_before || bad_cmp)
                {
                    disq.insert(ident.to_owned());
                    continue;
                }
                if let Some(prefix_before_cast) = b_unw.strip_suffix(')')
                    && prefix_before_cast.rfind('(').is_some()
                    && (a_unw.starts_with("<<") || a_unw.starts_with(">>"))
                {
                    disq.insert(ident.to_owned());
                    continue;
                }

                // Bare (uncast) usage inside stdlib call args: only allow void* slots (or str* if char*).
                if !has_explicit_cast
                    && let Some((callee, slot)) = enclosing_call_arg_slot(trimmed, start)
                    && is_c_preamble_std_func(callee)
                {
                    let allow_vptr = matches!(
                        (callee, slot),
                        ("memcpy" | "memmove" | "memcmp" | "bsearch", 0 | 1)
                            | ("memset" | "memchr" | "free" | "realloc" | "qsort", 0)
                    );
                    if !allow_vptr {
                        disq.insert(ident.to_owned());
                        continue;
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    let mut updates = BTreeMap::new();
    for name in cands {
        if disq.contains(&name) {
            continue;
        }
        let Some(counts) = deref_type_counts.get(&name) else {
            continue;
        };
        if has_bare_deref.contains(&name) && counts.len() != 1 {
            continue;
        }
        let Some((elem_ty, &d_count)) = counts
            .iter()
            .max_by(|(t1, c1), (t2, c2)| c1.cmp(c2).then_with(|| t2.cmp(t1)))
        else {
            continue;
        };
        if d_count == 0
            || (counts.len() > 1 && d_count < 2)
            || (var_c_types.get(&name).map(|s| s.trim()) == Some("void *")
                && (counts.len() != 1 || d_count < 2))
        {
            continue;
        }
        let target_ptr_ty = if elem_ty.ends_with('*') {
            format!("{elem_ty}*")
        } else {
            normalize_c_type(&format!("{elem_ty} *"))
        };
        if var_c_types
            .get(&name)
            .is_some_and(|t| t.trim() == target_ptr_ty)
        {
            continue;
        }
        if has_return.contains(&name) && ret_c_type.trim() != "void *" && ret_norm != target_ptr_ty
        {
            continue;
        }
        let bare_lhs_ok = bare_lhs_targets.get(&name).is_none_or(|lhs_list| {
            lhs_list.iter().all(|lhs_t| {
                expr_c_type_with_fields(lhs_t, var_c_types, field_types).is_some_and(|lty| {
                    let nl = normalize_c_type(&lty);
                    lty.trim() == "void *" || nl == target_ptr_ty
                })
            })
        });
        if !bare_lhs_ok {
            continue;
        }
        let incompat_assigns = bare_assign_rhs.get(&name).map_or(0, |rhs_list| {
            rhs_list
                .iter()
                .filter(|rhs| {
                    let cur = strip_outer_parens(rhs).trim();
                    if is_zero_lit(cur) || is_void_ptr_call(cur) {
                        return false;
                    }
                    if let Some(after_amp) = cur.strip_prefix('&') {
                        let base = after_amp.trim();
                        if let Some(vt) = var_c_types.get(base)
                            && !vt.contains('[')
                            && normalize_c_type(vt) == *elem_ty
                        {
                            return false;
                        }
                        return true;
                    }
                    if let Some(rty) = expr_c_type_with_fields(cur, var_c_types, field_types) {
                        let nr = normalize_c_type(&rty);
                        return rty.trim() != "void *" && nr != target_ptr_ty;
                    }
                    true
                })
                .count()
        });
        let is_int_cand = !is_pointer_c_type(&var_c_types[&name]);
        let total_derefs: usize = counts.values().sum();
        let enough = if is_int_cand {
            (incompat_assigns == 0 && d_count >= 1) || d_count >= incompat_assigns.saturating_add(2)
        } else {
            d_count > incompat_assigns
        };
        if enough {
            updates.insert(name, target_ptr_ty);
        } else if is_int_cand
            && incompat_assigns == 0
            && total_derefs >= 2
            && !has_return.contains(&name)
        {
            updates.insert(name, "uint8_t *".to_owned());
        }
    }
    apply_local_type_updates(hir, var_c_types, raw_local_vars, &updates);
}
