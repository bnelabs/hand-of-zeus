use crate::TypeKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Weighted signed vs unsigned usage evidence for an SSA type variable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignednessVotes {
    pub signed: u32,
    pub unsigned: u32,
}

impl SignednessVotes {
    pub fn record(&mut self, signed: bool, weight: u32) {
        if signed {
            self.signed = self.signed.saturating_add(weight);
        } else {
            self.unsigned = self.unsigned.saturating_add(weight);
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.signed = self.signed.saturating_add(other.signed);
        self.unsigned = self.unsigned.saturating_add(other.unsigned);
    }

    pub fn is_ambiguous(&self) -> bool {
        self.signed > 0 && self.unsigned > 0
    }

    /// Strict sign agreement: `Some(true)` only if exclusively signed, `Some(false)` only if exclusively unsigned.
    pub fn dominant(&self) -> Option<bool> {
        match (self.signed > 0, self.unsigned > 0) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    }

    /// Weighted majority preference when votes are mixed (prefers strictly heavier side).
    pub fn preferred(&self) -> Option<bool> {
        if self.signed > self.unsigned {
            Some(true)
        } else if self.unsigned > self.signed {
            Some(false)
        } else {
            None
        }
    }
}

/// Observed struct/aggregate field access attached to a pointer variable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldEvidence {
    pub offset: u64,
    pub size: u16,
    pub count: u32,
    pub hint: Option<TypeKind>,
}

/// Instantiable polymorphic type summary for a callee function.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CalleeTypeSummary {
    pub params: Vec<(TypeFact, TypeEvidence)>,
    pub result: Option<(TypeFact, TypeEvidence)>,
    pub param_to_result: Option<usize>,
    pub correlated_params: Vec<(usize, usize)>,
}

/// Multi-dimensional weighted type evidence inspired by TIE / TypeForge lattices.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TypeEvidence {
    pub width_bits: u16,
    pub signedness_votes: SignednessVotes,
    pub float_votes: u32,
    pub int_votes: u32,
    pub bool_votes: u32,
    pub ptr_target: Option<Box<TypeEvidence>>,
    pub byte_aliased: bool,
    pub struct_field_evidence: BTreeMap<u64, FieldEvidence>,
    pub concrete_hint: Option<TypeKind>,
    pub conflict: bool,
}

fn is_byte_type(ty: &TypeKind) -> bool {
    matches!(ty, TypeKind::Int { bits: 8, .. })
}

fn is_compatible_struct_head(struct_ty: &TypeKind, other: &TypeKind) -> bool {
    let TypeKind::Struct { fields, .. } = struct_ty else {
        return false;
    };
    fields
        .first()
        .is_some_and(|f| f.offset.unwrap_or(0) == 0 && &f.ty == other)
}

impl TypeEvidence {
    pub fn from_fact(fact: &TypeFact) -> Self {
        let mut ev = Self::default();
        ev.constrain_fact(fact);
        ev
    }

    pub fn is_ambiguous_sign(&self) -> bool {
        self.signedness_votes.is_ambiguous()
    }

    pub fn is_byte_aliased(&self) -> bool {
        self.byte_aliased
    }

    pub fn add_signed_vote(&mut self, signed: bool, weight: u32) {
        self.signedness_votes.record(signed, weight);
        self.int_votes = self.int_votes.saturating_add(weight);
    }

    pub fn add_float_vote(&mut self, bits: u16, weight: u32) {
        self.width_bits = self.width_bits.max(bits);
        self.float_votes = self.float_votes.saturating_add(weight);
    }

    pub fn add_field_evidence(&mut self, offset: u64, size: u16, hint: Option<TypeKind>) {
        self.struct_field_evidence
            .entry(offset)
            .and_modify(|existing| {
                existing.count = existing.count.saturating_add(1);
                if existing.hint.is_none() {
                    existing.hint = hint.clone();
                }
            })
            .or_insert_with(|| FieldEvidence {
                offset,
                size,
                count: 1,
                hint,
            });
    }

    pub fn constrain_fact(&mut self, fact: &TypeFact) {
        match fact {
            TypeFact::Unknown => {}
            TypeFact::Bits(b) => {
                self.width_bits = self.width_bits.max(*b);
            }
            TypeFact::IntAmbiguous { bits } => {
                self.width_bits = self.width_bits.max(*bits);
                self.signedness_votes.record(true, 1);
                self.signedness_votes.record(false, 1);
                self.int_votes = self.int_votes.saturating_add(1);
            }
            TypeFact::Conflict => {
                self.conflict = true;
            }
            TypeFact::Concrete(kind) => self.record_kind(kind),
        }
    }

    fn record_kind(&mut self, kind: &TypeKind) {
        match kind {
            TypeKind::Void => {}
            TypeKind::Bool => {
                self.width_bits = self.width_bits.max(8);
                self.bool_votes = self.bool_votes.saturating_add(1);
                if self.concrete_hint.is_none() {
                    self.concrete_hint = Some(kind.clone());
                }
            }
            TypeKind::Int { bits, signed } => {
                self.width_bits = self.width_bits.max(*bits);
                self.signedness_votes.record(*signed, 1);
                self.int_votes = self.int_votes.saturating_add(1);
                self.concrete_hint = Some(kind.clone());
            }
            TypeKind::Float { bits } => {
                self.width_bits = self.width_bits.max(*bits);
                self.float_votes = self.float_votes.saturating_add(1);
                self.concrete_hint = Some(kind.clone());
            }
            TypeKind::Pointer(inner) | TypeKind::Array { elem: inner, .. } => {
                let inner_ev = Self::from_fact(&TypeFact::Concrete((**inner).clone()));
                self.merge_ptr_target(&inner_ev);
                if self.concrete_hint.is_none()
                    || matches!(self.concrete_hint, Some(TypeKind::Pointer(ref p)) if **p == TypeKind::Void || is_byte_type(p))
                {
                    self.concrete_hint = Some(kind.clone());
                }
            }
            other => {
                self.concrete_hint = Some(other.clone());
            }
        }
    }

    fn merge_ptr_target(&mut self, incoming: &TypeEvidence) {
        match self.ptr_target.as_deref_mut() {
            None => {
                self.ptr_target = Some(Box::new(incoming.clone()));
            }
            Some(existing) => {
                let existing_weak = is_weak_pointee(existing);
                let incoming_weak = is_weak_pointee(incoming);
                if existing_weak && !incoming_weak {
                    let mut next = incoming.clone();
                    next.struct_field_evidence
                        .extend(existing.struct_field_evidence.clone());
                    *existing = next;
                    self.byte_aliased = true;
                } else if !existing_weak && incoming_weak {
                    self.byte_aliased = true;
                } else {
                    existing.merge(incoming);
                }
            }
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.width_bits = self.width_bits.max(other.width_bits);
        self.signedness_votes.merge(other.signedness_votes);
        self.float_votes = self.float_votes.saturating_add(other.float_votes);
        self.int_votes = self.int_votes.saturating_add(other.int_votes);
        self.bool_votes = self.bool_votes.saturating_add(other.bool_votes);
        self.byte_aliased |= other.byte_aliased;
        self.conflict |= other.conflict;
        for (off, ev) in &other.struct_field_evidence {
            self.struct_field_evidence
                .entry(*off)
                .and_modify(|cur| {
                    cur.count = cur.count.saturating_add(ev.count);
                    if cur.hint.is_none() {
                        cur.hint = ev.hint.clone();
                    }
                })
                .or_insert_with(|| ev.clone());
        }
        if let Some(other_ptr) = &other.ptr_target {
            self.merge_ptr_target(other_ptr);
        }
        if let Some(other_hint) = &other.concrete_hint {
            if self.concrete_hint.is_none() {
                self.concrete_hint = Some(other_hint.clone());
            } else if let (Some(TypeKind::Pointer(cur_p)), TypeKind::Pointer(new_p)) =
                (&self.concrete_hint, other_hint)
            {
                let cur_weak = **cur_p == TypeKind::Void || is_byte_type(cur_p);
                let new_weak = **new_p == TypeKind::Void || is_byte_type(new_p);
                if cur_weak && !new_weak {
                    self.concrete_hint = Some(other_hint.clone());
                    self.byte_aliased = true;
                } else if !cur_weak && new_weak {
                    self.byte_aliased = true;
                }
            }
        }
    }
}

fn is_weak_pointee(ev: &TypeEvidence) -> bool {
    matches!(ev.concrete_hint.as_ref(), None | Some(TypeKind::Void))
        || ev.concrete_hint.as_ref().is_some_and(is_byte_type)
}

/// A width constrains the storage of a value. A concrete fact describes its type.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TypeFact {
    #[default]
    Unknown,
    Bits(u16),
    /// Signed/unsigned evidence conflict on an integer width: preserves integer width instead of collapsing to `Conflict`.
    IntAmbiguous {
        bits: u16,
    },
    Concrete(TypeKind),
    Conflict,
}

impl TypeFact {
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict)
    }

    pub fn join(self, other: Self) -> Self {
        use TypeFact::*;
        match (self, other) {
            (Unknown, fact) | (fact, Unknown) => fact,
            (Conflict, _) | (_, Conflict) => Conflict,
            (a, b) if a == b => a,
            (Bits(a), Bits(b)) => Bits(a.max(b)),
            (Bits(a), IntAmbiguous { bits: b }) | (IntAmbiguous { bits: b }, Bits(a)) => {
                IntAmbiguous { bits: a.max(b) }
            }
            (Bits(_), concrete @ Concrete(_)) | (concrete @ Concrete(_), Bits(_)) => concrete,
            (IntAmbiguous { bits: a }, IntAmbiguous { bits: b }) => IntAmbiguous { bits: a.max(b) },
            (IntAmbiguous { bits: a }, Concrete(TypeKind::Int { bits: b, .. }))
            | (Concrete(TypeKind::Int { bits: b, .. }), IntAmbiguous { bits: a }) => {
                IntAmbiguous { bits: a.max(b) }
            }
            (IntAmbiguous { bits: a }, Concrete(TypeKind::Bool))
            | (Concrete(TypeKind::Bool), IntAmbiguous { bits: a }) => {
                IntAmbiguous { bits: a.max(8) }
            }
            (
                Concrete(TypeKind::Int {
                    bits: a,
                    signed: sa,
                }),
                Concrete(TypeKind::Int {
                    bits: b,
                    signed: sb,
                }),
            ) => {
                if sa != sb {
                    IntAmbiguous { bits: a.max(b) }
                } else {
                    Concrete(TypeKind::Int {
                        bits: a.max(b),
                        signed: sa,
                    })
                }
            }
            (Concrete(TypeKind::Bool), Concrete(TypeKind::Int { bits, signed }))
            | (Concrete(TypeKind::Int { bits, signed }), Concrete(TypeKind::Bool)) => {
                Concrete(TypeKind::Int { bits, signed })
            }
            (Concrete(TypeKind::Pointer(a)), Concrete(TypeKind::Pointer(b))) => {
                join_pointer_targets(*a, *b)
            }
            (Concrete(TypeKind::Pointer(ptr)), Concrete(TypeKind::Array { elem, .. }))
            | (Concrete(TypeKind::Array { elem, .. }), Concrete(TypeKind::Pointer(ptr))) => {
                join_pointer_targets(*ptr, *elem)
            }
            _ => Conflict,
        }
    }
}

fn join_pointer_targets(a: TypeKind, b: TypeKind) -> TypeFact {
    if a == b {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(a)));
    }
    if a == TypeKind::Void {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(b)));
    }
    if b == TypeKind::Void {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(a)));
    }
    if is_byte_type(&a) && !is_byte_type(&b) {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(b)));
    }
    if is_byte_type(&b) && !is_byte_type(&a) {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(a)));
    }
    if is_compatible_struct_head(&a, &b) {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(a)));
    }
    if is_compatible_struct_head(&b, &a) {
        return TypeFact::Concrete(TypeKind::Pointer(Box::new(b)));
    }
    match TypeFact::Concrete(a).join(TypeFact::Concrete(b)) {
        TypeFact::Concrete(joined) => TypeFact::Concrete(TypeKind::Pointer(Box::new(joined))),
        TypeFact::IntAmbiguous { bits } | TypeFact::Bits(bits) => {
            TypeFact::Concrete(TypeKind::Pointer(Box::new(TypeKind::Int {
                bits,
                signed: false,
            })))
        }
        _ => TypeFact::Conflict,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TypeVariable(usize);

#[derive(Default)]
pub struct TypeConstraints {
    variables: Vec<Variable>,
}

struct Variable {
    parent: TypeVariable,
    rank: u8,
    fact: TypeFact,
    evidence: TypeEvidence,
}

impl TypeConstraints {
    pub fn variable(&mut self, fact: TypeFact) -> TypeVariable {
        let evidence = TypeEvidence::from_fact(&fact);
        self.variable_with_evidence(fact, evidence)
    }

    pub fn variable_with_evidence(
        &mut self,
        fact: TypeFact,
        mut evidence: TypeEvidence,
    ) -> TypeVariable {
        if evidence == TypeEvidence::default() && fact != TypeFact::Unknown {
            evidence = TypeEvidence::from_fact(&fact);
        }
        let id = TypeVariable(self.variables.len());
        self.variables.push(Variable {
            parent: id,
            rank: 0,
            fact,
            evidence,
        });
        id
    }

    /// Instantiate a callee summary at one call site using fresh type variables
    /// so heterogeneous callers of polymorphic `void *` helpers never pollute each other.
    pub fn instantiate_call_site(
        &mut self,
        summary: &CalleeTypeSummary,
        args: &[Option<TypeVariable>],
        ret: Option<TypeVariable>,
    ) {
        let mut fresh_params = Vec::with_capacity(summary.params.len());
        for (idx, (fact, ev)) in summary.params.iter().enumerate() {
            let pv = self.variable_with_evidence(fact.clone(), ev.clone());
            fresh_params.push(pv);
            if let Some(Some(arg_var)) = args.get(idx) {
                self.equate(*arg_var, pv);
            }
        }
        for &(a, b) in &summary.correlated_params {
            if let (Some(&va), Some(&vb)) = (fresh_params.get(a), fresh_params.get(b)) {
                self.equate(va, vb);
            }
        }
        if let Some(ret_var) = ret {
            if let Some((rfact, rev)) = &summary.result {
                let fr = self.variable_with_evidence(rfact.clone(), rev.clone());
                self.equate(ret_var, fr);
            }
            if let Some(src_idx) = summary.param_to_result
                && let Some(&pv) = fresh_params.get(src_idx)
            {
                self.equate(ret_var, pv);
            }
        }
    }

    pub fn constrain(&mut self, variable: TypeVariable, fact: TypeFact) -> bool {
        let root = self.root(variable);
        let incoming_ev = TypeEvidence::from_fact(&fact);
        let slot = &mut self.variables[root.0];
        let prev_byte_alias = slot.evidence.byte_aliased;
        slot.evidence.merge(&incoming_ev);
        if matches!(
            (&slot.fact, &fact),
            (
                TypeFact::Concrete(TypeKind::Pointer(a)),
                TypeFact::Concrete(TypeKind::Pointer(b))
            ) if **a != **b
                && (**a == TypeKind::Void || is_byte_type(a) || **b == TypeKind::Void || is_byte_type(b))
        ) {
            slot.evidence.byte_aliased = true;
        }
        let next = slot.fact.clone().join(fact);
        if next.is_conflict() {
            slot.evidence.conflict = true;
        }
        if slot.fact == next {
            return slot.evidence.byte_aliased != prev_byte_alias;
        }
        slot.fact = next;
        true
    }

    pub fn equate(&mut self, lhs: TypeVariable, rhs: TypeVariable) {
        let mut lhs = self.root(lhs);
        let mut rhs = self.root(rhs);
        if lhs == rhs {
            return;
        }
        if self.variables[lhs.0].rank < self.variables[rhs.0].rank {
            std::mem::swap(&mut lhs, &mut rhs);
        }
        let lhs_fact = std::mem::take(&mut self.variables[lhs.0].fact);
        let rhs_fact = std::mem::take(&mut self.variables[rhs.0].fact);
        let rhs_ev = std::mem::take(&mut self.variables[rhs.0].evidence);
        let joined = lhs_fact.join(rhs_fact);
        self.variables[lhs.0].evidence.merge(&rhs_ev);
        if joined.is_conflict() {
            self.variables[lhs.0].evidence.conflict = true;
        }
        self.variables[lhs.0].fact = joined;
        self.variables[rhs.0].parent = lhs;
        if self.variables[lhs.0].rank == self.variables[rhs.0].rank {
            self.variables[lhs.0].rank += 1;
        }
    }

    pub fn fact(&mut self, variable: TypeVariable) -> &TypeFact {
        let root = self.root(variable);
        &self.variables[root.0].fact
    }

    pub fn evidence(&mut self, variable: TypeVariable) -> &TypeEvidence {
        let root = self.root(variable);
        &self.variables[root.0].evidence
    }

    pub fn vote_signedness(&mut self, variable: TypeVariable, signed: bool, weight: u32) {
        let root = self.root(variable);
        self.variables[root.0]
            .evidence
            .add_signed_vote(signed, weight);
    }

    pub fn vote_float(&mut self, variable: TypeVariable, bits: u16, weight: u32) {
        let root = self.root(variable);
        self.variables[root.0].evidence.add_float_vote(bits, weight);
    }

    pub fn record_field_access(
        &mut self,
        variable: TypeVariable,
        offset: u64,
        size: u16,
        hint: Option<TypeKind>,
    ) {
        let root = self.root(variable);
        self.variables[root.0]
            .evidence
            .add_field_evidence(offset, size, hint);
    }

    pub fn is_byte_aliased(&mut self, variable: TypeVariable) -> bool {
        self.evidence(variable).is_byte_aliased()
    }

    pub fn representative(&mut self, variable: TypeVariable) -> TypeVariable {
        self.root(variable)
    }

    fn root(&mut self, mut variable: TypeVariable) -> TypeVariable {
        while self.variables[variable.0].parent != variable {
            let parent = self.variables[variable.0].parent;
            let grandparent = self.variables[parent.0].parent;
            self.variables[variable.0].parent = grandparent;
            variable = grandparent;
        }
        variable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i32_ty() -> TypeKind {
        TypeKind::Int {
            bits: 32,
            signed: true,
        }
    }

    fn u32_ty() -> TypeKind {
        TypeKind::Int {
            bits: 32,
            signed: false,
        }
    }

    fn u8_ty() -> TypeKind {
        TypeKind::Int {
            bits: 8,
            signed: false,
        }
    }

    fn ptr(ty: TypeKind) -> TypeKind {
        TypeKind::Pointer(Box::new(ty))
    }

    #[test]
    fn joins_nested_pointers_and_arrays_cleanly() {
        let void_pp = TypeFact::Concrete(ptr(ptr(TypeKind::Void)));
        let int_pp = TypeFact::Concrete(ptr(ptr(i32_ty())));
        assert_eq!(void_pp.clone().join(int_pp.clone()), int_pp);
        assert_eq!(int_pp.clone().join(void_pp), int_pp);

        let arr = TypeKind::Array {
            elem: Box::new(i32_ty()),
            len: 4,
        };
        let int_p = TypeFact::Concrete(ptr(i32_ty()));
        let void_p = TypeFact::Concrete(ptr(TypeKind::Void));
        assert_eq!(int_p.clone().join(TypeFact::Concrete(arr.clone())), int_p);
        assert_eq!(TypeFact::Concrete(arr.clone()).join(int_p.clone()), int_p);
        assert_eq!(void_p.join(TypeFact::Concrete(arr)), int_p);

        // Byte-aliasing pointer subtyping: T* join uint8_t* preserves T* rather than Conflict.
        let byte_p = TypeFact::Concrete(ptr(u8_ty()));
        assert_eq!(int_p.clone().join(byte_p.clone()), int_p);
        assert_eq!(byte_p.join(int_p.clone()), int_p);
    }

    #[test]
    fn preserves_int_width_on_signedness_ambiguity_and_tracks_evidence() {
        let mut constraints = TypeConstraints::default();
        let a = constraints.variable(TypeFact::Concrete(i32_ty()));
        let b = constraints.variable(TypeFact::Concrete(u32_ty()));
        constraints.equate(a, b);
        assert_eq!(constraints.fact(a), &TypeFact::IntAmbiguous { bits: 32 });
        assert!(constraints.evidence(a).is_ambiguous_sign());

        let p_int = constraints.variable(TypeFact::Concrete(ptr(i32_ty())));
        let p_byte = constraints.variable(TypeFact::Concrete(ptr(u8_ty())));
        constraints.equate(p_int, p_byte);
        assert_eq!(constraints.fact(p_int), &TypeFact::Concrete(ptr(i32_ty())));
        assert!(constraints.is_byte_aliased(p_int));

        let f32_fact = TypeFact::Concrete(TypeKind::Float { bits: 32 });
        let int_p = TypeFact::Concrete(ptr(i32_ty()));
        assert_eq!(f32_fact.join(int_p), TypeFact::Conflict);
    }

    #[test]
    fn merges_weighted_votes_and_field_evidence_across_equate() {
        let mut constraints = TypeConstraints::default();
        let v1 = constraints.variable(TypeFact::Bits(32));
        let v2 = constraints.variable(TypeFact::Unknown);
        constraints.vote_signedness(v1, true, 2);
        constraints.vote_signedness(v2, true, 3);
        constraints.record_field_access(v1, 8, 4, Some(i32_ty()));
        constraints.equate(v1, v2);
        let ev = constraints.evidence(v2);
        assert_eq!(ev.signedness_votes.dominant(), Some(true));
        assert_eq!(ev.signedness_votes.signed, 5);
        assert_eq!(ev.struct_field_evidence.get(&8).map(|f| f.size), Some(4));
    }

    #[test]
    fn polymorphic_call_site_instantiation_avoids_caller_cross_contamination() {
        let mut constraints = TypeConstraints::default();
        let void_p = TypeFact::Concrete(ptr(TypeKind::Void));
        let summary = CalleeTypeSummary {
            params: vec![(void_p.clone(), TypeEvidence::from_fact(&void_p))],
            result: Some((void_p.clone(), TypeEvidence::from_fact(&void_p))),
            param_to_result: None,
            correlated_params: Vec::new(),
        };

        let call1_arg = constraints.variable(TypeFact::Concrete(ptr(i32_ty())));
        let call1_ret = constraints.variable(TypeFact::Bits(64));
        constraints.instantiate_call_site(&summary, &[Some(call1_arg)], Some(call1_ret));

        let foo_ty = TypeKind::Struct {
            packed: false,
            pack: None,
            align: None,
            fields: vec![],
        };
        let call2_arg = constraints.variable(TypeFact::Concrete(ptr(foo_ty.clone())));
        let call2_ret = constraints.variable(TypeFact::Bits(64));
        constraints.instantiate_call_site(&summary, &[Some(call2_arg)], Some(call2_ret));

        assert_eq!(
            constraints.fact(call1_arg),
            &TypeFact::Concrete(ptr(i32_ty()))
        );
        assert_eq!(
            constraints.fact(call2_arg),
            &TypeFact::Concrete(ptr(foo_ty))
        );
        assert!(!constraints.fact(call1_arg).is_conflict());
        assert!(!constraints.fact(call2_arg).is_conflict());
    }
}
