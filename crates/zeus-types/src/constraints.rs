use crate::TypeKind;
use serde::Serialize;

/// A width constrains the storage of a value. A concrete fact describes its type.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TypeFact {
    #[default]
    Unknown,
    Bits(u16),
    Concrete(TypeKind),
    Conflict,
}

impl TypeFact {
    pub fn join(self, other: Self) -> Self {
        use TypeFact::*;
        match (self, other) {
            (Unknown, fact) | (fact, Unknown) => fact,
            (a, b) if a == b => a,
            (Bits(a), Bits(b)) => Bits(a.max(b)),
            (Bits(_), concrete @ Concrete(_)) | (concrete @ Concrete(_), Bits(_)) => concrete,
            (Concrete(TypeKind::Pointer(a)), Concrete(TypeKind::Pointer(b))) => {
                if *a == TypeKind::Void {
                    Concrete(TypeKind::Pointer(b))
                } else if *b == TypeKind::Void {
                    Concrete(TypeKind::Pointer(a))
                } else {
                    match Concrete(*a).join(Concrete(*b)) {
                        Concrete(joined) => Concrete(TypeKind::Pointer(Box::new(joined))),
                        _ => Conflict,
                    }
                }
            }
            (Concrete(TypeKind::Pointer(ptr)), Concrete(TypeKind::Array { elem, .. }))
            | (Concrete(TypeKind::Array { elem, .. }), Concrete(TypeKind::Pointer(ptr))) => {
                if *ptr == TypeKind::Void {
                    Concrete(TypeKind::Pointer(elem))
                } else {
                    match Concrete(*ptr).join(Concrete(*elem)) {
                        Concrete(joined) => Concrete(TypeKind::Pointer(Box::new(joined))),
                        _ => Conflict,
                    }
                }
            }
            _ => Conflict,
        }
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
}

impl TypeConstraints {
    pub fn variable(&mut self, fact: TypeFact) -> TypeVariable {
        let id = TypeVariable(self.variables.len());
        self.variables.push(Variable {
            parent: id,
            rank: 0,
            fact,
        });
        id
    }

    pub fn constrain(&mut self, variable: TypeVariable, fact: TypeFact) -> bool {
        let root = self.root(variable);
        let slot = &mut self.variables[root.0].fact;
        let next = slot.clone().join(fact);
        if *slot == next {
            return false;
        }
        *slot = next;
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
        self.variables[lhs.0].fact = lhs_fact.join(rhs_fact);
        self.variables[rhs.0].parent = lhs;
        if self.variables[lhs.0].rank == self.variables[rhs.0].rank {
            self.variables[lhs.0].rank += 1;
        }
    }

    pub fn fact(&mut self, variable: TypeVariable) -> &TypeFact {
        let root = self.root(variable);
        &self.variables[root.0].fact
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

        let byte_p = TypeFact::Concrete(ptr(u8_ty()));
        assert_eq!(int_p.join(byte_p), TypeFact::Conflict);
    }
}
