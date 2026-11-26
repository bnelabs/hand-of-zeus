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
                    Conflict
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
