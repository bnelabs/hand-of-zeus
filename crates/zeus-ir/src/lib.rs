//! Zeus IR (ZIR): architecture-independent intermediate representation.
//!
//! Phase 2 populates full ISA-to-ZIR lifters, dominator trees, SSA construction,
//! and iterative optimization passes atop these foundational types.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Space {
    Register,
    Ram,
    Stack,
    Constant,
    Temp,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct VarNode {
    pub space: Space,
    pub offset: u64,
    pub size: u16,
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Op {
    Copy,
    Load,
    Store,
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Not,
    Neg,
    Shl,
    LShr,
    AShr,
    ZExt,
    SExt,
    Trunc,
    Eq,
    Ne,
    ULt,
    ULe,
    SLt,
    SLe,
    Branch,
    CBranch,
    BranchInd,
    Call,
    CallInd,
    Return,
    Phi,
    Unimplemented,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZirInsn {
    pub address: u64,
    pub op: Op,
    pub output: Option<VarNode>,
    pub inputs: Vec<VarNode>,
    pub note: Option<String>,
}
