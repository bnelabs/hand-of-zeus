pub mod ir;
pub mod lift;
pub mod opt;
pub mod ssa;

pub use ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
pub use lift::{
    attach_call_arguments, attach_call_arguments_with_varargs, infer_entry_arity, lift_blocks,
};
pub use opt::{OptStats, optimize};
pub use ssa::{DomTree, eliminate_phis, to_ssa};
