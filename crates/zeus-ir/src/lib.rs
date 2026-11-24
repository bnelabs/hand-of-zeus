pub mod ir;
pub mod lift;
pub mod opt;
pub mod ssa;

pub use ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
pub use lift::{attach_call_arguments, lift_blocks};
pub use opt::{OptStats, optimize};
pub use ssa::{DomTree, eliminate_phis, to_ssa};
