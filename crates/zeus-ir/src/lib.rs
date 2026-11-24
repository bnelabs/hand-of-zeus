pub mod ir;
pub mod lift;
pub mod opt;
pub mod ssa;

pub use ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
pub use lift::lift_blocks;
pub use opt::{OptStats, optimize};
pub use ssa::{DomTree, to_ssa};
