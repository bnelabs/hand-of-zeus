pub mod arm64;
pub mod deobf;
pub mod frame;
pub mod ir;
pub mod lift;
pub mod magic_div;
pub mod mba;
pub mod middle;
pub mod opt;
pub mod range;
pub mod simd;
pub mod sleigh;
pub mod smt;
pub mod ssa;
pub mod structured;
pub mod wasm_lift;
pub mod x86;

pub use ir::{Op, Space, VarNode, X86Repeat, X86StringOp, ZirBlock, ZirFunction, ZirInsn};
pub use lift::{
    attach_call_arguments, attach_call_arguments_with_varargs, infer_entry_arity, lift_blocks,
    lift_blocks_with_frame_transfers, lift_blocks_with_sleigh,
};
pub use middle::{MemorySsa, MiddleIr};
pub use opt::{OptStats, optimize};
pub use ssa::{DomTree, eliminate_phis, to_ssa};
pub use wasm_lift::lift_wasm_function;
