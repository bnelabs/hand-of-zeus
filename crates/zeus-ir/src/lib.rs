pub mod arm64;
pub mod deobf;
pub mod frame;
pub mod hexagon_lift;
pub mod ir;
pub mod lift;
pub mod magic_div;
pub mod mba;
pub mod mba_egraph;
pub mod middle;
pub mod opt;
pub mod range;
pub mod sccp;
pub mod simd;
pub mod sleigh;
pub mod smt;
pub mod ssa;
pub mod structured;
pub mod wasm_lift;
pub mod x86;

pub use ir::{
    AtomicOp, Op, Space, VarNode, X86Repeat, X86StringOp, ZirBlock, ZirFunction, ZirInsn,
};
pub use lift::{
    attach_call_arguments, attach_call_arguments_with_varargs, attach_call_arguments_written_only,
    infer_entry_arity, lift_blocks, lift_blocks_with_call_deltas, lift_blocks_with_frame_transfers,
    lift_blocks_with_sleigh,
};
pub use middle::{MemoryPartition, MemorySsa, MiddleIr, forward_non_escaping_stack_loads};
pub use opt::{OptStats, optimize};
pub use sccp::{Lattice, SccpStats, run_sccp};
pub use ssa::{DomTree, Liveness, compute_liveness, eliminate_phis, to_ssa, to_ssa_with_mode};
pub use wasm_lift::lift_wasm_function;
