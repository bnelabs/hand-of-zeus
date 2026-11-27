//! Lower lifted native operations to value SSA with a separate memory SSA graph.

mod reaching;

pub use reaching::{MemoryDefinitions, ReachingStore};

use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use crate::lift::attach_call_arguments_with_varargs;
use crate::ssa::{compute_rpo, to_ssa};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::Architecture;

/// Native middle IR before the optimizer or the pseudocode structurer rewrites it.
pub struct MiddleIr {
    pub values: ZirFunction,
    pub memory: MemorySsa,
}

impl MiddleIr {
    pub fn lower(
        lifted: ZirFunction,
        abi_registers: &[&str],
        callee_arities: &BTreeMap<u64, usize>,
        variadic_targets: &BTreeSet<u64>,
    ) -> Self {
        Self::lower_with_abi(lifted, |code| {
            attach_call_arguments_with_varargs(
                code,
                abi_registers,
                callee_arities,
                variadic_targets,
            );
        })
    }

    pub fn lower_with_abi(mut lifted: ZirFunction, prepare: impl FnOnce(&mut ZirFunction)) -> Self {
        // ABI preparation can fold outgoing stack stores into call arguments. Retain the
        // memory effects and original locations before that rewrite.
        let memory = MemorySsa::build(&lifted);
        prepare(&mut lifted);
        to_ssa(&mut lifted);
        Self {
            values: lifted,
            memory,
        }
    }
}

pub type MemoryVersion = usize;

/// A single memory state conservatively represents all potentially aliasing locations.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemorySsa {
    /// Reachable blocks in reverse postorder. Version zero is the function's input memory.
    pub blocks: Vec<MemoryBlock>,
    address_bits: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryBlock {
    pub id: usize,
    pub address: u64,
    pub entry: MemoryVersion,
    pub exit: MemoryVersion,
    /// Incoming versions for a memory phi defining `entry`. Empty for a single input.
    pub phi_inputs: Vec<MemoryPhiInput>,
    pub accesses: Vec<MemoryAccess>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryPhiInput {
    /// No predecessor means the call into this function, even if its entry has a backedge.
    pub predecessor: Option<usize>,
    pub version: MemoryVersion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryAccess {
    pub address: u64,
    /// Index in the lifted block before argument recovery or scalar SSA inserts instructions.
    pub lifted_instruction: usize,
    pub input: MemoryVersion,
    /// Version defined by a store or clobber. A read only consumes the incoming version.
    pub output: Option<MemoryVersion>,
    pub effect: MemoryEffect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryEffect {
    Load {
        location: MemoryLocation,
        lifted_bytes: Option<u16>,
    },
    Store {
        location: MemoryLocation,
        lifted_bytes: Option<u16>,
    },
    Call {
        target: Option<u64>,
    },
    Unlifted,
}

/// The operand as represented by the native lifter. Location hints never split memory state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryLocation {
    LiftedFrame { offset: i64 },
    Absolute { address: u64 },
    Indirect,
}

impl MemorySsa {
    pub fn build(function: &ZirFunction) -> Self {
        if function.blocks.is_empty() {
            return Self::default();
        }
        let order = compute_rpo(function);
        let mut reachable = vec![false; function.blocks.len()];
        for &id in &order {
            reachable[id] = true;
        }
        let mut exits = vec![None; function.blocks.len()];
        let mut blocks = Vec::with_capacity(order.len());
        let mut last_version = 0;
        let mut define = || {
            last_version += 1;
            last_version
        };

        for id in order {
            let block = &function.blocks[id];
            let predecessors = block
                .predecessors
                .iter()
                .copied()
                .filter(|&predecessor| reachable[predecessor]);
            let incoming: Vec<_> = (id == function.entry)
                .then_some(None)
                .into_iter()
                .chain(predecessors.map(Some))
                .collect();
            let (entry, phi_inputs) = match incoming.as_slice() {
                [None] => (0, Vec::new()),
                [Some(predecessor)] => (
                    exits[*predecessor].expect("a sole reachable predecessor is earlier in RPO"),
                    Vec::new(),
                ),
                _ => (
                    define(),
                    incoming
                        .into_iter()
                        .map(|predecessor| MemoryPhiInput {
                            predecessor,
                            version: 0,
                        })
                        .collect(),
                ),
            };
            let mut current = entry;
            let mut accesses = Vec::new();
            for (index, insn) in block.insns.iter().enumerate() {
                let Some(effect) = MemoryEffect::for_instruction(insn) else {
                    continue;
                };
                let output = insn.op.may_write_memory().then(&mut define);
                accesses.push(MemoryAccess {
                    address: insn.address,
                    lifted_instruction: index,
                    input: current,
                    output,
                    effect,
                });
                current = output.unwrap_or(current);
            }
            exits[id] = Some(current);
            blocks.push(MemoryBlock {
                id,
                address: block.start_address,
                entry,
                exit: current,
                phi_inputs,
                accesses,
            });
        }

        // Loop edges may refer to memory defined later in reverse postorder.
        for block in &mut blocks {
            for input in &mut block.phi_inputs {
                if let Some(predecessor) = input.predecessor {
                    input.version = exits[predecessor].expect("reachable predecessor has an exit");
                }
            }
        }
        let address_bits = match function.architecture {
            Architecture::Arm64 | Architecture::X86 | Architecture::X86_64 => {
                function.architecture.bits()
            }
            _ => 0,
        };
        Self {
            blocks,
            address_bits,
        }
    }
}

impl MemoryEffect {
    fn for_instruction(insn: &ZirInsn) -> Option<Self> {
        let operand = insn.inputs.first();
        let width =
            |value: Option<&VarNode>| value.map(|value| value.size).filter(|&size| size > 0);
        let location = |operand: Option<&VarNode>| match operand {
            Some(var) if var.space == Space::Stack => MemoryLocation::LiftedFrame {
                offset: var.offset as i64,
            },
            Some(var) if matches!(var.space, Space::Constant | Space::Ram) => {
                MemoryLocation::Absolute {
                    address: var.offset,
                }
            }
            _ => MemoryLocation::Indirect,
        };

        match insn.op {
            Op::Load => Some(Self::Load {
                location: location(operand),
                lifted_bytes: width(insn.output.as_ref()),
            }),
            Op::Store => Some(Self::Store {
                location: location(operand),
                lifted_bytes: width(insn.inputs.get(1)),
            }),
            Op::Call | Op::CallInd => Some(Self::Call {
                target: operand
                    .filter(|target| target.space == Space::Constant)
                    .map(|target| target.offset),
            }),
            Op::Unimplemented => Some(Self::Unlifted),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ZirBlock;
    use zeus_core::arch::Architecture;

    #[test]
    fn entry_phi_merges_invocation_with_backedge_and_skips_unreachable_predecessors() {
        let block = |id, predecessors, successors| ZirBlock {
            id,
            start_address: 0x1000 + id as u64 * 4,
            insns: Vec::new(),
            predecessors,
            successors,
        };
        let mut body = block(1, vec![0], vec![0]);
        body.insns.push(ZirInsn {
            address: 0x1004,
            op: Op::Unimplemented,
            output: None,
            inputs: Vec::new(),
            note: None,
        });
        let function = ZirFunction {
            name: "entry_loop".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![
                block(0, vec![1, 2], vec![1]),
                body,
                block(2, vec![], vec![0]),
            ],
            is_ssa: false,
        };
        let middle = MiddleIr::lower(function, &[], &BTreeMap::new(), &BTreeSet::new());
        assert!(middle.values.is_ssa);
        let [entry, body] = middle.memory.blocks.as_slice() else {
            panic!("only the loop's two blocks are reachable");
        };
        let access = &body.accesses[0];
        assert_eq!(access.effect, MemoryEffect::Unlifted);
        assert_eq!(access.input, entry.entry);
        assert_eq!(access.output, Some(body.exit));
        assert_ne!(body.exit, entry.entry);
        assert_eq!(
            entry.phi_inputs,
            [
                MemoryPhiInput {
                    predecessor: None,
                    version: 0
                },
                MemoryPhiInput {
                    predecessor: Some(1),
                    version: body.exit
                },
            ]
        );
    }
}
