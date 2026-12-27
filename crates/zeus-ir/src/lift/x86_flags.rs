use super::{eval_operand, mem_expr_ir, mem_operand_bytes, next_temp, parse_atom, word_bytes};
use crate::frame::Frame;
use crate::x86::{Condition, FlagOperation, flags};
use crate::{Op, Space, VarNode, ZirInsn};
use zeus_arch::decode::Instruction;
use zeus_core::arch::Architecture;

pub(super) fn emit_condition(
    condition: Condition,
    address: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let result = next_temp(address, seq, 1);
    out.push(ZirInsn {
        address,
        op: Op::X86Condition(condition),
        output: Some(result.clone()),
        inputs: vec![flags()],
        note: None,
    });
    result
}

pub(super) fn lift_writer(
    arch: Architecture,
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    use FlagOperation as Flag;
    let address = instruction.address;
    let mnemonic = instruction.mnemonic.as_str();
    if let Some(kind) = match mnemonic {
        "clc" => Some(Flag::ClearCarry),
        "stc" => Some(Flag::SetCarry),
        "cmc" => Some(Flag::ComplementCarry),
        _ => None,
    } {
        out.push(ZirInsn {
            address,
            op: Op::X86Flags(kind),
            output: Some(flags()),
            inputs: vec![flags(), VarNode::constant(0, 2)],
            note: None,
        });
        return true;
    }
    if matches!(mnemonic, "bt" | "bts" | "btr" | "btc")
        && let [destination, index] = operands
    {
        let index = parse_atom(arch, index);
        let (value, memory) = if destination.contains('[') {
            let size = mem_operand_bytes(destination, index.size);
            if !matches!(size, 2 | 4 | 8)
                || !(index.space == Space::Constant
                    || (index.space == Space::Register && index.size == size))
            {
                return false;
            }
            let (base, _) = mem_expr_ir(
                arch,
                address,
                seq,
                destination,
                instruction.data_target,
                frame,
                out,
            );
            let pointer = if index.space == Space::Constant {
                base
            } else {
                bit_word_address(arch, address, seq, base, &index, out)
            };
            let value = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(value.clone()),
                inputs: vec![pointer.clone()],
                note: None,
            });
            (value, Some(pointer))
        } else {
            (parse_atom(arch, destination), None)
        };
        let size = value.size;
        out.push(ZirInsn {
            address,
            op: Op::X86Flags(Flag::BitTest),
            output: Some(flags()),
            inputs: vec![value.clone(), index.clone(), flags()],
            note: None,
        });
        if mnemonic != "bt" {
            let shift = next_temp(address, seq, size);
            let mask = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::And,
                output: Some(shift.clone()),
                inputs: vec![index, VarNode::constant(u64::from(size) * 8 - 1, size)],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Shl,
                output: Some(mask.clone()),
                inputs: vec![VarNode::constant(1, size), shift],
                note: None,
            });
            let (op, mask) = match mnemonic {
                "bts" => (Op::Or, mask),
                "btc" => (Op::Xor, mask),
                _ => {
                    let inverse = next_temp(address, seq, size);
                    out.push(ZirInsn {
                        address,
                        op: Op::Not,
                        output: Some(inverse.clone()),
                        inputs: vec![mask],
                        note: None,
                    });
                    (Op::And, inverse)
                }
            };
            let result = if memory.is_some() {
                next_temp(address, seq, size)
            } else {
                value.clone()
            };
            out.push(ZirInsn {
                address,
                op,
                output: Some(result.clone()),
                inputs: vec![value, mask],
                note: None,
            });
            if let Some(pointer) = memory {
                out.push(ZirInsn {
                    address,
                    op: Op::Store,
                    output: None,
                    inputs: vec![pointer, result],
                    note: None,
                });
            }
        }
        return true;
    }
    if matches!(mnemonic, "rol" | "ror") && !operands.is_empty() && operands.len() <= 2 {
        let dst_str = operands[0];
        let memory = dst_str.contains('[');
        let first = parse_atom(arch, dst_str);
        let raw_count = operands
            .get(1)
            .map(|op_s| parse_atom(arch, op_s))
            .unwrap_or_else(|| VarNode::constant(1, 1));
        let size = if memory {
            mem_operand_bytes(dst_str, word_bytes(arch))
        } else {
            first.size
        };
        if !matches!(size, 1 | 2 | 4 | 8) {
            return false;
        }
        let bits = u64::from(size) * 8;
        let ptr_opt = if memory {
            let (base, _) = mem_expr_ir(
                arch,
                address,
                seq,
                dst_str,
                instruction.data_target,
                frame,
                out,
            );
            let loaded = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![base.clone()],
                note: None,
            });
            Some((base, loaded))
        } else {
            None
        };
        let lhs = ptr_opt
            .as_ref()
            .map(|(_, l)| l.clone())
            .unwrap_or_else(|| first.clone());
        let dst = if ptr_opt.is_some() {
            next_temp(address, seq, size)
        } else {
            first
        };

        let is_const_zero =
            raw_count.space == Space::Constant && (raw_count.offset & (bits - 1)) == 0;
        if is_const_zero {
            return true;
        }

        let (sh_left, sh_right) = if raw_count.space == Space::Constant {
            let c = raw_count.offset & (bits - 1);
            let inv = (bits - c) & (bits - 1);
            let (l, r) = if mnemonic == "rol" {
                (c, inv)
            } else {
                (inv, c)
            };
            (VarNode::constant(l, size), VarNode::constant(r, size))
        } else {
            let c = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::And,
                output: Some(c.clone()),
                inputs: vec![raw_count, VarNode::constant(bits - 1, size)],
                note: None,
            });
            let inv = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::Sub,
                output: Some(inv.clone()),
                inputs: vec![VarNode::constant(bits, size), c.clone()],
                note: None,
            });
            let inv_masked = next_temp(address, seq, size);
            out.push(ZirInsn {
                address,
                op: Op::And,
                output: Some(inv_masked.clone()),
                inputs: vec![inv, VarNode::constant(bits - 1, size)],
                note: None,
            });
            if mnemonic == "rol" {
                (c, inv_masked)
            } else {
                (inv_masked, c)
            }
        };

        let hi = next_temp(address, seq, size);
        out.push(ZirInsn {
            address,
            op: Op::Shl,
            output: Some(hi.clone()),
            inputs: vec![lhs.clone(), sh_left],
            note: None,
        });
        let lo = next_temp(address, seq, size);
        out.push(ZirInsn {
            address,
            op: Op::LShr,
            output: Some(lo.clone()),
            inputs: vec![lhs, sh_right],
            note: None,
        });
        out.push(ZirInsn {
            address,
            op: Op::Or,
            output: Some(dst.clone()),
            inputs: vec![hi, lo],
            note: None,
        });
        out.push(ZirInsn {
            address,
            op: Op::X86Flags(Flag::Unknown),
            output: Some(flags()),
            inputs: vec![],
            note: None,
        });
        if let Some((ptr, _)) = ptr_opt {
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, dst],
                note: None,
            });
        }
        return true;
    }
    let (kind, op, writes) = match instruction.mnemonic.as_str() {
        "cmp" => (Flag::Subtract, Op::Sub, false),
        "test" => (Flag::And, Op::And, false),
        "add" => (Flag::Add, Op::Add, true),
        "sub" | "neg" => (Flag::Subtract, Op::Sub, true),
        "and" => (Flag::And, Op::And, true),
        "or" => (Flag::Or, Op::Or, true),
        "xor" => (Flag::Xor, Op::Xor, true),
        "inc" => (Flag::Increment, Op::Add, true),
        "dec" => (Flag::Decrement, Op::Sub, true),
        "adc" => (Flag::AddCarry, Op::Add, true),
        "sbb" => (Flag::SubtractBorrow, Op::Sub, true),
        "shl" | "sal" => (Flag::ShiftLeft, Op::Shl, true),
        "shr" => (Flag::ShiftRight, Op::LShr, true),
        "sar" => (Flag::ShiftArithmetic, Op::AShr, true),
        "comiss" | "comisd" | "ucomiss" | "ucomisd" => (Flag::FloatCompare, Op::FCmp, false),
        _ => return false,
    };
    let Some(destination) = operands.first() else {
        return false;
    };
    let fp_width =
        (kind == Flag::FloatCompare).then_some(if instruction.mnemonic.ends_with("ss") {
            4
        } else {
            8
        });
    let mut eval = |operand, default_size| {
        let mut value = eval_operand(
            arch,
            address,
            seq,
            operand,
            instruction.data_target,
            default_size,
            frame,
            out,
        );
        if let Some(size) = fp_width {
            value.size = size;
        }
        value
    };
    let lhs = eval(destination, fp_width.unwrap_or_else(|| word_bytes(arch)));
    let width = lhs.size;
    let (mut left, mut right) = if let Some(source) = operands.get(1) {
        (lhs.clone(), eval(source, width))
    } else if matches!(kind, Flag::Increment | Flag::Decrement) {
        (lhs.clone(), VarNode::constant(1, width))
    } else if instruction.mnemonic == "neg" {
        (VarNode::constant(0, width), lhs.clone())
    } else {
        return false;
    };
    if writes && matches!(op, Op::Xor | Op::Sub) && left.space == Space::Register && left == right {
        left = VarNode::constant(0, width);
        right = left.clone();
    }
    let shift = matches!(
        kind,
        Flag::ShiftLeft | Flag::ShiftRight | Flag::ShiftArithmetic
    );
    if right.space == Space::Constant {
        right.size = width;
        if shift {
            right.offset &= if width == 8 { 63 } else { 31 };
            if right.offset == 0 {
                return true;
            }
        } else if width < 8 {
            right.offset &= (1 << (u32::from(width) * 8)) - 1;
        }
    } else if shift {
        let count = next_temp(address, seq, 1);
        out.push(ZirInsn {
            address,
            op: Op::And,
            output: Some(count.clone()),
            inputs: vec![
                right,
                VarNode::constant(if width == 8 { 63 } else { 31 }, 1),
            ],
            note: None,
        });
        right = count;
    }
    let carry = matches!(kind, Flag::AddCarry | Flag::SubtractBorrow)
        .then(|| emit_condition(Condition::Below, address, seq, out));
    let mut flag_inputs = vec![left.clone(), right.clone()];
    if let Some(input) = &carry {
        flag_inputs.push(input.clone());
    } else if shift || matches!(kind, Flag::Increment | Flag::Decrement) {
        flag_inputs.push(flags());
    }
    out.push(ZirInsn {
        address,
        op: Op::X86Flags(kind),
        output: Some(flags()),
        inputs: flag_inputs,
        note: None,
    });
    if writes {
        let memory = destination.contains('[');
        let result = if memory || carry.is_some() {
            next_temp(address, seq, width)
        } else {
            lhs
        };
        out.push(ZirInsn {
            address,
            op,
            output: Some(result.clone()),
            inputs: vec![left, right],
            note: None,
        });
        let result = if let Some(carry) = carry {
            let final_value = if memory {
                next_temp(address, seq, width)
            } else {
                parse_atom(arch, destination)
            };
            out.push(ZirInsn {
                address,
                op,
                output: Some(final_value.clone()),
                inputs: vec![result, carry],
                note: None,
            });
            final_value
        } else {
            result
        };
        if memory {
            let (pointer, _) = mem_expr_ir(
                arch,
                address,
                seq,
                destination,
                instruction.data_target,
                frame,
                out,
            );
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![pointer, result],
                note: None,
            });
        }
    }
    true
}

/// A register offset selects a word of the memory bit string. The division
/// rounds down, so a negative offset can select a word before the base.
fn bit_word_address(
    arch: Architecture,
    address: u64,
    seq: &mut u64,
    mut base: VarNode,
    index: &VarNode,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let word = word_bytes(arch);
    let mut emit = |op, size, inputs, note| {
        let value = next_temp(address, seq, size);
        out.push(ZirInsn {
            address,
            op,
            output: Some(value.clone()),
            inputs,
            note,
        });
        value
    };
    if base.space == Space::Stack {
        base = emit(Op::Copy, word, vec![base], Some("addr_of".into()));
    }
    let word_shift = u64::from(index.size.trailing_zeros());
    let word_index = emit(
        Op::AShr,
        index.size,
        vec![index.clone(), VarNode::constant(word_shift + 3, 1)],
        None,
    );
    let word_index = if index.size < word {
        emit(Op::SExt, word, vec![word_index], None)
    } else {
        word_index
    };
    let displacement = emit(
        Op::Shl,
        word,
        vec![word_index, VarNode::constant(word_shift, 1)],
        None,
    );
    emit(Op::Add, word, vec![base, displacement], None)
}

pub(super) fn lift_divide(
    arch: Architecture,
    instruction: &Instruction,
    operand: &str,
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    lift_divide_mnem(
        arch,
        instruction.address,
        instruction.data_target,
        &instruction.mnemonic,
        operand,
        frame,
        seq,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lift_divide_mnem(
    arch: Architecture,
    address: u64,
    data_target: Option<u64>,
    mnemonic: &str,
    operand: &str,
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    let divisor = eval_operand(
        arch,
        address,
        seq,
        operand,
        data_target,
        word_bytes(arch),
        frame,
        out,
    );
    let (lo, hi) = match divisor.size {
        1 => ("al", "ah"),
        2 => ("ax", "dx"),
        4 => ("eax", "edx"),
        8 => ("rax", "rdx"),
        _ => {
            out.push(ZirInsn {
                address,
                op: Op::Unimplemented,
                output: None,
                inputs: vec![],
                note: Some(format!("{mnemonic} {operand}")),
            });
            return;
        }
    };
    let bytes = divisor.size;
    let low = parse_atom(arch, lo);
    let high = parse_atom(arch, hi);
    let pair = next_temp(address, seq, bytes * 2);
    out.push(ZirInsn {
        address,
        op: Op::X86Divide {
            signed: mnemonic == "idiv",
        },
        output: Some(pair.clone()),
        inputs: vec![low.clone(), high.clone(), divisor],
        note: None,
    });
    for (lane, output) in [(0, low), (1, high)] {
        out.push(ZirInsn {
            address,
            op: Op::Vector(crate::simd::VectorOp::Extract {
                lane,
                bytes: bytes as u8,
            }),
            output: Some(output),
            inputs: vec![pair.clone()],
            note: None,
        });
    }
    out.push(ZirInsn {
        address,
        op: Op::X86Flags(FlagOperation::Unknown),
        output: Some(flags()),
        inputs: vec![],
        note: None,
    });
}

fn partial_register(arch: Architecture, node: &VarNode) -> Option<(VarNode, u64)> {
    if node.space != Space::Register || !matches!(node.size, 1 | 2) {
        return None;
    }
    let name = node.name.as_deref()?;
    let (alias, offset) = match name {
        "ah" => ("al", 8),
        "bh" => ("bl", 8),
        "ch" => ("cl", 8),
        "dh" => ("dl", 8),
        _ => (name, 0),
    };
    let storage = super::canonical_reg_name(arch, alias);
    let bytes = word_bytes(arch);
    if zeus_arch::x86::operand_width(&storage) != Some(bytes * 8) {
        return None;
    }
    Some((VarNode::reg(storage, bytes), offset))
}

pub(super) fn lower_subregisters(
    arch: Architecture,
    native_ops: &mut Vec<ZirInsn>,
    out: &mut Vec<ZirInsn>,
) {
    // The first 32 temporary IDs are reserved for the native instruction lift.
    let mut seq = 32;
    for mut insn in native_ops.drain(..) {
        let address = insn.address;
        for input in &mut insn.inputs {
            let Some((storage, 8)) = partial_register(arch, input) else {
                continue;
            };
            let slice = next_temp(address, &mut seq, storage.size);
            out.push(ZirInsn {
                address,
                op: Op::LShr,
                output: Some(slice.clone()),
                inputs: vec![storage, VarNode::constant(8, 1)],
                note: None,
            });
            let byte = next_temp(address, &mut seq, 1);
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(byte.clone()),
                inputs: vec![slice],
                note: None,
            });
            *input = byte;
        }
        let is_opaque_or_unimpl = matches!(insn.op, Op::Unimplemented | Op::Opaque);
        let Some(dst) = insn.output.as_ref() else {
            if is_opaque_or_unimpl {
                out.push(ZirInsn {
                    address,
                    op: Op::X86Flags(FlagOperation::Unknown),
                    output: Some(flags()),
                    inputs: vec![],
                    note: None,
                });
            }
            out.push(insn);
            continue;
        };
        if is_opaque_or_unimpl {
            out.push(ZirInsn {
                address,
                op: Op::X86Flags(FlagOperation::Unknown),
                output: Some(flags()),
                inputs: vec![],
                note: None,
            });
        }
        let Some((storage, offset)) = partial_register(arch, dst) else {
            out.push(insn);
            continue;
        };
        let value = next_temp(address, &mut seq, dst.size);
        insn.output = Some(value.clone());
        out.push(insn);
        out.push(ZirInsn {
            address,
            op: Op::InsertBits,
            output: Some(storage.clone()),
            inputs: vec![storage, value, VarNode::constant(offset, 1)],
            note: None,
        });
    }
}
